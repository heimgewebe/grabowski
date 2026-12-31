#!/usr/bin/env python3
from __future__ import annotations

from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timezone
from fnmatch import fnmatch
from pathlib import Path
from typing import Any, Callable, Iterator
import asyncio
import ast
import base64
import fcntl
import hashlib
import hmac
import importlib.metadata
import importlib.util
import json
import os
import platform
import re
import shutil
import signal
import stat as statmod
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid

from mcp.server.fastmcp import FastMCP

try:
    from mcp.server.fastmcp import Context
except ImportError:
    fastmcp_module = sys.modules.get("mcp.server.fastmcp")
    if getattr(fastmcp_module, "__file__", None) is not None:
        raise
    Context = Any  # Isolated tests install an intentionally minimal module double.
from mcp.types import ToolAnnotations

import grabowski_redaction
import grabowski_capabilities
import grabowski_consumer_surface as consumer_surface
import grabowski_runtime_contract
import grabowski_client_snapshot
import grabowski_transport_roundtrip
import grabowski_transport_assertion
import grabowski_serving_process
import grabowski_connector_contract
import grabowski_connector_policy
import grabowski_self_review_execution as self_review_execution
import grabowski_lifecycle_read_surface as lifecycle_read_surface
import grabowski_system_map
import grabowski_blockades as blockade_policy
import grabowski_blockade_store as blockade_store

import grabowski_grips
import grabowski_operator_relay
import grabowski_merge_guard
import grabowski_merge_authority as merge_authority
import grabowski_repoground_catalog as repoground_catalog

APP_NAME = "Grabowski"

DEPLOYMENT_MANIFEST_SCHEMA_VERSION = 6
AGENT_INSTRUCTIONS_SCHEMA_VERSION = 1
AGENT_INSTRUCTIONS_VERSION = "grabowski-agent-facing-contract-v1"
AGENT_INSTRUCTIONS_MAX_BYTES = 4_096
AGENT_INSTRUCTION_RULES: tuple[tuple[str, str], ...] = (
    (
        "truth-hierarchy",
        "Live runtime state and receipts outrank prose.",
    ),
    (
        "host-capability-resolution",
        "Native typed first. Host-local/no native: grabowski_host_capability_resolve "
        f"{grabowski_grips.HOST_EXAMPLES}. doctor then entry. Mobil=transferPolicy. "
        "Host not_found/non-host: declared route; host blocked: stop. Follow selected authority; "
        "reread live policy/readiness at execution; not-ready!=not-found; reuse before new infra. "
        "Discovery: no execution/setup authority/provider/model pinning.",
    ),
    (
        "narrowest-typed-read-first",
        "grabowski_systemkatalog_query: system=system;repo=repository;domain=truth-owner;"
        "relation=relations;entry=entrypoints;else=authority-matrix;Decision=>hash-bound "
        "tools/systemkatalog_usage_receipt.py; fixed fields/no prose. Narrowest read; "
        "no extra health ping if read probes.",
    ),
    (
        "mutation-preconditions",
        "Before mutation: target, expected result, validation, stop condition, "
        "rollback."
    ),
    (
        "state-check-before-retry",
        "Transport/platform-filter/policy failure: verify target state; do not "
        "repeat an unchanged call without state evidence."
    ),
    (
        "pre-runtime-platform-denial",
        "Before host dispatch + no Grabowski receipt => platform_filter; do not attribute it to Grabowski runtime or retry unchanged. Resume lane/task receipts in a supported conversation.",
    ),
    (
        "platform-filter-narrowing",
        "After readback proves upstream platform filter caused no effect, "
        "continue authorized goal via existing semantically narrower typed "
        "operation if available; do not weaken, disguise, bypass or repackage "
        "safeguard."
    ),
    (
        "publication-pending-is-local",
        "platform_publication_pending is local: proceed if required tool/schema "
        "active; else seek fresh request-bound evidence."
    ),
    (
        "transport-roundtrip-before-mutation",
        "Fresh shared_unlabeled challenge: grip_run transport-roundtrip "
        "action=execute with challenge_receipt_sha256, exact target_tool_name, "
        "exact unchanged target_arguments; same-process optimization. Stable "
        "scope may action=ack; unchanged target once. action=begin requires "
        "exact target_tool_name/target_arguments. Read back ambiguous effects "
        "before retry."
    ),
    (
        "typed-operation-preference",
        "Typed operations first; ranges: grabowski_read_text, not terminal_run/sed; Git/GitHub last.",
    ),
    (
        "github-connector-first",
        "Platform GitHub connector first for GitHub PR reads and typed PR "
        "mutations; local gh only on observed connector unavailability or "
        "authorization failure. No GHA helper workflows, observer lanes or "
        "coordination leases for local gh auth/keyring. Merges require "
        "expected_head_sha, GitHub rulesets/branch protection; read back state."
    ),
    (
        "goal-fidelity-before-continuation",
        "User outcome first; minimum sufficient mechanism. Persistent "
        "complexity: proof of benefit. Simpler path, fresh evidence: "
        "CONTINUE/CHANGE/PARK-STOP. Tool failure not strategic evidence. "
        "Managed dirty checkout: only exact lane/lifecycle/checkout evidence + "
        "fresh Git preimage; never reset/clean/stash."
    ),
    (
        "operator-obligation-lifecycle",
        "Nontrivial: grip_run "
        "operator-obligation-list+operator-obligation-open; before end "
        "operator-obligation-status. End only via operator-obligation-close "
        "completed/explicitly blocked/durably delegated or "
        "operator-obligation-resolve defers/supersedes with "
        "continuation_required=false/work_complete=false. Resume with new "
        "obligation."
    ),
    (
        "convergence-before-high-risk-closure",
        "At admission bind risk-adaptive system_convergence_plan if classified. "
        "Completion != systemic convergence. For required criticality, "
        "hash-bound grip_run convergence-assess must be terminally_closed and "
        "receipt-bound before claim. Nonterminal blocks only claim; no mutation "
        "authority."
    ),
    (
        "no-authority-escalation",
        "No action/merge/deploy/secret/retry authority. Calls: "
        "reason+user_intent. report_outcome once final tool call before every "
        "final answer; read-only/partial/failed/blocked."
    ),
    (
        "selective-repoground-retrieval",
        "Git first: code/diffs/pins/history/cross-repo; no RepoGround "
        "preflight. Optional revision-pinned RepoGround read: history only; "
        "check manifest/artifact/pack/evidence SHA. "
        "No bundle=unknown; historical!=live; S1!=runtime; Git fallback."
    ),
)


def _render_agent_instructions() -> str:
    identifiers = [identifier for identifier, _text in AGENT_INSTRUCTION_RULES]
    if len(identifiers) != len(set(identifiers)):
        raise RuntimeError("agent instruction identifiers must be unique")
    if not all(
        identifier and text and "\n" not in identifier and "\n" not in text
        for identifier, text in AGENT_INSTRUCTION_RULES
    ):
        raise RuntimeError("agent instruction rules must be non-empty single lines")
    lines = [
        (
            "Grabowski agent-facing contract "
            f"{AGENT_INSTRUCTIONS_VERSION} "
            f"(schema {AGENT_INSTRUCTIONS_SCHEMA_VERSION})."
        )
    ]
    # Keep identifiers internal. Rule numbers correspond to the published contract.
    lines.extend(
        f"{index}. {text}"
        for index, (_, text) in enumerate(AGENT_INSTRUCTION_RULES, start=1)
    )
    rendered = "\n".join(lines)
    size = len(rendered.encode("utf-8"))
    if size > AGENT_INSTRUCTIONS_MAX_BYTES:
        raise RuntimeError(
            "agent instructions exceed the server-owned size bound: "
            f"{size} > {AGENT_INSTRUCTIONS_MAX_BYTES}"
        )
    return rendered


AGENT_INSTRUCTIONS = _render_agent_instructions()
AGENT_INSTRUCTIONS_BYTES = len(AGENT_INSTRUCTIONS.encode("utf-8"))
AGENT_INSTRUCTIONS_SHA256 = hashlib.sha256(
    AGENT_INSTRUCTIONS.encode("utf-8")
).hexdigest()


_RETAINED_TRANSPORT_TARGET_MAX = grabowski_transport_roundtrip.MAX_SHARED_PENDING_CHALLENGES
_RETAINED_TRANSPORT_TARGET_MAX_BYTES = 4 * 1024 * 1024
_RETAINED_TRANSPORT_TARGET_TOTAL_MAX_BYTES = 16 * 1024 * 1024
_RETAINED_TRANSPORT_TARGET_LOCK = threading.Lock()
_RETAINED_TRANSPORT_TARGETS: dict[str, dict[str, Any]] = {}

_TRANSPORT_CONNECTOR_CAPABILITY_HEADER = "x-grabowski-connector-capability"
_TRANSPORT_MCP_SESSION_ID_HEADER = "mcp-session-id"
_TRANSPORT_INGRESS_VERSION_HEADER = "x-grabowski-ingress-version"
_TRANSPORT_REQUEST_ID_HEADER = "x-grabowski-request-id"
_TRANSPORT_REQUEST_TIMESTAMP_HEADER = "x-grabowski-request-timestamp"
_TRANSPORT_REQUEST_AUDIENCE_HEADER = "x-grabowski-request-audience"
_TRANSPORT_REQUEST_BODY_SHA256_HEADER = "x-grabowski-request-body-sha256"
_TRANSPORT_RUNTIME_BINDING_SHA256_HEADER = "x-grabowski-runtime-binding-sha256"
_TRANSPORT_REQUEST_MAC_HEADER = "x-grabowski-request-mac"
_TRANSPORT_CONNECTOR_IDENTITY_ROOT = (
    Path.home() / ".local/state/grabowski/transport-connectors"
)
_TRANSPORT_CONNECTOR_ENFORCEMENT_MARKER = (
    _TRANSPORT_CONNECTOR_IDENTITY_ROOT / "require-identity"
)
_TRANSPORT_CONNECTOR_TOKEN_SUFFIX = ".token"
_TRANSPORT_CONNECTOR_MAX_IDENTITIES = 32
_TRANSPORT_CONNECTOR_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{43,128}\Z")
_TRANSPORT_CONNECTOR_ID_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}\Z")
_REPOSKOP_RETIREMENT_SURFACE_BY_CONNECTOR_ID = {
    "primary": "grabowski",
    "kleiner-maulwurf": "der_kleine_maulwurf",
}


class _RetainedTransportTargetMissing(RuntimeError):
    pass


class _RetainedTransportTargetInFlight(RuntimeError):
    pass


def _canonical_transport_target_copy(value: Any) -> tuple[dict[str, Any], int]:
    if not isinstance(value, dict):
        raise ValueError("retained transport target arguments must be an object")
    try:
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("retained transport target arguments are not canonical JSON") from exc
    if len(encoded) > _RETAINED_TRANSPORT_TARGET_MAX_BYTES:
        raise ValueError("retained transport target arguments exceed the per-target memory bound")
    cloned = json.loads(encoded.decode("utf-8"))
    if not isinstance(cloned, dict):
        raise ValueError("retained transport target arguments must remain an object")
    return cloned, len(encoded)


def _transport_runtime_binding_sha256(value: Any) -> str:
    binding = grabowski_transport_roundtrip.validate_runtime_binding(value)
    encoded = json.dumps(
        binding,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _prune_retained_transport_targets_locked(now_monotonic: float) -> None:
    expired = [
        challenge
        for challenge, entry in _RETAINED_TRANSPORT_TARGETS.items()
        if float(entry["expires_at_monotonic"]) <= now_monotonic
    ]
    for challenge in expired:
        _RETAINED_TRANSPORT_TARGETS.pop(challenge, None)


def _validated_retained_transport_target_locked(
    challenge_receipt_sha256: str,
    *,
    client_scope: dict[str, Any],
    runtime_binding: dict[str, Any],
) -> dict[str, Any] | None:
    scope_sha256 = grabowski_transport_roundtrip.client_scope_sha256(client_scope)
    binding_sha256 = _transport_runtime_binding_sha256(runtime_binding)
    entry = _RETAINED_TRANSPORT_TARGETS.get(challenge_receipt_sha256)
    if entry is None:
        return None
    if entry.get("client_scope_sha256") != scope_sha256:
        raise RuntimeError("retained transport target belongs to another client scope")
    if entry.get("runtime_binding_sha256") != binding_sha256:
        raise RuntimeError("retained transport target belongs to another runtime")
    if grabowski_transport_roundtrip.canonical_arguments_sha256(
        entry["target_arguments"]
    ) != entry.get("arguments_sha256"):
        _RETAINED_TRANSPORT_TARGETS.pop(challenge_receipt_sha256, None)
        raise RuntimeError("retained transport target failed its argument hash check")
    return entry


def _retain_pending_transport_target(
    challenge_receipt_sha256: str,
    *,
    tool_name: str,
    target_arguments: dict[str, Any],
    arguments_sha256: str,
    client_scope: dict[str, Any],
    runtime_binding: dict[str, Any],
) -> dict[str, Any]:
    if not isinstance(challenge_receipt_sha256, str) or re.fullmatch(
        r"[0-9a-f]{64}", challenge_receipt_sha256
    ) is None:
        raise ValueError("retained transport challenge must be a lowercase SHA-256")
    if (
        not isinstance(tool_name, str)
        or not tool_name
        or tool_name.strip() != tool_name
        or len(tool_name.encode("utf-8")) > 256
    ):
        raise ValueError("retained transport target tool name is invalid")
    cloned_arguments, arguments_bytes = _canonical_transport_target_copy(target_arguments)
    canonical_sha256 = grabowski_transport_roundtrip.canonical_arguments_sha256(
        cloned_arguments
    )
    if canonical_sha256 != arguments_sha256:
        raise ValueError("retained transport target argument hash mismatch")
    scope = grabowski_transport_roundtrip.validate_client_scope(client_scope)
    binding = grabowski_transport_roundtrip.validate_runtime_binding(runtime_binding)
    scope_sha256 = grabowski_transport_roundtrip.client_scope_sha256(scope)
    binding_sha256 = _transport_runtime_binding_sha256(binding)
    now_monotonic = time.monotonic()
    entry = {
        "tool_name": tool_name,
        "target_arguments": cloned_arguments,
        "arguments_sha256": canonical_sha256,
        "arguments_bytes": arguments_bytes,
        "client_scope_sha256": scope_sha256,
        "runtime_binding_sha256": binding_sha256,
        "claim_state": "pending",
        "created_at_monotonic": now_monotonic,
        "expires_at_monotonic": (
            now_monotonic + grabowski_transport_roundtrip.CHALLENGE_TTL_SECONDS
        ),
    }
    with _RETAINED_TRANSPORT_TARGET_LOCK:
        _prune_retained_transport_targets_locked(now_monotonic)
        existing = _RETAINED_TRANSPORT_TARGETS.get(challenge_receipt_sha256)
        if existing is not None:
            comparable = (
                "tool_name",
                "target_arguments",
                "arguments_sha256",
                "client_scope_sha256",
                "runtime_binding_sha256",
            )
            if any(existing.get(key) != entry.get(key) for key in comparable):
                raise RuntimeError("retained transport challenge is already bound elsewhere")
            return {
                "challenge_receipt_sha256": challenge_receipt_sha256,
                "target_tool_name": tool_name,
                "target_arguments_sha256": canonical_sha256,
                "arguments_bytes": arguments_bytes,
                "claim_state": existing.get("claim_state", "pending"),
                "replayed": True,
            }
        retained_bytes = sum(
            int(item.get("arguments_bytes", 0))
            for item in _RETAINED_TRANSPORT_TARGETS.values()
        )
        while (
            len(_RETAINED_TRANSPORT_TARGETS) >= _RETAINED_TRANSPORT_TARGET_MAX
            or retained_bytes + arguments_bytes
            > _RETAINED_TRANSPORT_TARGET_TOTAL_MAX_BYTES
        ):
            evictable = sorted(
                (
                    (challenge, item)
                    for challenge, item in _RETAINED_TRANSPORT_TARGETS.items()
                    if item.get("claim_state") == "pending"
                ),
                key=lambda pair: (
                    float(pair[1].get("created_at_monotonic", 0.0)),
                    pair[0],
                ),
            )
            if not evictable:
                raise RuntimeError(
                    "retained transport target pool contains only in-flight targets"
                )
            evicted_challenge, evicted = evictable[0]
            _RETAINED_TRANSPORT_TARGETS.pop(evicted_challenge, None)
            retained_bytes -= int(evicted.get("arguments_bytes", 0))
        _RETAINED_TRANSPORT_TARGETS[challenge_receipt_sha256] = entry
    return {
        "challenge_receipt_sha256": challenge_receipt_sha256,
        "target_tool_name": tool_name,
        "target_arguments_sha256": canonical_sha256,
        "arguments_bytes": arguments_bytes,
        "claim_state": "pending",
        "replayed": False,
    }


def _claim_pending_transport_target(
    challenge_receipt_sha256: str,
    *,
    client_scope: dict[str, Any],
    runtime_binding: dict[str, Any],
) -> dict[str, Any]:
    if not isinstance(challenge_receipt_sha256, str) or re.fullmatch(
        r"[0-9a-f]{64}", challenge_receipt_sha256
    ) is None:
        raise ValueError("retained transport challenge must be a lowercase SHA-256")
    now_monotonic = time.monotonic()
    with _RETAINED_TRANSPORT_TARGET_LOCK:
        _prune_retained_transport_targets_locked(now_monotonic)
        entry = _validated_retained_transport_target_locked(
            challenge_receipt_sha256,
            client_scope=client_scope,
            runtime_binding=runtime_binding,
        )
        if entry is None:
            raise _RetainedTransportTargetMissing(
                "retained transport target is missing or expired"
            )
        if entry.get("claim_state") == "claimed":
            raise _RetainedTransportTargetInFlight(
                "retained transport target is already claimed and may be in flight"
            )
        entry["claim_state"] = "claimed"
        claimed = dict(entry)
    return {
        "target_tool_name": claimed["tool_name"],
        "target_arguments": claimed["target_arguments"],
        "target_arguments_sha256": claimed["arguments_sha256"],
    }


def _claim_explicit_retained_transport_target_if_exact(
    challenge_receipt_sha256: str,
    *,
    tool_name: Any,
    target_arguments: Any,
    client_scope: dict[str, Any],
    runtime_binding: dict[str, Any],
) -> bool:
    if not isinstance(tool_name, str) or not isinstance(target_arguments, dict):
        return False
    now_monotonic = time.monotonic()
    with _RETAINED_TRANSPORT_TARGET_LOCK:
        _prune_retained_transport_targets_locked(now_monotonic)
        entry = _validated_retained_transport_target_locked(
            challenge_receipt_sha256,
            client_scope=client_scope,
            runtime_binding=runtime_binding,
        )
        if entry is None:
            return False
        if (
            entry.get("tool_name") != tool_name
            or entry.get("arguments_sha256")
            != grabowski_transport_roundtrip.canonical_arguments_sha256(target_arguments)
        ):
            return False
        if entry.get("claim_state") == "claimed":
            raise _RetainedTransportTargetInFlight(
                "retained transport target is already claimed and may be in flight"
            )
        entry["claim_state"] = "claimed"
        return True


def _discard_pending_transport_target(challenge_receipt_sha256: Any) -> bool:
    if not isinstance(challenge_receipt_sha256, str):
        return False
    with _RETAINED_TRANSPORT_TARGET_LOCK:
        return _RETAINED_TRANSPORT_TARGETS.pop(challenge_receipt_sha256, None) is not None

def _agent_instructions_metadata() -> dict[str, Any]:
    return {
        "schema_version": AGENT_INSTRUCTIONS_SCHEMA_VERSION,
        "version": AGENT_INSTRUCTIONS_VERSION,
        "sha256": AGENT_INSTRUCTIONS_SHA256,
        "bytes": AGENT_INSTRUCTIONS_BYTES,
        "max_bytes": AGENT_INSTRUCTIONS_MAX_BYTES,
    }


HOME = Path.home().resolve()
STATE_DIR = HOME / ".local" / "state" / "grabowski"
OPERATOR_BROWSER_PROFILE_ROOT = Path(
    os.environ.get(
        "GRABOWSKI_OPERATOR_BROWSER_PROFILE_ROOT",
        str(STATE_DIR / "browser-profiles"),
    )
).expanduser()
POLICY_PATH = HOME / ".config" / "grabowski" / "access.json"
AUDIT_LOG = STATE_DIR / "write-audit.jsonl"
QUARANTINE_DIR = STATE_DIR / "quarantine"
CANONICAL_KILL_SWITCH_PATH = Path(
    "/var/lib/grabowski/operator-blockade/operator-kill-switch"
)
KILL_SWITCH_PATH = CANONICAL_KILL_SWITCH_PATH
LEGACY_KILL_SWITCH_PATH = STATE_DIR / "operator-kill-switch"
BLOCKADE_AUTHORITY_UID = 0
BLOCKADE_MARKER_MODE = 0o644
BUNDLE_REGISTRY = STATE_DIR / "repoground-latest-complete-bundles.tsv"
REPOGROUND_PUBLICATION_ROOT = Path(
    os.environ.get(
        "GRABOWSKI_REPOGROUND_PUBLICATION_ROOT",
        str(HOME / "repos" / "manifest-publications" / "bundles"),
    )
).expanduser()
MERGES_ROOT = HOME / "repos" / "merges"
AUDIT_SCHEMA_VERSION = 2
AUDIT_SEGMENT_SCHEMA_VERSION = 1
MAX_AUDIT_BYTES = 16 * 1024 * 1024
MAX_AUDIT_RECORD_BYTES = 128 * 1024
AUDIT_ROTATION_RESERVE_BYTES = 256 * 1024
MAX_AUDIT_SEGMENTS = 4096
MAX_AUDIT_EVIDENCE_BYTES = 1024 * 1024
MAX_AUDIT_SEGMENT_CACHE_ENTRIES = 256
AUDIT_APPEND_LOCK = threading.RLock()
AUDIT_SEGMENT_CACHE_LOCK = threading.RLock()
AUDIT_SEGMENT_VERIFICATION_CACHE: dict[tuple[Any, ...], dict[str, Any]] = {}
AUDIT_LOCK_TIMEOUT_SECONDS = 5.0
AUDIT_LOCK_POLL_SECONDS = 0.02
AUDIT_APPEND_CONTENTION_TIMEOUT_SECONDS = 10.0
CAPTAIN_AUDIT_LOCK_TIMEOUT_ERROR = "Audit lock acquisition timed out"
CAPTAIN_AUDIT_COMPLETION_LOCK_RETRY_DELAYS = (0.05, 0.20)
BASE_CAPABILITIES = (
    "file_read",
    "file_write",
    "friction_record",
    "audit_verify",
    "rollback_text",
    "bundle_registry",
)
SECRET_CAPABILITIES = (
    "secret_inspect",
    "secret_reveal",
    "secret_use",
    "secret_export",
    "browser_profile_read",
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
RESERVED_DISABLED_CAPABILITIES = (
    "file_delete",
    "file_destroy",
    "file_move",
    "chmod",
    "chown",
    "secret_read",
)
AUDIT_READ_CAPABILITIES = ("audit_read",)
ALL_CAPABILITIES = (
    BASE_CAPABILITIES
    + AUDIT_READ_CAPABILITIES
    + SECRET_CAPABILITIES
    + OPERATOR_CAPABILITIES
    + RESERVED_DISABLED_CAPABILITIES
)

# Implemented tools may be staged until an authentic external connector
# declaration includes the new name. The capability layer owns this set so
# runtime assembly and generated publication contracts cannot diverge.
STAGED_UNPUBLISHED_TOOL_NAMES = grabowski_capabilities.STAGED_UNPUBLISHED_TOOL_NAMES

TOOL_CAPABILITY_REQUIREMENTS = {
    "grabowski_status": (),
    "grabowski_context": (),
    "report_outcome": (),
    "grip_list": ("file_read",),
    "grip_run": (),
    "grabowski_list_directory": ("file_read",),
    "grabowski_stat": ("file_read",),
    "grabowski_read_text": ("file_read",),
    "grabowski_secret_inspect": ("secret_inspect",),
    "grabowski_secret_reveal": ("secret_reveal",),
    "grabowski_secret_use": ("secret_use",),
    "grabowski_secret_export": ("secret_export",),
    "grabowski_browser_profile_read": ("browser_profile_read",),
    "grabowski_create_text": ("file_write",),
    "grabowski_replace_text": ("file_write",),
    "grabowski_remove_path": ("file_delete",),
    "grabowski_restore_removed_path": ("file_delete",),
    "grabowski_destroy_path": ("file_destroy",),
    "grabowski_rollback_text": ("rollback_text",),
    "grabowski_verify_audit": ("audit_verify",),
    "grabowski_self_review_session_start": ("file_write",),
    "grabowski_self_review_source_read": ("file_write",),
    "grabowski_self_review_axis_submit": ("file_write",),
    "grabowski_audit_query": ("audit_read",),
    "grabowski_audit_trace": ("audit_read",),
    "grabowski_audit_analyze": ("audit_read",),
    "latest_complete_bundles": ("bundle_registry",),
    "repoground_bundle_discover": ("bundle_registry",),
    "repoground_bundle_status": ("bundle_registry",),
    "repoground_freshness_check": ("bundle_registry",),
    "repoground_preflight": ("bundle_registry",),
    "repoground_query": ("bundle_registry",),
    "repoground_query_existing_index": ("bundle_registry",),
    "repoground_range_get": ("bundle_registry",),
    "repoground_context_pack": ("bundle_registry",),
    "repoground_context_compose": ("bundle_registry",),
    "repoground_agent_handoff": ("bundle_registry",),
    "repoground_find_symbol": ("bundle_registry",),
    "repoground_get_callers": ("bundle_registry",),
    "repoground_get_callees": ("bundle_registry",),
    "grabowski_runtime_health": (),
    "grabowski_mcp_liveness": (),
    "grabowski_audit_projection": (),
    "grabowski_deployment_identity": (),
    "grabowski_contract_drift": (),
    "grabowski_checkout_summary": (),
    "grabowski_current_work": (),
    "grabowski_work_acquire": ("durable_job", "git_cli", "resource_lease"),
    "grabowski_operator_optimization_report": (),
    "grabowski_git_status": (),
    "grabowski_git_diff": (),
    "grabowski_git_log": (),
    "grabowski_git_show": (),
    "grabowski_github_pr_view": (),
    "grabowski_github_checks": (),
    "grabowski_tailscale_status": (),
    "grabowski_service_status": (),
    "grabowski_service_logs": ("user_service_logs_read",),
    "grabowski_runtime_deploy_schedule": (
        "durable_job",
        "git_cli",
        "privileged_reference",
    ),
    "grabowski_agent_workspace_create": (
        "durable_job",
        "git_cli",
        "resource_lease",
        "tmux_interaction",
    ),
    "grabowski_agent_workspace_status": ("durable_job", "git_cli", "tmux_interaction"),
    "grabowski_agent_workspace_attach": ("tmux_interaction",),
    "grabowski_agent_workspace_collect": ("durable_job", "git_cli"),
    "grabowski_agent_workspace_adopt": ("durable_job", "git_cli", "resource_lease"),
    "grabowski_agent_workspace_role_retry": ("durable_job", "git_cli"),
    "grabowski_agent_workspace_writer_handoff": ("durable_job", "git_cli", "resource_lease"),
    "grabowski_agent_workspace_close": (
        "durable_job",
        "resource_lease",
        "tmux_interaction",
    ),
    "grabowski_agent_workspace_observe": ("durable_job", "git_cli"),
    "grabowski_agent_workspace_optimize": ("durable_job", "git_cli"),
    "grabowski_agent_workspace_cleanup_plan": (
        "durable_job",
        "git_cli",
        "resource_lease",
        "tmux_interaction",
    ),
    "grabowski_agent_workspace_reconcile_stale": (
        "durable_job",
        "git_cli",
        "resource_lease",
        "tmux_interaction",
    ),
    "grabowski_agent_workspace_reconcile_idle_tmux": (
        "durable_job",
        "git_cli",
        "resource_lease",
        "tmux_interaction",
    ),
    "grabowski_agent_workspace_cleanup": ("git_cli", "resource_lease"),
    "grabowski_coding_agent_catalog": (),
    "grabowski_coding_agent_route": (),
    "grabowski_agent_competition_start": ("durable_job", "git_cli"),
    "grabowski_agent_competition_status": ("durable_job",),
    "grabowski_agent_competition_compare": ("durable_job",),
    "grabowski_terminal_run": ("terminal_execute",),
    "grabowski_job_start": ("durable_job",),
    "grabowski_job_status": ("durable_job",),
    "grabowski_job_notification_list": ("durable_job",),
    "grabowski_job_notification_ack": ("durable_job",),
    "grabowski_job_logs": ("durable_job",),
    "grabowski_job_cancel": ("durable_job",),
    "grabowski_git": ("git_cli",),
    "grabowski_git_branch": ("git_cli",),
    "grabowski_checkout_inventory": ("git_cli",),
    "grabowski_checkout_binding_reconciliation": ("resource_lease",),
    "grabowski_checkout_binding_terminal_preview": ("git_cli", "github_cli", "resource_lease"),
    "grabowski_checkout_binding_terminal_apply": (
        "git_cli",
        "github_cli",
        "resource_lease",
    ),
    "grabowski_checkout_binding_identity_rebind_preview": ("git_cli", "github_cli", "resource_lease"),
    "grabowski_checkout_binding_identity_rebind_apply": (
        "git_cli",
        "github_cli",
        "resource_lease",
    ),
    "grabowski_checkout_retain": ("git_cli", "resource_lease"),
    "grabowski_checkout_archive": ("git_cli", "resource_lease"),
    "grabowski_checkout_cleanup": ("git_cli", "resource_lease"),
    "grabowski_checkout_uncertainty_status": ("resource_lease",),
    "grabowski_checkout_uncertainty_reconcile": ("git_cli", "resource_lease"),
    "grabowski_github": ("github_cli",),
    "grabowski_user_service": ("user_service_control",),
    "grabowski_tmux_list": ("tmux_interaction",),
    "grabowski_tmux_capture": ("tmux_interaction",),
    "grabowski_tmux_send": ("tmux_interaction",),
    "grabowski_process_list": ("process_inspect",),
    "grabowski_process_signal": ("process_signal",),
    "grabowski_ports": ("port_inspect",),
    "grabowski_privileged_action_reference": ("privileged_reference",),
    "grabowski_critical_user_data_inventory": ("power_execute",),
    "grabowski_critical_user_data_inventory_read": (),
    "grabowski_power_run": ("power_execute",),
    "grabowski_fleet_list": (),
    "grabowski_fleet_run": ("terminal_execute",),
    "grabowski_juno_status": ("terminal_execute",),
    "grabowski_juno_pair": ("terminal_execute",),
    "grabowski_juno_run": ("terminal_execute",),
    "ipad_bluetooth_scan": ("terminal_execute",),
    "ipad_bluetooth_inspect": ("terminal_execute",),
    "ipad_bluetooth_read": ("terminal_execute",),
    "ipad_native_permission_status": ("terminal_execute",),
    "ipad_native_permission_request": ("terminal_execute",),
    "ipad_capability_manifest": ("terminal_execute",),
    "ipad_storage_inventory": ("terminal_execute",),
    "ipad_storage_grant_status": ("terminal_execute",),
    "ipad_permission_probe": ("terminal_execute",),
    "ipad_file_stat": ("terminal_execute",),
    "ipad_directory_list": ("terminal_execute",),
    "ipad_file_read": ("terminal_execute",),
    "ipad_file_create": ("terminal_execute",),
    "ipad_file_replace": ("terminal_execute",),
    "grabowski_operation_list": ("terminal_execute",),
    "grabowski_operation_plan": ("terminal_execute",),
    "grabowski_operation_run": ("terminal_execute",),
    "grabowski_privileged_broker_status": (),
    "grabowski_task_start": ("durable_job",),
    "grabowski_task_routing_shadow_seal": ("durable_job",),
    "grabowski_task_status": ("durable_job",),
    "grabowski_task_logs": ("durable_job",),
    "grabowski_task_cancel": ("durable_job",),
    "grabowski_task_resume": ("durable_job",),
    "grabowski_task_list": ("durable_job",),
    "grabowski_chronik_outbox_import": ("durable_job",),
    "grabowski_chronik_knowledge_publish": ("durable_job",),
    "grabowski_chronik_full_search": ("durable_job",),
    "grabowski_chronik_history": ("durable_job",),
    "grabowski_operator_historical_recall": ("durable_job",),
    "grabowski_task_archive_list": ("file_read",),
    "grabowski_task_archive_read": ("file_read",),
    "grabowski_task_reconcile_check": ("durable_job",),
    "grabowski_task_reconcile_refresh": ("durable_job",),
    "grabowski_task_reconcile_resume": ("durable_job",),
    "grabowski_recovery_status": ("audit_verify",),
    "grabowski_recovery_server_probe": ("file_write", "secret_use", "terminal_execute"),
    "grabowski_recovery_provenance_assess": ("audit_verify",),
    "grabowski_recovery_provenance_repair": ("durable_job", "git_cli"),
    "grabowski_operator_blockade_status": ("audit_verify",),
    "grabowski_operator_blockade_engage": ("audit_verify", "file_write"),
    "grabowski_operator_blockade_disarm": ("audit_verify", "file_move"),
    "grabowski_operator_blockade_migrate_legacy": ("audit_verify", "file_move"),
    "grabowski_friction_record": ("friction_record",),
    "grabowski_friction_resolve": ("friction_record",),
    "grabowski_friction_summary": (),
    "grabowski_execution_shape": (),
    "grabowski_execution_outcome_record": ("friction_record",),
    "grabowski_execution_governor_summary": (),
    "grabowski_agent_bootstrap": (),
    "grabowski_call_shape_check": (),
    "grabowski_connector_transport_diagnostics": ("user_service_control",),
    "grabowski_operator_recall_export": (),
    "grabowski_context_fabric_plan": (),
    "grabowski_context_fabric_compose": (),
    "grabowski_context_fabric_explain": (),
    "grabowski_context_fabric_compare": (),
    "grabowski_host_capability_resolve": ("file_read",),
    "grabowski_systemkatalog_query": (),
    "grabowski_operational_guidance": ("bundle_registry",),
    "grabowski_resource_nonconflict_assess": ("resource_lease",),
    "grabowski_runtime_refresh_lease_release": ("resource_lease",),
    "grabowski_resource_reconcile_obsolete_path_leases": ("resource_lease",),
    "grabowski_resource_acquire": ("resource_lease",),
    "grabowski_resource_renew": ("resource_lease",),
    "grabowski_resource_release": ("resource_lease",),
    "grabowski_resource_inspect": ("resource_lease",),
    "grabowski_resource_list": ("resource_lease",),
    "grabowski_artifact_stat": ("artifact_transfer",),
    "grabowski_artifact_push": ("artifact_transfer",),
    "grabowski_artifact_pull": ("artifact_transfer",),
    "grabowski_text_artifact_publish": ("artifact_transfer",),
    "grabowski_text_artifact_read": ("artifact_transfer",),
    "grabowski_merge_delivery_record": ("artifact_transfer",),
    "grabowski_browser_worker_start": ("browser_worker",),
    "grabowski_browser_worker_stored_form_action": ("browser_worker",),
    "grabowski_browser_worker_semantic": ("browser_worker",),
    "grabowski_browser_worker_status": ("browser_worker",),
    "grabowski_browser_worker_stop": ("browser_worker",),
    "grabowski_browser_worker_list": ("browser_worker",),
    "grabowski_gui_worker_start": ("gui_worker",),
    "grabowski_gui_worker_status": ("gui_worker",),
    "grabowski_gui_worker_stop": ("gui_worker",),
    "grabowski_gui_worker_list": ("gui_worker",),
    "grabowski_bureau_acceptance_authenticate": ("bureau_mutation",),
    "grabowski_bureau_candidate_record": ("bureau_mutation",),
    "grabowski_bureau_candidate_assess": (),
    "grabowski_bureau_task_find": (),
    "grabowski_bureau_task_propose": ("bureau_mutation",),
    "grabowski_bureau_task_review": ("bureau_mutation",),
    "grabowski_bureau_task_publish_preview": (),
    "grabowski_bureau_task_publish": ("bureau_mutation", "resource_lease"),
    "grabowski_bureau_pickup_execute": ("bureau_mutation", "resource_lease"),
    "grabowski_bureau_pickup_status": (),
    "grabowski_bureau_pickup_release": ("bureau_mutation", "resource_lease"),
}

OPERATOR_CAPABILITY_REQUIREMENT_TOOLS = {
    "grabowski_service_logs",
    "grabowski_work_acquire",
    "grabowski_bureau_acceptance_authenticate",
    "grabowski_bureau_candidate_record",
    "grabowski_bureau_task_propose",
    "grabowski_bureau_task_review",
    "grabowski_bureau_task_publish",
    "grabowski_bureau_pickup_execute",
    "grabowski_bureau_pickup_release",
    "grabowski_text_artifact_publish",
    "grabowski_text_artifact_read",
    "grabowski_merge_delivery_record",
    "grabowski_host_capability_resolve",
    "grabowski_runtime_deploy_schedule",
    "grabowski_recovery_provenance_assess",
    "grabowski_recovery_provenance_repair",
    "grabowski_agent_workspace_create",
    "grabowski_agent_workspace_status",
    "grabowski_agent_workspace_attach",
    "grabowski_agent_workspace_collect",
    "grabowski_agent_workspace_adopt",
    "grabowski_agent_workspace_role_retry",
    "grabowski_agent_workspace_writer_handoff",
    "grabowski_agent_workspace_close",
    "grabowski_agent_workspace_observe",
    "grabowski_agent_workspace_optimize",
    "grabowski_agent_workspace_cleanup_plan",
    "grabowski_agent_workspace_reconcile_stale",
    "grabowski_agent_workspace_reconcile_idle_tmux",
    "grabowski_agent_workspace_cleanup",
    "grabowski_agent_competition_start",
    "grabowski_agent_competition_status",
    "grabowski_agent_competition_compare",
    "grabowski_terminal_run",
    "grabowski_job_start",
    "grabowski_job_status",
    "grabowski_job_notification_list",
    "grabowski_job_notification_ack",
    "grabowski_job_logs",
    "grabowski_job_cancel",
    "grabowski_git",
    "grabowski_git_branch",
    "grabowski_checkout_inventory",
    "grabowski_checkout_binding_reconciliation",
    "grabowski_checkout_binding_terminal_preview",
    "grabowski_checkout_binding_terminal_apply",
    "grabowski_checkout_binding_identity_rebind_preview",
    "grabowski_checkout_binding_identity_rebind_apply",
    "grabowski_checkout_retain",
    "grabowski_checkout_archive",
    "grabowski_checkout_cleanup",
    "grabowski_checkout_uncertainty_status",
    "grabowski_checkout_uncertainty_reconcile",
    "grabowski_github",
    "grabowski_user_service",
    "grabowski_tmux_list",
    "grabowski_tmux_capture",
    "grabowski_tmux_send",
    "grabowski_process_list",
    "grabowski_process_signal",
    "grabowski_ports",
    "grabowski_privileged_action_reference",
    "grabowski_critical_user_data_inventory",
    "grabowski_power_run",
    "grabowski_fleet_run",
    "grabowski_juno_status",
    "grabowski_juno_pair",
    "grabowski_juno_run",
    "ipad_bluetooth_scan",
    "ipad_bluetooth_inspect",
    "ipad_bluetooth_read",
    "ipad_native_permission_status",
    "ipad_native_permission_request",
    "ipad_capability_manifest",
    "ipad_storage_inventory",
    "ipad_storage_grant_status",
    "ipad_permission_probe",
    "ipad_file_stat",
    "ipad_directory_list",
    "ipad_file_read",
    "ipad_file_create",
    "ipad_file_replace",
    "grabowski_operation_list",
    "grabowski_operation_plan",
    "grabowski_operation_run",
    "grabowski_connector_transport_diagnostics",
    "grabowski_task_start",
    "grabowski_task_routing_shadow_seal",
    "grabowski_task_status",
    "grabowski_task_logs",
    "grabowski_task_cancel",
    "grabowski_task_resume",
    "grabowski_task_list",
    "grabowski_chronik_outbox_import",
    "grabowski_chronik_knowledge_publish",
    "grabowski_chronik_full_search",
    "grabowski_chronik_history",
    "grabowski_operator_historical_recall",
    "grabowski_task_reconcile_check",
    "grabowski_task_reconcile_refresh",
    "grabowski_task_reconcile_resume",
    "grabowski_resource_nonconflict_assess",
    "grabowski_runtime_refresh_lease_release",
    "grabowski_resource_reconcile_obsolete_path_leases",
    "grabowski_resource_acquire",
    "grabowski_resource_renew",
    "grabowski_resource_release",
    "grabowski_resource_inspect",
    "grabowski_resource_list",
    "grabowski_artifact_stat",
    "grabowski_artifact_push",
    "grabowski_artifact_pull",
    "grabowski_browser_worker_start",
    "grabowski_browser_worker_stored_form_action",
    "grabowski_browser_worker_semantic",
    "grabowski_browser_worker_status",
    "grabowski_browser_worker_stop",
    "grabowski_browser_worker_list",
    "grabowski_gui_worker_start",
    "grabowski_gui_worker_status",
    "grabowski_gui_worker_stop",
    "grabowski_gui_worker_list",
}
DEFAULT_SECRET_USE_TIMEOUT_SECONDS = 30
DEFAULT_SECRET_USE_OUTPUT_BYTES = 250_000
SECRET_FD_PLACEHOLDER = "{SECRET_FD_PATH}"
SHELL_EXECUTABLES = {"sh", "bash", "dash", "zsh", "ksh", "fish"}
SECRET_USE_ENV_ALLOWLIST = {
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "PATH",
    "TERM",
    "TZ",
}
FAILOVER_MUTATE_CAPABILITIES = frozenset(
    {
        "file_read",
        "audit_verify",
        "audit_read",
        "bureau_mutation",
        "maulwurf_recovery_control",
        "resource_lease",
        "process_inspect",
        "port_inspect",
    }
)


SESSION_RISK_LEVELS = ("low", "medium", "high")
SESSION_RISK_ORDER = {name: index for index, name in enumerate(SESSION_RISK_LEVELS)}
SESSION_ESCALATION_MAX_SECONDS = 7 * 24 * 60 * 60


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
SERVER_ONLY_CHILD_ENV_KEYS = frozenset(
    {
        "OTEL_EXPORTER_OTLP_HEADERS",
        "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
        "OTEL_EXPORTER_OTLP_METRICS_HEADERS",
        "OTEL_EXPORTER_OTLP_LOGS_HEADERS",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
        "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
        "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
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


def _server_child_environment(**updates: str) -> dict[str, str]:
    environment = dict(os.environ)
    for key in SERVER_ONLY_CHILD_ENV_KEYS:
        environment.pop(key, None)
    environment.update(updates)
    return environment


TOP_LEVEL_POLICY_FIELDS = {
    "version",
    "mode",
    "active_profile",
    "read_roots",
    "write_roots",
    "write_excluded_roots",
    "secret_roots",
    "browser_profile_roots",
    "secret_export_roots",
    "max_read_bytes",
    "max_write_bytes",
    "max_list_entries",
    "max_secret_use_output_bytes",
    "max_secret_use_seconds",
    "forbid_symlinks",
    "forbidden_components",
    "forbidden_file_patterns",
    "forbidden_capabilities",
    "forbidden_hosts",
    "allowed_grips",
    "max_risk_level",
    "capability_definitions",
    "profiles",
    "trusted_owner",
}
PROFILE_POLICY_FIELDS = {
    "description",
    "read_roots",
    "write_roots",
    "write_excluded_roots",
    "secret_roots",
    "browser_profile_roots",
    "secret_export_roots",
    "max_read_bytes",
    "max_write_bytes",
    "max_list_entries",
    "max_secret_use_output_bytes",
    "max_secret_use_seconds",
    "capabilities",
    "allowed_grips",
    "forbidden_hosts",
    "max_risk_level",
    "trusted_owner",
}
ROOT_LIST_FIELDS = {
    "read_roots",
    "write_roots",
    "write_excluded_roots",
    "secret_roots",
    "browser_profile_roots",
    "secret_export_roots",
}
V2_ONLY_POLICY_FIELDS = {
    "secret_roots",
    "browser_profile_roots",
    "secret_export_roots",
    "max_secret_use_output_bytes",
    "max_secret_use_seconds",
}
LIMIT_FIELDS = {
    "max_read_bytes",
    "max_write_bytes",
    "max_list_entries",
    "max_secret_use_output_bytes",
    "max_secret_use_seconds",
}
SECRET_REDACTIONS = grabowski_redaction.SECRET_REDACTIONS
_redact_sensitive_text = grabowski_redaction.redact_sensitive_text


def _deployment_manifest_path() -> Path:
    executable = Path(sys.executable)
    if executable.parent.name == "bin" and executable.parent.parent.name == ".venv":
        return executable.parent.parent.parent / "deployment-manifest.json"
    return Path(__file__).resolve().parent / "deployment-manifest.json"


DEPLOYMENT_MANIFEST = _deployment_manifest_path()
EXPECTED_STABLE_RUNTIME = HOME / ".local" / "share" / "grabowski-mcp"
DEPLOYMENT_PROTOCOL_VERSIONS = ("2026-07-28", "2025-06-18", "2025-03-26", "2024-11-05")
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_CONTRACT_BYTES = 64 * 1024
MAX_SNAPSHOT_BYTES = 16 * 1024 * 1024
MODULE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")

MCP_BRANDING_VARIANT_ENV = "GRABOWSKI_MCP_BRANDING_VARIANT"
DER_KLEINE_MAULWURF_BRANDING_VARIANT = "der-kleine-maulwurf"
LEGACY_KLEINER_MAULWURF_BRANDING_VARIANT = "kleiner-maulwurf"
DER_KLEINE_MAULWURF_APP_NAME = "der kleine maulwurf"


def _configured_mcp_branding():
    variant = os.environ.get(MCP_BRANDING_VARIANT_ENV, "").strip()
    if not variant:
        return None
    if variant not in {
        DER_KLEINE_MAULWURF_BRANDING_VARIANT,
        LEGACY_KLEINER_MAULWURF_BRANDING_VARIANT,
    }:
        raise RuntimeError(
            f"unsupported {MCP_BRANDING_VARIANT_ENV} value: {variant!r}"
        )

    from der_kleine_maulwurf_operator import mcp_icons

    return DER_KLEINE_MAULWURF_APP_NAME, mcp_icons()


_configured_branding = _configured_mcp_branding()
if _configured_branding is None:
    mcp = FastMCP(APP_NAME, instructions=AGENT_INSTRUCTIONS)
else:
    _configured_app_name, _configured_icons = _configured_branding
    mcp = FastMCP(
        _configured_app_name,
        instructions=AGENT_INSTRUCTIONS,
        icons=_configured_icons,
    )

READ_ANNOTATIONS = ToolAnnotations(
    title="Read local data",
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)
SECRET_REVEAL_ANNOTATIONS = ToolAnnotations(
    title="Reveal secret content",
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)
SECRET_USE_ANNOTATIONS = ToolAnnotations(
    title="Use a secret in a command",
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=True,
)
CREATE_ANNOTATIONS = ToolAnnotations(
    title="Create local text file",
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=False,
    openWorldHint=False,
)
REPLACE_ANNOTATIONS = ToolAnnotations(
    title="Replace local text file",
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=False,
)
REMOVE_ANNOTATIONS = ToolAnnotations(
    title="Remove local filesystem entry",
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=False,
)


def _load_policy() -> dict[str, Any]:
    try:
        raw = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise RuntimeError(f"Access policy missing: {POLICY_PATH}") from exc
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Access policy is invalid JSON: {exc}") from exc

    _validate_policy(raw)
    return raw


def _validate_string_list(
    value: Any,
    *,
    label: str,
    unique: bool = True,
) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise RuntimeError(f"Access policy {label} must be a list of strings")
    if any(not item for item in value):
        raise RuntimeError(f"Access policy {label} contains an empty string")
    if unique and len(value) != len(set(value)):
        raise RuntimeError(f"Access policy {label} contains duplicates")
    return value


def _validate_root_values(value: Any, *, label: str) -> None:
    roots = _validate_string_list(value, label=label)
    for root in roots:
        path = _policy_path(root)
        if not path.is_absolute():
            raise RuntimeError(
                f"Access policy {label} root must be absolute after expansion: {root}"
            )


def _validate_limit_value(value: Any, *, label: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise RuntimeError(f"Invalid access policy limit: {label}")


def _validate_capability_list(value: Any, *, label: str) -> None:
    capabilities = _validate_string_list(value, label=label)
    unknown = sorted(set(capabilities) - set(ALL_CAPABILITIES))
    if unknown:
        raise RuntimeError(f"Unknown access capabilities in {label}: {unknown}")


def _validate_allowed_grips(value: Any, *, label: str) -> None:
    grips = _validate_string_list(value, label=label)
    allowed = set(grabowski_grips.GRIP_SURFACE_ALLOWLIST) | {"*"}
    unknown = sorted(set(grips) - allowed)
    if unknown:
        raise RuntimeError(f"Unknown allowed grips in {label}: {unknown}")
    if "*" in grips and len(grips) != 1:
        raise RuntimeError(f"Access policy {label} may use '*' only by itself")


def _validate_forbidden_hosts(value: Any, *, label: str) -> None:
    hosts = _validate_string_list(value, label=label)
    for host in hosts:
        if any(ord(char) < 33 or ord(char) == 127 for char in host):
            raise RuntimeError(f"Access policy {label} contains an invalid host")
        if any(char in host for char in "/:@"):
            raise RuntimeError(f"Access policy {label} hosts must be bare hostnames")


def _validate_risk_level(value: Any, *, label: str) -> None:
    if value not in SESSION_RISK_ORDER:
        raise RuntimeError(
            f"Access policy {label} must be one of {list(SESSION_RISK_LEVELS)}"
        )


def _validate_policy(policy: Any) -> None:
    if not isinstance(policy, dict):
        raise RuntimeError("Access policy must be an object")

    unknown = sorted(set(policy) - TOP_LEVEL_POLICY_FIELDS)
    if unknown:
        raise RuntimeError(f"Unknown access policy fields: {unknown}")

    version = policy.get("version", 1)
    if (
        not isinstance(version, int)
        or isinstance(version, bool)
        or version not in {1, 2}
    ):
        raise RuntimeError("Access policy version must be 1 or 2")
    if version == 1 and V2_ONLY_POLICY_FIELDS & set(policy):
        raise RuntimeError("Typed secret/browser policy fields require version 2")

    required = {"read_roots", "write_roots", "max_read_bytes", "max_write_bytes"}
    if version == 2:
        required.update(
            {
                "write_excluded_roots",
                "secret_roots",
                "browser_profile_roots",
                "secret_export_roots",
                "max_list_entries",
                "forbid_symlinks",
                "forbidden_components",
                "forbidden_file_patterns",
                "forbidden_capabilities",
            }
        )
    missing = sorted(required.difference(policy))
    if missing:
        raise RuntimeError(f"Access policy missing keys: {missing}")

    if "mode" in policy and not isinstance(policy["mode"], str):
        raise RuntimeError("Access policy mode must be a string")
    if "active_profile" in policy and not isinstance(policy["active_profile"], str):
        raise RuntimeError("Access policy active_profile must be a string")
    if "trusted_owner" in policy and not isinstance(policy["trusted_owner"], bool):
        raise RuntimeError("Access policy trusted_owner must be a boolean")

    for key in ROOT_LIST_FIELDS:
        if key in policy:
            _validate_root_values(policy[key], label=key)

    for key in LIMIT_FIELDS:
        if key in policy:
            _validate_limit_value(policy[key], label=key)

    if "forbid_symlinks" in policy and not isinstance(policy["forbid_symlinks"], bool):
        raise RuntimeError("Access policy forbid_symlinks must be a boolean")

    for key in ("forbidden_components", "forbidden_file_patterns"):
        if key in policy:
            _validate_string_list(policy[key], label=key)

    if "forbidden_capabilities" in policy:
        _validate_capability_list(
            policy["forbidden_capabilities"],
            label="forbidden_capabilities",
        )
    if "allowed_grips" in policy:
        _validate_allowed_grips(policy["allowed_grips"], label="allowed_grips")
    if "forbidden_hosts" in policy:
        _validate_forbidden_hosts(policy["forbidden_hosts"], label="forbidden_hosts")
    if "max_risk_level" in policy:
        _validate_risk_level(policy["max_risk_level"], label="max_risk_level")

    definitions = policy.get("capability_definitions", {})
    if definitions is not None:
        if not isinstance(definitions, dict):
            raise RuntimeError("Access policy capability_definitions must be an object")
        unknown_definitions = sorted(set(definitions) - set(ALL_CAPABILITIES))
        if unknown_definitions:
            raise RuntimeError(f"Unknown capability definitions: {unknown_definitions}")
        if not all(isinstance(value, str) and value for value in definitions.values()):
            raise RuntimeError("Capability definitions must be non-empty strings")

    profiles = policy.get("profiles")
    if profiles is None:
        return
    if not isinstance(profiles, dict) or not profiles:
        raise RuntimeError("Access policy profiles must be a non-empty object")
    active = policy.get("active_profile", policy.get("mode"))
    if not isinstance(active, str) or active not in profiles:
        raise RuntimeError(f"Active access profile is not defined: {active!r}")

    for name, profile in profiles.items():
        if not isinstance(name, str) or not name:
            raise RuntimeError("Access profile names must be non-empty strings")
        if not isinstance(profile, dict):
            raise RuntimeError(f"Access profile is not an object: {name}")
        unknown_profile = sorted(set(profile) - PROFILE_POLICY_FIELDS)
        if unknown_profile:
            raise RuntimeError(
                f"Unknown access profile fields in {name}: {unknown_profile}"
            )
        if version == 1 and V2_ONLY_POLICY_FIELDS & set(profile):
            raise RuntimeError(
                f"Typed secret/browser profile fields require version 2: {name}"
            )
        if version == 2:
            profile_required = {
                "description",
                "read_roots",
                "write_roots",
                "write_excluded_roots",
                "secret_roots",
                "browser_profile_roots",
                "secret_export_roots",
                "capabilities",
            }
            missing_profile = sorted(profile_required.difference(profile))
            if missing_profile:
                raise RuntimeError(
                    f"Access profile {name} missing fields: {missing_profile}"
                )
        if "description" in profile and not isinstance(profile["description"], str):
            raise RuntimeError(f"Access profile {name} description must be a string")
        if "trusted_owner" in profile and not isinstance(
            profile["trusted_owner"], bool
        ):
            raise RuntimeError(f"Access profile {name} trusted_owner must be a boolean")
        for key in ROOT_LIST_FIELDS:
            if key in profile:
                _validate_root_values(profile[key], label=f"profile {name} {key}")
        for key in LIMIT_FIELDS:
            if key in profile:
                _validate_limit_value(profile[key], label=f"profile {name} {key}")
        if "capabilities" in profile:
            _validate_capability_list(
                profile["capabilities"],
                label=f"profile {name} capabilities",
            )
            capabilities = set(profile["capabilities"])
            if name == "failover-mutate":
                if profile.get("trusted_owner") is not False:
                    raise RuntimeError(
                        "Access profile failover-mutate must explicitly disable trusted_owner"
                    )
                if capabilities != FAILOVER_MUTATE_CAPABILITIES:
                    raise RuntimeError(
                        "Access profile failover-mutate capabilities must match the fixed G6.5 contract"
                    )
            if capabilities & {
                "secret_inspect",
                "secret_reveal",
                "secret_use",
                "secret_export",
            }:
                if not _profile_root_values(policy, profile, "secret_roots"):
                    raise RuntimeError(
                        f"Access profile {name} enables secret capabilities "
                        "without secret_roots"
                    )
            if "secret_export" in capabilities and not _profile_root_values(
                policy,
                profile,
                "secret_export_roots",
            ):
                raise RuntimeError(
                    f"Access profile {name} enables secret_export without "
                    "secret_export_roots"
                )
            if "browser_profile_read" in capabilities and not _profile_root_values(
                policy,
                profile,
                "browser_profile_roots",
            ):
                raise RuntimeError(
                    f"Access profile {name} enables browser_profile_read without "
                    "browser_profile_roots"
                )
        if "allowed_grips" in profile:
            _validate_allowed_grips(
                profile["allowed_grips"], label=f"profile {name} allowed_grips"
            )
        if "forbidden_hosts" in profile:
            _validate_forbidden_hosts(
                profile["forbidden_hosts"], label=f"profile {name} forbidden_hosts"
            )
        if "max_risk_level" in profile:
            _validate_risk_level(
                profile["max_risk_level"], label=f"profile {name} max_risk_level"
            )


def _profile_root_values(
    policy: dict[str, Any],
    profile: dict[str, Any],
    key: str,
) -> list[str]:
    value = profile.get(key, policy.get(key, []))
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str) and item]


def _legacy_profile(policy: dict[str, Any]) -> dict[str, Any]:
    forbidden = set(policy.get("forbidden_capabilities", []))
    return {
        "name": policy.get("mode", "bounded-read-write"),
        "read_roots": policy.get("read_roots", []),
        "write_roots": policy.get("write_roots", []),
        "write_excluded_roots": policy.get("write_excluded_roots", []),
        "secret_roots": policy.get("secret_roots", []),
        "browser_profile_roots": policy.get("browser_profile_roots", []),
        "secret_export_roots": policy.get("secret_export_roots", []),
        "max_read_bytes": policy.get("max_read_bytes"),
        "max_write_bytes": policy.get("max_write_bytes"),
        "max_list_entries": policy.get("max_list_entries"),
        "max_secret_use_output_bytes": policy.get(
            "max_secret_use_output_bytes",
            DEFAULT_SECRET_USE_OUTPUT_BYTES,
        ),
        "max_secret_use_seconds": policy.get(
            "max_secret_use_seconds",
            DEFAULT_SECRET_USE_TIMEOUT_SECONDS,
        ),
        "capabilities": [
            capability
            for capability in BASE_CAPABILITIES
            if capability not in forbidden
        ],
        "allowed_grips": policy.get("allowed_grips", ["*"]),
        "forbidden_hosts": policy.get("forbidden_hosts", []),
        "max_risk_level": policy.get("max_risk_level", "high"),
        "trusted_owner": bool(policy.get("trusted_owner", False)),
    }


def _active_profile(policy: dict[str, Any]) -> dict[str, Any]:
    profiles = policy.get("profiles")
    if not isinstance(profiles, dict):
        return _legacy_profile(policy)

    active = policy.get("active_profile", policy.get("mode"))
    if not isinstance(active, str) or active not in profiles:
        raise RuntimeError(f"Active access profile is not defined: {active!r}")
    profile = profiles[active]
    if not isinstance(profile, dict):
        raise RuntimeError(f"Access profile is not an object: {active}")
    return {"name": active, **profile}


def _trusted_owner_enabled(policy: dict[str, Any] | None = None) -> bool:
    source = _load_policy() if policy is None else policy
    profile = _active_profile(source)
    return bool(profile.get("trusted_owner", source.get("trusted_owner", False)))


def _profile_values(policy: dict[str, Any], key: str) -> Any:
    profile = _active_profile(policy)
    if key in profile:
        return profile[key]
    return policy.get(key)


def _profile_string_list(
    policy: dict[str, Any], key: str, default: list[str]
) -> list[str]:
    value = _profile_values(policy, key)
    if value is None:
        return list(default)
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise RuntimeError(f"Access policy {key} must be a list of strings")
    return value


def _profile_risk_level(policy: dict[str, Any]) -> str:
    value = _profile_values(policy, "max_risk_level") or "high"
    if value not in SESSION_RISK_ORDER:
        raise RuntimeError("Access policy max_risk_level is invalid")
    return value


def _session_profile_contract(policy: dict[str, Any] | None = None) -> dict[str, Any]:
    source = _load_policy() if policy is None else policy
    profile = _active_profile(source)
    allowed_grips = _profile_string_list(source, "allowed_grips", ["*"])
    forbidden_hosts = _profile_string_list(source, "forbidden_hosts", [])
    max_risk_level = _profile_risk_level(source)
    return {
        "profile": profile["name"],
        "read_roots": _profile_values(source, "read_roots") or [],
        "write_roots": _profile_values(source, "write_roots") or [],
        "allowed_grips": allowed_grips,
        "forbidden_hosts": forbidden_hosts,
        "max_risk_level": max_risk_level,
        "does_not_establish": [
            "automatic_high_impact_authority",
            "host_reachability",
            "grip_execution_success",
        ],
    }


def _risk_allowed(risk: str, max_risk_level: str) -> bool:
    return SESSION_RISK_ORDER[risk] <= SESSION_RISK_ORDER[max_risk_level]


def _session_grip_policy_decision(
    name: str,
    parameters: dict[str, Any] | None = None,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    source = _load_policy() if policy is None else policy
    contract = _session_profile_contract(source)
    allowed_grips = set(contract["allowed_grips"])
    risk = grabowski_grips.grip_risk_level(name)
    allowed_by_name = "*" in allowed_grips or name in allowed_grips
    allowed_by_risk = _risk_allowed(risk, contract["max_risk_level"])
    profile_trusted_owner = (
        isinstance(source.get("profiles"), dict)
        and _active_profile(source).get("trusted_owner") is True
    )
    escalation_required = risk == "high" and not profile_trusted_owner
    escalation_valid = True
    escalation_error = None
    if escalation_required:
        try:
            _validate_session_escalation((parameters or {}).get("session_escalation"))
        except RuntimeError as exc:
            escalation_valid = False
            escalation_error = str(exc)
    return {
        "allowed": allowed_by_name and allowed_by_risk and escalation_valid,
        "grip": name,
        "risk": risk,
        "allowed_by_name": allowed_by_name,
        "allowed_by_risk": allowed_by_risk,
        "escalation_required": escalation_required,
        "escalation_valid": escalation_valid,
        "escalation_error": escalation_error,
        "session_profile": contract,
    }


def _validate_session_escalation(value: Any) -> None:
    if not isinstance(value, dict):
        raise RuntimeError(
            "session_escalation is required for high-risk grip execution"
        )
    required = {"target", "reason", "expires_at_unix"}
    missing = sorted(required - set(value))
    if missing:
        raise RuntimeError(f"session_escalation missing fields: {missing}")
    if not isinstance(value.get("target"), (str, dict)) or not value.get("target"):
        raise RuntimeError("session_escalation.target must be non-empty")
    if not isinstance(value.get("reason"), str) or not value.get("reason").strip():
        raise RuntimeError("session_escalation.reason must be non-empty")
    expires = value.get("expires_at_unix")
    if isinstance(expires, bool):
        raise RuntimeError("session_escalation.expires_at_unix must be an integer")
    if isinstance(expires, float):
        if not expires.is_integer():
            raise RuntimeError("session_escalation.expires_at_unix must be an integer")
        expires = int(expires)
    elif not isinstance(expires, int):
        raise RuntimeError("session_escalation.expires_at_unix must be an integer")
    now = int(time.time())
    if expires <= now:
        raise RuntimeError("session_escalation.expires_at_unix is expired")
    if expires > now + SESSION_ESCALATION_MAX_SECONDS:
        raise RuntimeError(
            "session_escalation.expires_at_unix is too far in the future"
        )
    has_recovery = isinstance(value.get("recovery"), dict) and bool(value["recovery"])
    has_irreversibility = isinstance(value.get("irreversibility"), dict) and bool(
        value["irreversibility"]
    )
    if not (has_recovery or has_irreversibility):
        raise RuntimeError(
            "session_escalation requires recovery or irreversibility metadata"
        )


CAPTAIN_TRANSPORT_MAX_EXACT_INTEGER = 2**53


def _captain_transport_clone(value: Any) -> Any:
    if isinstance(value, list):
        return [_captain_transport_clone(item) for item in value]
    if isinstance(value, dict):
        return {key: _captain_transport_clone(item) for key, item in value.items()}
    return value


def _normalize_captain_transport_mapping_integers(
    mapping: Any, fields: tuple[str, ...]
) -> None:
    if not isinstance(mapping, dict):
        return
    for field in fields:
        value = mapping.get(field)
        if (
            isinstance(value, float)
            and value.is_integer()
            and abs(value) <= CAPTAIN_TRANSPORT_MAX_EXACT_INTEGER
        ):
            mapping[field] = int(value)


def _normalize_captain_transport_integer_fields(value: Any) -> Any:
    """Restore only contract-defined Captain integers after JSON float transport.

    The transport may decode nested JSON integers as exact integral floats.
    Normalize only structural fields whose Captain/MCP contracts require integers;
    free-form actor/context/status details retain their original numeric semantics.
    Non-integral, non-finite and out-of-range values remain unchanged and therefore
    fail the downstream strict contract normally.
    """

    normalized = _captain_transport_clone(value)
    if not isinstance(normalized, dict):
        return normalized

    _normalize_captain_transport_mapping_integers(normalized, ("delay_seconds",))

    actions = normalized.get("actions")
    if isinstance(actions, list):
        for action in actions:
            if not isinstance(action, dict):
                continue
            _normalize_captain_transport_mapping_integers(action.get("target"), ("pr",))
            _normalize_captain_transport_mapping_integers(
                action.get("scope"), ("max_targets",)
            )

    _normalize_captain_transport_mapping_integers(
        normalized.get("status_projection"),
        (
            "schema_version",
            "pr",
            "pull_request",
            "review_policy_version",
            "material_findings_remaining",
            "minimum_review_iterations",
            "actual_review_iterations",
            "unresolved_review_threads",
        ),
    )
    _normalize_captain_transport_mapping_integers(
        normalized.get("review_evidence"),
        (
            "schema_version",
            "pr",
            "review_policy_version",
            "actual_review_iterations",
            "minimum_review_iterations",
            "finding_count",
            "material_findings_after_first_review",
            "material_findings_remaining",
        ),
    )

    codex = normalized.get("codex_review_evidence")
    _normalize_captain_transport_mapping_integers(
        codex, ("schema_version", "pr", "exit_code", "finding_count")
    )
    if isinstance(codex, dict):
        _normalize_captain_transport_mapping_integers(
            codex.get("completion"), ("comment_id", "review_id")
        )
        _normalize_captain_transport_mapping_integers(
            codex.get("request"), ("comment_id",)
        )
        _normalize_captain_transport_mapping_integers(
            codex.get("policy"), ("minimum_self_review_iterations",)
        )

    _normalize_captain_transport_mapping_integers(
        normalized.get("codex_review_exception"), ("schema_version", "pr")
    )
    _normalize_captain_transport_mapping_integers(
        normalized.get("execution_intent"), ("schema_version",)
    )
    _normalize_captain_transport_mapping_integers(
        normalized.get("saga_run_ref"), ("schema_version",)
    )
    _normalize_captain_transport_mapping_integers(
        normalized.get("session_escalation"), ("expires_at_unix",)
    )
    return normalized


def _host_candidates_from_token(token: str) -> set[str]:
    candidates: set[str] = set()
    parsed = urllib.parse.urlparse(token)
    if parsed.hostname:
        candidates.add(parsed.hostname.lower())
    if ":" in token and "/" not in token.split(":", 1)[0]:
        left = token.split(":", 1)[0]
        if "@" in left:
            left = left.rsplit("@", 1)[1]
        if left and not left.startswith("-"):
            candidates.add(left.lower())
    if "@" in token and "/" not in token:
        candidates.add(token.rsplit("@", 1)[1].lower())
    if re.fullmatch(r"[A-Za-z0-9_.-]+", token) and "." in token:
        candidates.add(token.lower())
    return candidates


def _token_matches_forbidden_host(token: str, forbidden: set[str]) -> str | None:
    normalized = token.lower()
    if normalized in forbidden:
        return normalized
    candidates = _host_candidates_from_token(token)
    blocked = sorted(candidates & forbidden)
    return blocked[0] if blocked else None


def _reject_forbidden_hosts_in_argv(
    argv: list[str], *, policy: dict[str, Any] | None = None
) -> None:
    source_policy = policy or _load_policy()
    forbidden = {
        host.lower()
        for host in _profile_string_list(source_policy, "forbidden_hosts", [])
    }
    if not forbidden:
        return
    for token in argv:
        blocked = _token_matches_forbidden_host(token, forbidden)
        if blocked:
            raise PermissionError(f"Forbidden host in command arguments: {blocked}")


def _policy_limit(policy: dict[str, Any], key: str) -> int:
    value = _profile_values(policy, key)
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise RuntimeError(f"Invalid access policy limit: {key}")
    return value


def _effective_capabilities(policy: dict[str, Any]) -> set[str]:
    profile = _active_profile(policy)
    capabilities = profile.get("capabilities")
    if not isinstance(capabilities, list):
        capabilities = _legacy_profile(policy)["capabilities"]
    forbidden = set(policy.get("forbidden_capabilities", []))
    return {
        capability
        for capability in capabilities
        if isinstance(capability, str) and capability not in forbidden
    }


def _root_values(policy: dict[str, Any], key: str) -> list[str]:
    values = _profile_values(policy, key) or []
    if not isinstance(values, list):
        raise RuntimeError(f"Access policy {key} must be a list")
    return [value for value in values if isinstance(value, str) and value]


def _configured_roots(key: str, policy: dict[str, Any] | None = None) -> list[Path]:
    source = _load_policy() if policy is None else policy
    return [
        _policy_path(value).resolve(strict=False) for value in _root_values(source, key)
    ]


def _secret_root_values(policy: dict[str, Any]) -> list[str]:
    return _root_values(policy, "secret_roots")


def _browser_profile_root_values(policy: dict[str, Any]) -> list[str]:
    return _root_values(policy, "browser_profile_roots")


def _secret_export_root_values(policy: dict[str, Any]) -> list[str]:
    return _root_values(policy, "secret_export_roots")


def _secret_roots(policy: dict[str, Any] | None = None) -> list[Path]:
    return _configured_roots("secret_roots", policy)


def _browser_profile_roots(policy: dict[str, Any] | None = None) -> list[Path]:
    return _configured_roots("browser_profile_roots", policy)


def _secret_export_roots(policy: dict[str, Any] | None = None) -> list[Path]:
    return _configured_roots("secret_export_roots", policy)


def _path_is_secret(path: Path, policy: dict[str, Any] | None = None) -> bool:
    return _is_within(path, _secret_roots(policy))


def _path_is_browser_profile(path: Path, policy: dict[str, Any] | None = None) -> bool:
    return _is_within(path, _browser_profile_roots(policy))


def _path_is_sensitive(path: Path, policy: dict[str, Any] | None = None) -> bool:
    return _path_is_secret(path, policy) or _path_is_browser_profile(path, policy)


def _effective_operator_capabilities(policy: dict[str, Any]) -> set[str]:
    forbidden = set(policy.get("forbidden_capabilities", []))
    profiles = policy.get("profiles")
    if isinstance(profiles, dict):
        profile = _active_profile(policy)
        raw = profile.get("capabilities", [])
        capabilities = {item for item in raw if isinstance(item, str)}
    else:
        capabilities = set(OPERATOR_CAPABILITIES)
    return {
        capability
        for capability in capabilities
        if capability in OPERATOR_CAPABILITIES and capability not in forbidden
    }


def _effective_capabilities_for_tool(tool: str, policy: dict[str, Any]) -> set[str]:
    effective = set(_effective_capabilities(policy))
    if tool in OPERATOR_CAPABILITY_REQUIREMENT_TOOLS:
        effective |= _effective_operator_capabilities(policy)
    return effective


def _capability_requirement_summary(
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    source = _load_policy() if policy is None else policy
    missing: list[dict[str, Any]] = []
    registered_requirements = {
        tool: required
        for tool, required in TOOL_CAPABILITY_REQUIREMENTS.items()
        if tool not in STAGED_UNPUBLISHED_TOOL_NAMES
    }
    guarded = {
        tool: required
        for tool, required in registered_requirements.items()
        if required
    }
    for tool, required in sorted(guarded.items()):
        effective = _effective_capabilities_for_tool(tool, source)
        missing_capabilities = [
            capability for capability in required if capability not in effective
        ]
        if missing_capabilities:
            missing.append(
                {
                    "tool": tool,
                    "missing_capabilities": missing_capabilities,
                }
            )
    return {
        "known_tool_requirements": len(TOOL_CAPABILITY_REQUIREMENTS),
        "registered_tool_requirements": len(registered_requirements),
        "staged_unpublished_tools": sorted(STAGED_UNPUBLISHED_TOOL_NAMES),
        "guarded_tool_requirements": len(guarded),
        "operator_semantics_tool_count": len(
            OPERATOR_CAPABILITY_REQUIREMENT_TOOLS - STAGED_UNPUBLISHED_TOOL_NAMES
        ),
        "unguarded_registered_tools": [
            tool
            for tool, required in sorted(registered_requirements.items())
            if not required
        ],
        "missing_enabled_requirements": missing,
        "missing_count": len(missing),
        "does_not_establish": [
            "tool_behavior_correctness",
            "successful_execution",
            "runtime_client_snapshot_freshness",
        ],
    }


def _require_capability(capability: str) -> None:
    policy = _load_policy()
    if capability not in _effective_capabilities(policy):
        raise PermissionError(f"Access capability is not enabled: {capability}")


def _canonical_marker_contract() -> tuple[int, int, bool]:
    # Tests may bind the canonical path to an owner-private fixture. Production
    # always uses the immutable absolute constant and therefore the root-owned
    # authority contract.
    if KILL_SWITCH_PATH == CANONICAL_KILL_SWITCH_PATH:
        return BLOCKADE_AUTHORITY_UID, BLOCKADE_MARKER_MODE, False
    return os.getuid(), 0o600, True


def _observe_blockade_marker(
    marker_path: Path,
    *,
    label: str,
    expected_uid: int,
    expected_mode: int,
    require_private_parent: bool,
    host: str,
) -> tuple[list[blockade_policy.BlockadeRecord], dict[str, Any]]:
    records: list[blockade_policy.BlockadeRecord] = []
    diagnostic: dict[str, Any] = {
        "label": label,
        "path": str(marker_path),
        "present": marker_path.exists() or marker_path.is_symlink(),
        "source": None,
        "error": None,
        "marker_file_sha256": None,
        "marker_record_sha256": None,
    }
    if not diagnostic["present"]:
        return records, diagnostic
    try:
        snapshot = blockade_store.read_blockade_marker(
            marker_path,
            expected_marker_path=marker_path,
            expected_uid=expected_uid,
            expected_mode=expected_mode,
            require_private_parent=require_private_parent,
        )
    except Exception as exc:
        try:
            metadata = os.lstat(marker_path)
        except OSError as observation_error:
            identity = {
                "strict_error": type(exc).__name__,
                "lstat_error": type(observation_error).__name__,
                "path": str(marker_path),
                "label": label,
            }
            digest = hashlib.sha256(
                json.dumps(identity, sort_keys=True, separators=(",", ":")).encode(
                    "utf-8"
                )
            ).hexdigest()
            engaged_at = datetime.fromtimestamp(0, timezone.utc)
            diagnostic["source"] = f"{label}_observation_uncertain"
            diagnostic["error"] = (
                f"{type(exc).__name__}: {exc}; "
                f"{type(observation_error).__name__}: {observation_error}"
            )[:500]
        else:
            identity = {
                "device": metadata.st_dev,
                "inode": metadata.st_ino,
                "mode": metadata.st_mode,
                "nlink": metadata.st_nlink,
                "uid": metadata.st_uid,
                "gid": metadata.st_gid,
                "size": metadata.st_size,
                "mtime_ns": metadata.st_mtime_ns,
                "ctime_ns": metadata.st_ctime_ns,
                "label": label,
            }
            digest = hashlib.sha256(
                json.dumps(identity, sort_keys=True, separators=(",", ":")).encode(
                    "utf-8"
                )
            ).hexdigest()
            engaged_at = datetime.fromtimestamp(metadata.st_ctime, timezone.utc)
            diagnostic["source"] = f"{label}_unsafe_file"
            diagnostic["error"] = f"{type(exc).__name__}: {exc}"[:500]
        records.append(
            blockade_policy.legacy_marker_record(
                marker_path=str(marker_path),
                marker_sha256=digest,
                engaged_at=engaged_at,
                host=host,
            )
        )
        diagnostic["marker_file_sha256"] = digest
        return records, diagnostic
    records.append(snapshot.record)
    diagnostic["source"] = f"{label}_typed"
    diagnostic["marker_file_sha256"] = snapshot.file_sha256
    diagnostic["marker_record_sha256"] = snapshot.record_sha256
    return records, diagnostic


def _operator_blockade_records() -> tuple[
    tuple[blockade_policy.BlockadeRecord, ...], dict[str, Any]
]:
    records: list[blockade_policy.BlockadeRecord] = []
    diagnostics: dict[str, Any] = {
        "marker_error": None,
        "marker_source": None,
        "canonical": None,
        "legacy": None,
    }
    host = platform.node() or "unknown-host"
    env_value = os.environ.get("GRABOWSKI_OPERATOR_KILL_SWITCH", "")
    env_engaged = env_value.lower() in {"1", "true", "yes", "on"}
    if env_engaged:
        records.append(
            blockade_policy.environment_stop_record(
                value_sha256=hashlib.sha256(env_value.encode("utf-8")).hexdigest(),
                engaged_at=datetime.fromtimestamp(0, timezone.utc),
                host=host,
            )
        )

    canonical_uid, canonical_mode, canonical_private = _canonical_marker_contract()
    canonical_records, canonical_diagnostic = _observe_blockade_marker(
        KILL_SWITCH_PATH,
        label="canonical",
        expected_uid=canonical_uid,
        expected_mode=canonical_mode,
        require_private_parent=canonical_private,
        host=host,
    )
    records.extend(canonical_records)
    diagnostics["canonical"] = canonical_diagnostic

    if LEGACY_KILL_SWITCH_PATH != KILL_SWITCH_PATH:
        legacy_records, legacy_diagnostic = _observe_blockade_marker(
            LEGACY_KILL_SWITCH_PATH,
            label="legacy",
            expected_uid=os.getuid(),
            expected_mode=0o600,
            require_private_parent=True,
            host=host,
        )
        records.extend(legacy_records)
        diagnostics["legacy"] = legacy_diagnostic
    else:
        diagnostics["legacy"] = {
            "label": "legacy",
            "path": str(LEGACY_KILL_SWITCH_PATH),
            "present": False,
            "source": "same_as_canonical",
            "error": None,
        }

    observed = [
        item
        for item in (diagnostics["canonical"], diagnostics["legacy"])
        if isinstance(item, dict) and item.get("present")
    ]
    sources = [str(item.get("source")) for item in observed if item.get("source")]
    errors = [str(item.get("error")) for item in observed if item.get("error")]
    diagnostics["marker_source"] = "+".join(sources) if sources else None
    diagnostics["marker_error"] = "; ".join(errors)[:1000] if errors else None
    return tuple(records), diagnostics


def _kill_switch_state() -> dict[str, Any]:
    records, diagnostics = _operator_blockade_records()
    active = tuple(record for record in records if record.active_at())
    postures = [record.posture for record in active]
    effective = (
        max(postures, key=blockade_policy.POSTURE_ORDER.__getitem__)
        if postures
        else None
    )
    globally_engaged = any(
        record.scope.kind == "global"
        and record.posture in {"mutation_freeze", "hard_stop"}
        for record in active
    )
    return {
        "engaged": globally_engaged,
        "present": bool(active),
        "environment": any(record.source == "environment" for record in active),
        "path": str(KILL_SWITCH_PATH),
        "path_exists": KILL_SWITCH_PATH.exists() or KILL_SWITCH_PATH.is_symlink(),
        "canonical_path": str(KILL_SWITCH_PATH),
        "canonical_path_exists": KILL_SWITCH_PATH.exists()
        or KILL_SWITCH_PATH.is_symlink(),
        "legacy_path": str(LEGACY_KILL_SWITCH_PATH),
        "legacy_path_exists": (
            LEGACY_KILL_SWITCH_PATH.exists() or LEGACY_KILL_SWITCH_PATH.is_symlink()
        ),
        "effective_posture": effective,
        "records": [record.to_mapping() for record in active],
        "record_sha256s": [record.sha256 for record in active],
        "diagnostics": diagnostics,
    }


def _require_valid_audit_chain() -> None:
    audit = _verify_audit_log(AUDIT_LOG)
    if not audit["valid"]:
        raise RuntimeError(f"Audit log verification failed: {audit['error']}")


def _require_blockade_allows_mutation(
    capability: str,
    *,
    path: str | None = None,
    task_id: str | None = None,
    owner_id: str | None = None,
    repo: str | None = None,
    service: str | None = None,
    host: str | None = None,
    fresh_preflight: bool = False,
    allow_blockade_lifecycle: bool = False,
    opaque_command: bool = False,
) -> None:
    if not isinstance(opaque_command, bool):
        raise ValueError("opaque_command must be boolean")
    if allow_blockade_lifecycle and path not in {
        str(KILL_SWITCH_PATH),
        str(LEGACY_KILL_SWITCH_PATH),
    }:
        raise PermissionError("blockade lifecycle authority is marker-path bound")
    records, _diagnostics = _operator_blockade_records()
    if opaque_command:
        strong_opaque_scopes = sorted(
            {
                f"{record.scope.kind}:{record.scope.value}"
                for record in records
                if record.active_at()
                and record.scope.kind in {"path", "repo"}
                and record.posture
                in {"preflight_required", "mutation_freeze", "hard_stop"}
            }
        )
        if strong_opaque_scopes:
            raise PermissionError(
                "opaque command execution cannot prove isolation from active "
                "path/repo blockades: " + ",".join(strong_opaque_scopes)
            )
    decision = blockade_policy.evaluate_blockades(
        records,
        blockade_policy.ActionContext(
            action_class="mutate",
            path=path,
            capability=capability,
            task_id=task_id,
            owner_id=owner_id,
            repo=repo,
            service=service,
            host=host or platform.node() or "unknown-host",
            fresh_preflight=fresh_preflight,
        ),
    )
    if not decision.allowed:
        raise PermissionError(
            "Grabowski operator kill switch/blockade denies mutation: "
            + ",".join(decision.reasons)
        )


def _require_mutations_enabled(
    capability: str,
    *,
    path: str | None = None,
    task_id: str | None = None,
    owner_id: str | None = None,
    repo: str | None = None,
    service: str | None = None,
    host: str | None = None,
    fresh_preflight: bool = False,
    allow_blockade_lifecycle: bool = False,
    opaque_command: bool = False,
) -> None:
    _require_capability(capability)
    _require_blockade_allows_mutation(
        capability,
        path=path,
        task_id=task_id,
        owner_id=owner_id,
        repo=repo,
        service=service,
        host=host,
        fresh_preflight=fresh_preflight,
        allow_blockade_lifecycle=allow_blockade_lifecycle,
        opaque_command=opaque_command,
    )
    _require_valid_audit_chain()


def _policy_path(value: str) -> Path:
    if not isinstance(value, str) or not value:
        raise RuntimeError("Configured policy path must be a non-empty string")
    return Path(value.replace("${HOME}", str(HOME))).expanduser()


def _roots(kind: str, *, ignore_missing: bool = False) -> list[Path]:
    policy = _load_policy()
    values = _profile_values(policy, f"{kind}_roots")
    roots: list[Path] = []
    for value in values:
        configured = _policy_path(value)
        try:
            root = configured.resolve(strict=True)
        except FileNotFoundError:
            if ignore_missing:
                continue
            raise
        if not root.is_dir():
            raise RuntimeError(f"Configured {kind} root is not a directory: {root}")
        roots.append(root)
    return roots


def _is_within(path: Path, roots: list[Path]) -> bool:
    return any(path == root or root in path.parents for root in roots)


def _operator_browser_profile_root_path() -> Path:
    root = OPERATOR_BROWSER_PROFILE_ROOT.expanduser()
    if not root.is_absolute():
        raise RuntimeError("managed operator browser profile root must be absolute")
    return Path(os.path.abspath(root))


def _is_operator_browser_profile_path(path: Path) -> bool:
    root = _operator_browser_profile_root_path()
    return path == root or root in path.parents


def _excluded_roots(kind: str) -> list[Path]:
    policy = _load_policy()
    values = _profile_values(policy, f"{kind}_excluded_roots") or []
    roots: list[Path] = []

    for value in values:
        root = _policy_path(value).resolve(strict=True)
        if not root.is_dir():
            raise RuntimeError(
                f"Configured {kind} excluded root is not a directory: {root}"
            )
        roots.append(root)

    return roots


def _reject_sensitive(path: Path) -> None:
    policy = _load_policy()
    if _trusted_owner_enabled(policy):
        return
    forbidden_components = set(policy.get("forbidden_components", []))
    forbidden_patterns = list(policy.get("forbidden_file_patterns", []))

    for component in path.parts:
        if component in forbidden_components:
            raise PermissionError(f"Forbidden path component: {component}")

    name = path.name
    for pattern in forbidden_patterns:
        if fnmatch(name, pattern):
            raise PermissionError(f"Forbidden file pattern: {pattern}")


def _reject_symlink_components(path: Path, allow_missing_leaf: bool = False) -> None:
    policy = _load_policy()
    if not policy.get("forbid_symlinks", True):
        return

    current = Path(path.anchor)
    parts = path.parts[1:]
    for index, part in enumerate(parts):
        current = current / part
        is_leaf = index == len(parts) - 1
        if current.is_symlink():
            raise PermissionError(f"Symlink paths are forbidden: {current}")
        if not current.exists():
            if allow_missing_leaf and is_leaf:
                return
            raise FileNotFoundError(str(current))


def _absolute_candidate(raw_path: str) -> Path:
    candidate = Path(raw_path).expanduser()
    if not candidate.is_absolute():
        raise ValueError("Path must be absolute")
    _reject_sensitive(candidate)
    return candidate


def _resolve_existing(raw_path: str, kind: str) -> Path:
    candidate = _absolute_candidate(raw_path)
    _reject_symlink_components(candidate)
    resolved = candidate.resolve(strict=True)
    if not _is_within(resolved, _roots(kind)):
        raise PermissionError(f"Path is outside configured {kind} roots: {resolved}")
    if _path_is_sensitive(resolved) and not _trusted_owner_enabled():
        raise PermissionError(
            "Path is inside configured secret/browser roots; use dedicated tools."
        )
    return resolved


def _resolve_missing_write_target(candidate: Path) -> Path:
    missing_parts: list[str] = []
    ancestor = candidate
    while not ancestor.exists() and not ancestor.is_symlink():
        parent = ancestor.parent
        if parent == ancestor:
            raise FileNotFoundError(str(candidate))
        missing_parts.append(ancestor.name)
        ancestor = parent
    if any(part == ".." for part in missing_parts):
        raise PermissionError(
            f"Parent traversal is forbidden for missing write targets: {candidate}"
        )
    _reject_symlink_components(ancestor)
    resolved_ancestor = ancestor.resolve(strict=True)
    if not resolved_ancestor.is_dir():
        raise NotADirectoryError(str(resolved_ancestor))
    return resolved_ancestor.joinpath(*reversed(missing_parts))


def _resolve_write_target(
    raw_path: str, *, allow_missing_parents: bool = False
) -> tuple[Path, bool]:
    candidate = _absolute_candidate(raw_path)
    if candidate.exists() or candidate.is_symlink():
        _reject_symlink_components(candidate)
        resolved = candidate.resolve(strict=True)
        exists = True
    else:
        if allow_missing_parents:
            resolved = _resolve_missing_write_target(candidate)
        else:
            _reject_symlink_components(candidate, allow_missing_leaf=True)
            parent = candidate.parent.resolve(strict=True)
            resolved = parent / candidate.name
        exists = False

    if not _is_within(resolved, _roots("write")):
        raise PermissionError(f"Path is outside configured write roots: {resolved}")

    trusted_owner = _trusted_owner_enabled()
    if _is_within(resolved, _excluded_roots("write")) and not trusted_owner:
        raise PermissionError(f"Path is explicitly read-only: {resolved}")

    if _path_is_sensitive(resolved) and not trusted_owner:
        raise PermissionError(
            "Path is inside configured secret/browser roots; use dedicated tools."
        )

    if _canonical_operator_marker_target(resolved):
        raise PermissionError(
            f"Canonical operator blockade marker requires typed lifecycle tools: {resolved}"
        )

    if _protected_generic_write_target(resolved) and not trusted_owner:
        raise PermissionError(f"Path is protected from generic mutation: {resolved}")

    return resolved, exists


def _validate_removal_type(expected_type: str) -> str:
    if expected_type not in {"file", "empty_directory"}:
        raise ValueError("expected_type must be 'file' or 'empty_directory'")
    return expected_type


def _removal_identity(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        info.st_mtime_ns,
    )


def _verify_same_removal_target(
    target: Path, identity: tuple[int, int, int, int, int]
) -> None:
    current = os.stat(target, follow_symlinks=False)
    if _removal_identity(current) != identity:
        raise RuntimeError("Removal target changed before mutation")


def _removal_snapshot(
    target: Path,
    expected_type: str,
    expected_sha256: str | None,
) -> dict[str, Any]:
    expected = _validate_removal_type(expected_type)
    info = os.stat(target, follow_symlinks=False)
    mode = info.st_mode
    if expected == "file":
        if not statmod.S_ISREG(mode):
            raise ValueError(f"Removal target is not a regular file: {target}")
        if expected_sha256 is None:
            raise ValueError("expected_sha256 is required for file removal")
        _validate_sha256(expected_sha256, "expected_sha256")
        policy = _load_policy()
        snapshot = _read_bound_regular_bytes(
            target,
            _policy_limit(policy, "max_read_bytes"),
        )
        if snapshot["sha256"] != expected_sha256:
            raise RuntimeError(
                "SHA-256 precondition failed: "
                f"expected {expected_sha256}, current {snapshot['sha256']}"
            )
        return {
            "type": "file",
            "sha256": snapshot["sha256"],
            "bytes": snapshot["size"],
            "mode": statmod.S_IMODE(info.st_mode),
            "identity": _removal_identity(info),
        }

    if not statmod.S_ISDIR(mode):
        raise ValueError(f"Removal target is not a directory: {target}")
    if expected_sha256 is not None:
        raise ValueError("expected_sha256 must be omitted for empty_directory removal")
    if any(target.iterdir()):
        raise ValueError(f"Directory is not empty: {target}")
    return {
        "type": "empty_directory",
        "sha256": None,
        "bytes": 0,
        "mode": statmod.S_IMODE(info.st_mode),
        "identity": _removal_identity(info),
    }


def _new_holding_path(target: Path) -> Path:
    for _attempt in range(20):
        candidate = (
            target.parent / f".{target.name}.grabowski-remove-{uuid.uuid4().hex[:12]}"
        )
        if not candidate.exists() and not candidate.is_symlink():
            return candidate
    raise RuntimeError(f"Could not allocate removal holding path for {target}")


def _move_to_holding(target: Path, snapshot: dict[str, Any]) -> Path:
    holding = _new_holding_path(target)
    os.replace(target, holding)
    _fsync_directory(target.parent)
    try:
        _verify_same_removal_target(holding, snapshot["identity"])
        if snapshot["type"] == "file":
            if _sha256(holding) != snapshot["sha256"]:
                raise RuntimeError("Removal target hash changed before mutation")
        elif any(holding.iterdir()):
            raise RuntimeError("Directory changed before removal")
    except Exception:
        try:
            if not target.exists() and not target.is_symlink():
                os.replace(holding, target)
                _fsync_directory(target.parent)
        finally:
            pass
        raise
    return holding


def _quarantine_removed_entry(
    holding: Path,
    snapshot: dict[str, Any],
    transaction_dir: Path,
) -> Path:
    if snapshot["type"] == "file":
        quarantine = transaction_dir / f"removed-{snapshot['sha256'][:12]}"
        shutil.copy2(holding, quarantine, follow_symlinks=False)
        os.chmod(quarantine, 0o600)
        if _sha256(quarantine) != snapshot["sha256"]:
            raise RuntimeError("Quarantined removal hash mismatch")
        return quarantine

    quarantine = transaction_dir / "removed-empty-directory"
    quarantine.mkdir(mode=0o700)
    return quarantine


def _remove_holding_entry(holding: Path, snapshot: dict[str, Any]) -> None:
    if snapshot["type"] == "file":
        holding.unlink()
    else:
        holding.rmdir()
    _fsync_directory(holding.parent)


def _audit_quarantine_path(raw_path: Any, expected_type: str) -> Path:
    if not isinstance(raw_path, str):
        raise ValueError("Audit transaction has no quarantine preimage")
    path = Path(raw_path)
    if path.is_symlink():
        raise ValueError(f"Quarantine preimage is a symlink: {path}")
    if expected_type == "file" and not path.is_file():
        raise ValueError(f"Quarantine preimage is not a regular file: {path}")
    if expected_type == "empty_directory" and not path.is_dir():
        raise ValueError(f"Quarantine preimage is not a directory: {path}")
    quarantine_root = _state_subdir(QUARANTINE_DIR)
    resolved = path.resolve(strict=True)
    if not _path_inside(resolved, quarantine_root):
        raise PermissionError("Quarantine preimage is outside Grabowski state")
    return resolved


def _canonical_operator_marker_target(path: Path) -> bool:
    candidate = path.resolve(strict=False)
    return candidate in {
        KILL_SWITCH_PATH.resolve(strict=False),
        LEGACY_KILL_SWITCH_PATH.resolve(strict=False),
    }


def _protected_generic_write_target(path: Path) -> bool:
    protected = [
        POLICY_PATH,
        KILL_SWITCH_PATH,
        LEGACY_KILL_SWITCH_PATH,
        STATE_DIR,
        AUDIT_LOG,
        QUARANTINE_DIR,
        HOME / "repos" / "merges",
        HOME / ".config" / "tunnel-client",
        DEPLOYMENT_MANIFEST,
        EXPECTED_STABLE_RUNTIME / "inputs" / "runtime-entrypoint.json",
    ]
    candidate = path.resolve(strict=False)
    return any(
        _path_inside(candidate, root.resolve(strict=False)) for root in protected
    )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _ensure_regular_text_file(path: Path, max_bytes: int) -> bytes:
    st = path.stat()
    if not statmod.S_ISREG(st.st_mode):
        raise ValueError(f"Not a regular file: {path}")
    if st.st_size > max_bytes:
        raise ValueError(f"File exceeds byte limit ({st.st_size} > {max_bytes})")
    data = path.read_bytes()
    if b"\x00" in data:
        raise ValueError("Binary/NUL-containing files are not allowed")
    return data


def _validate_sha256(value: str, label: str = "sha256") -> str:
    if not (
        isinstance(value, str)
        and len(value) == 64
        and all(char in "0123456789abcdef" for char in value)
    ):
        raise ValueError(f"{label} must be a lowercase SHA-256 hex digest")
    return value


def _nofollow_kind_and_size(path: Path) -> tuple[str, int | None]:
    info = os.stat(path, follow_symlinks=False)
    mode = info.st_mode
    if statmod.S_ISLNK(mode):
        return "symlink-blocked", None
    if statmod.S_ISDIR(mode):
        return "directory", None
    if statmod.S_ISREG(mode):
        return "file", info.st_size
    return "other", None


def _nofollow_metadata(path: Path) -> os.stat_result:
    return os.stat(path, follow_symlinks=False)


def _validate_opened_regular(
    opened: os.stat_result,
    linked: os.stat_result,
    max_bytes: int,
) -> None:
    if not statmod.S_ISREG(opened.st_mode):
        raise ValueError("Not a regular file")
    if not statmod.S_ISREG(linked.st_mode):
        raise PermissionError("Path is not bound to a regular file")
    if opened.st_dev != linked.st_dev or opened.st_ino != linked.st_ino:
        raise PermissionError("Path changed while opening file")
    if opened.st_nlink != 1:
        raise PermissionError("Hard-linked sensitive files are not supported")
    if opened.st_size > max_bytes:
        raise ValueError(f"File exceeds byte limit ({opened.st_size} > {max_bytes})")


def _validate_same_regular_snapshot(
    before: os.stat_result,
    after_open: os.stat_result,
    after_link: os.stat_result,
) -> None:
    before_identity = (
        before.st_dev,
        before.st_ino,
        before.st_size,
        before.st_mtime_ns,
        before.st_ctime_ns,
    )
    after_identity = (
        after_open.st_dev,
        after_open.st_ino,
        after_open.st_size,
        after_open.st_mtime_ns,
        after_open.st_ctime_ns,
    )
    linked_identity = (
        after_link.st_dev,
        after_link.st_ino,
        after_link.st_size,
        after_link.st_mtime_ns,
        after_link.st_ctime_ns,
    )
    if before_identity != after_identity or before_identity != linked_identity:
        raise RuntimeError("File changed while being read")


def _read_bound_regular_bytes(path: Path, max_bytes: int) -> dict[str, Any]:
    fd: int | None = None
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    try:
        fd = os.open(path, flags)
        opened = os.fstat(fd)
        linked = os.stat(path, follow_symlinks=False)
        _validate_opened_regular(opened, linked, max_bytes)

        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(1024 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > max_bytes:
            raise ValueError(f"File exceeds byte limit ({len(data)} > {max_bytes})")

        after_open = os.fstat(fd)
        after_link = os.stat(path, follow_symlinks=False)
        _validate_same_regular_snapshot(opened, after_open, after_link)
        digest = hashlib.sha256(data).hexdigest()
        return {
            "data": data,
            "sha256": digest,
            "size": len(data),
            "mode": statmod.S_IMODE(opened.st_mode),
            "mtime_ns": opened.st_mtime_ns,
            "ctime_ns": opened.st_ctime_ns,
            "dev": opened.st_dev,
            "ino": opened.st_ino,
        }
    finally:
        if fd is not None:
            os.close(fd)


def _minimum_policy_limit(policy: dict[str, Any], *keys: str) -> int:
    return min(_policy_limit(policy, key) for key in keys)


def _policy_limit_or_default(
    policy: dict[str, Any],
    key: str,
    default: int,
) -> int:
    value = _profile_values(policy, key)
    if value is None:
        return default
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise RuntimeError(f"Invalid access policy limit: {key}")
    return value


def _resolve_rooted_existing(raw_path: str, roots: list[Path], label: str) -> Path:
    candidate = Path(raw_path).expanduser()
    if not candidate.is_absolute():
        raise ValueError("Path must be absolute")
    _reject_symlink_components(candidate)
    resolved = candidate.resolve(strict=True)
    if not _is_within(resolved, roots):
        raise PermissionError(f"Path is outside configured {label} roots: {resolved}")
    return resolved


def _resolve_secret_existing(raw_path: str) -> Path:
    return _resolve_rooted_existing(raw_path, _secret_roots(), "secret")


def _resolve_secret_use_source(raw_path: str) -> Path:
    if _trusted_owner_enabled():
        return _resolve_rooted_existing(
            raw_path,
            [*_secret_roots(), *_roots("read")],
            "secret-use",
        )
    return _resolve_secret_existing(raw_path)


def _resolve_browser_profile_existing(raw_path: str) -> Path:
    return _resolve_rooted_existing(
        raw_path,
        _browser_profile_roots(),
        "browser profile",
    )


def _remote_destination_syntax(raw_path: str) -> bool:
    if "://" in raw_path:
        return True
    if raw_path.startswith("/"):
        return False
    return re.match(r"^[A-Za-z0-9_.-]+(?:@[A-Za-z0-9_.-]+)?:", raw_path) is not None


def _resolve_secret_export_target(raw_path: str) -> Path:
    if _remote_destination_syntax(raw_path):
        raise ValueError("Secret export destination must be a local filesystem path")
    candidate = Path(raw_path).expanduser()
    if not candidate.is_absolute():
        raise ValueError("Secret export destination must be absolute")
    if candidate.exists() or candidate.is_symlink():
        _reject_symlink_components(candidate)
        raise FileExistsError(f"Refusing to overwrite existing path: {candidate}")
    _reject_symlink_components(candidate, allow_missing_leaf=True)
    parent = candidate.parent.resolve(strict=True)
    resolved = parent / candidate.name
    policy = _load_policy()
    if not _is_within(resolved, _secret_export_roots(policy)):
        raise PermissionError(
            f"Destination is outside configured secret export roots: {resolved}"
        )
    return resolved


def _atomic_create_bytes(target: Path, data: bytes, mode: int = 0o600) -> None:
    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{target.name}.grabowski.",
        dir=str(target.parent),
    )
    temporary = Path(temporary_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(temporary, target)
        _fsync_directory(target.parent)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _secret_text_snapshot(
    path: Path,
    *,
    expected_sha256: str | None = None,
    max_bytes: int | None = None,
) -> dict[str, Any]:
    policy = _load_policy()
    byte_limit = _policy_limit(policy, "max_read_bytes")
    if max_bytes is not None:
        if (
            not isinstance(max_bytes, int)
            or isinstance(max_bytes, bool)
            or max_bytes < 1
        ):
            raise ValueError("max_bytes must be a positive integer")
        byte_limit = min(byte_limit, max_bytes)
    snapshot = _read_bound_regular_bytes(path, byte_limit)
    if expected_sha256 is not None:
        _validate_sha256(expected_sha256, "expected_sha256")
        if snapshot["sha256"] != expected_sha256:
            raise RuntimeError(
                "SHA-256 precondition failed: "
                f"expected {expected_sha256}, current {snapshot['sha256']}"
            )
    data = snapshot["data"]
    if b"\x00" in data:
        raise ValueError("Binary/NUL-containing secret files are not revealable")
    text = data.decode("utf-8")
    redacted, redaction_count = _redact_sensitive_text(text)
    return {
        **snapshot,
        "text": text,
        "redacted_text": redacted,
        "redaction_count": redaction_count,
    }


def _secret_redaction_values(data: bytes) -> list[str]:
    decoded = data.decode("utf-8", errors="replace")
    values = {decoded}
    stripped = decoded.strip()
    if stripped:
        values.add(stripped)
    for line in decoded.splitlines():
        stripped_line = line.strip()
        if stripped_line:
            values.add(stripped_line)
    if data:
        b64 = base64.b64encode(data).decode("ascii")
        urlsafe = base64.urlsafe_b64encode(data).decode("ascii")
        values.update({b64, b64.rstrip("="), urlsafe, urlsafe.rstrip("=")})
        values.add(urllib.parse.quote_from_bytes(data, safe=""))
    return sorted((value for value in values if value), key=len, reverse=True)


def _redact_secret_output(text: str, secret_data: bytes) -> tuple[str, int]:
    return _redact_sensitive_text(text, _secret_redaction_values(secret_data))


def _limit_text(text: str, max_output_bytes: int) -> tuple[str, bool]:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_output_bytes:
        return text, False
    clipped = encoded[:max_output_bytes].decode("utf-8", errors="replace")
    return clipped + "\n<OUTPUT_TRUNCATED>", True


def _contains_secret_variant(text: str, secret_data: bytes) -> bool:
    return any(
        secret and secret in text for secret in _secret_redaction_values(secret_data)
    )


def _reject_secret_variants_in_text(text: str, secret_data: bytes, label: str) -> None:
    if _contains_secret_variant(text, secret_data):
        raise PermissionError(
            f"Secret value or encoded secret value may not appear in {label}"
        )


def _argv_sha256(argv: list[str]) -> str:
    encoded = json.dumps(
        argv,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _resolve_secret_use_cwd(cwd: str | None) -> Path:
    candidate = HOME if cwd is None else Path(cwd).expanduser()
    if not candidate.is_absolute():
        raise ValueError("cwd must be absolute")
    _reject_symlink_components(candidate)
    resolved = candidate.resolve(strict=True)
    if not resolved.is_dir():
        raise ValueError(f"cwd is not a directory: {resolved}")
    if not _is_within(resolved, _roots("read")):
        raise PermissionError(f"cwd is outside configured read roots: {resolved}")
    trusted_owner = _trusted_owner_enabled()
    if _path_is_sensitive(resolved) and not trusted_owner:
        raise PermissionError("cwd may not be inside secret/browser roots")
    if _protected_generic_write_target(resolved) and not trusted_owner:
        raise PermissionError("cwd may not be inside protected operator roots")
    return resolved


def _resolve_executable(value: str, cwd: Path) -> str:
    candidate = Path(value).expanduser()
    if "/" in value:
        if not candidate.is_absolute():
            candidate = cwd / candidate
        resolved = candidate.resolve(strict=True)
        if not resolved.is_file() or not os.access(resolved, os.X_OK):
            raise PermissionError(f"Executable is not runnable: {resolved}")
        return str(resolved)
    resolved = shutil.which(value)
    if resolved is None:
        raise FileNotFoundError(f"Executable not found: {value}")
    path = Path(resolved).resolve(strict=True)
    if not path.is_file() or not os.access(path, os.X_OK):
        raise PermissionError(f"Executable is not runnable: {path}")
    return str(path)


def _looks_like_shell_c_flag(value: str) -> bool:
    return value.startswith("-") and "c" in value[1:]


def _validate_secret_use_argv(
    argv: Any,
    *,
    cwd: Path,
    secret_data: bytes,
) -> list[str]:
    if isinstance(argv, str):
        raise ValueError("argv must be a list, not a shell string")
    if not isinstance(argv, list) or not argv:
        raise ValueError("argv must be a non-empty list")
    if not all(isinstance(item, str) and item for item in argv):
        raise ValueError("argv must contain non-empty strings")
    if not any(SECRET_FD_PLACEHOLDER in item for item in argv):
        raise ValueError(f"argv must include {SECRET_FD_PLACEHOLDER}")
    for index, item in enumerate(argv):
        _reject_secret_variants_in_text(item, secret_data, f"argv[{index}]")
    executable_name = Path(argv[0]).name
    if not _trusted_owner_enabled():
        if executable_name == "eval" or "eval" in argv:
            raise PermissionError("eval is not allowed for secret_use")
        if executable_name in SHELL_EXECUTABLES:
            if any(_looks_like_shell_c_flag(item) for item in argv[1:]):
                raise PermissionError("shell command mode is not allowed for secret_use")
        if executable_name == "env":
            for item in argv[1:]:
                if "=" in item and not item.startswith("-"):
                    continue
                nested_name = Path(item).name
                if nested_name in SHELL_EXECUTABLES:
                    raise PermissionError("env-to-shell is not allowed for secret_use")
                if nested_name == "eval":
                    raise PermissionError("eval is not allowed for secret_use")
                if item == "--":
                    continue
                break
    command = [_resolve_executable(argv[0], cwd), *argv[1:]]
    merge_bypass_reason = merge_authority.direct_merge_bypass_reason(command)
    if merge_bypass_reason is not None:
        raise PermissionError(
            "direct pull-request merge through secret_use is blocked "
            f"({merge_bypass_reason}); use Captain pr-merge so review reconciliation "
            "cannot be bypassed"
        )
    return command


def _secret_use_environment(
    extra_environment: dict[str, str] | None,
    secret_data: bytes,
) -> dict[str, str]:
    environment: dict[str, str] = {}
    for key in SECRET_USE_ENV_ALLOWLIST:
        value = os.environ.get(key)
        if value is not None:
            _reject_secret_variants_in_text(value, secret_data, f"environment[{key}]")
            environment[key] = value
    environment["HOME"] = str(HOME)
    if extra_environment is None:
        return environment
    if not isinstance(extra_environment, dict):
        raise ValueError("environment must be an object")
    redaction_values = _secret_redaction_values(secret_data)
    trusted_owner = _trusted_owner_enabled()
    for key, value in extra_environment.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ValueError("environment keys and values must be strings")
        if not key or "=" in key or "\x00" in key or "\x00" in value:
            raise ValueError("environment contains an invalid key or value")
        if not trusted_owner and key not in SECRET_USE_ENV_ALLOWLIST:
            raise PermissionError(f"Environment key is not allowlisted: {key}")
        if not trusted_owner and any(part in key.upper() for part in SENSITIVE_ENV_PARTS):
            raise PermissionError(f"Sensitive environment key is not allowed: {key}")
        if any(secret and secret in value for secret in redaction_values):
            raise PermissionError(
                "Secret value or encoded secret value may not be placed in environment"
            )
        environment[key] = value
    return environment


def _materialize_secret_reference(data: bytes) -> dict[str, Any]:
    memfd_create = getattr(os, "memfd_create", None)
    if callable(memfd_create):
        fd = memfd_create("grabowski-secret", getattr(os, "MFD_CLOEXEC", 0))
        try:
            os.write(fd, data)
            os.lseek(fd, 0, os.SEEK_SET)
        except BaseException:
            os.close(fd)
            raise
        return {
            "fd": fd,
            "path": f"/proc/self/fd/{fd}",
            "temporary": None,
            "transport": "memfd",
        }

    root = _state_subdir(STATE_DIR / "secret-use")
    fd, temporary_name = tempfile.mkstemp(prefix="secret-", dir=str(root))
    temporary = Path(temporary_name)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    return {
        "fd": None,
        "path": str(temporary),
        "temporary": temporary,
        "transport": "temporary-file",
    }


def _cleanup_secret_reference(reference: dict[str, Any]) -> None:
    fd = reference.get("fd")
    if isinstance(fd, int):
        try:
            os.close(fd)
        except OSError:
            pass
    temporary = reference.get("temporary")
    if isinstance(temporary, Path):
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _terminate_process_group(
    process: subprocess.Popen[bytes],
    *,
    grace_seconds: float = 3.0,
) -> tuple[bytes, bytes]:
    if process.poll() is not None:
        return process.communicate()
    os.killpg(process.pid, signal.SIGTERM)
    try:
        return process.communicate(timeout=grace_seconds)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        return process.communicate()


def _read_limited_process_pipes(
    process: subprocess.Popen[bytes],
    *,
    timeout_seconds: int,
    max_output_bytes: int,
    terminate_process_group: Callable[
        [subprocess.Popen[bytes]], tuple[bytes, bytes]
    ]
    | None = None,
) -> tuple[bytes, bytes, bool, bool, bool]:
    import selectors

    terminate = (
        _terminate_process_group
        if terminate_process_group is None
        else terminate_process_group
    )
    started = time.monotonic()
    timed_out = False
    stdout_truncated = False
    stderr_truncated = False
    buffers: dict[Any, bytearray] = {}
    selector = selectors.DefaultSelector()

    def append_limited(pipe: Any, chunk: bytes) -> None:
        nonlocal stdout_truncated, stderr_truncated
        if not chunk or pipe not in buffers:
            return
        buf = buffers[pipe]
        keep = 0
        if len(buf) < max_output_bytes:
            keep = min(len(chunk), max_output_bytes - len(buf))
            buf.extend(chunk[:keep])
        if len(chunk) > keep:
            if pipe is process.stdout:
                stdout_truncated = True
            else:
                stderr_truncated = True

    for pipe in (process.stdout, process.stderr):
        if pipe is None:
            continue
        os.set_blocking(pipe.fileno(), False)
        selector.register(pipe, selectors.EVENT_READ)
        buffers[pipe] = bytearray()

    while selector.get_map():
        remaining = timeout_seconds - (time.monotonic() - started)
        if remaining <= 0:
            timed_out = True
            stdout_tail, stderr_tail = terminate(process)
            append_limited(process.stdout, stdout_tail)
            append_limited(process.stderr, stderr_tail)
            break
        for key, _events in selector.select(timeout=min(0.2, remaining)):
            pipe = key.fileobj
            chunk = os.read(pipe.fileno(), 8192)
            if not chunk:
                selector.unregister(pipe)
                continue
            append_limited(pipe, chunk)
        if process.poll() is not None:
            continue
    if process.poll() is None and not timed_out:
        try:
            process.wait(timeout=0.1)
        except subprocess.TimeoutExpired:
            timed_out = True
            terminate(process)
    else:
        process.wait(timeout=0)
    stdout = bytes(buffers.get(process.stdout, b""))
    stderr = bytes(buffers.get(process.stderr, b""))
    selector.close()
    for pipe in (process.stdout, process.stderr):
        if pipe is not None:
            pipe.close()
    return stdout, stderr, timed_out, stdout_truncated, stderr_truncated


def _run_secret_command(
    argv: list[str],
    *,
    cwd: Path,
    environment: dict[str, str],
    pass_fd: int | None,
    timeout_seconds: int,
    max_output_bytes: int,
    secret_data: bytes,
) -> dict[str, Any]:
    started = time.monotonic()
    pass_fds = () if pass_fd is None else (pass_fd,)
    process = subprocess.Popen(
        argv,
        cwd=cwd,
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        pass_fds=pass_fds,
        start_new_session=True,
    )
    stdout_raw, stderr_raw, timed_out, stdout_truncated, stderr_truncated = (
        _read_limited_process_pipes(
            process,
            timeout_seconds=timeout_seconds,
            max_output_bytes=max_output_bytes,
        )
    )

    stdout_text, stdout_redactions = _redact_secret_output(
        stdout_raw.decode("utf-8", errors="replace"),
        secret_data,
    )
    stderr_text, stderr_redactions = _redact_secret_output(
        stderr_raw.decode("utf-8", errors="replace"),
        secret_data,
    )
    stdout_text, stdout_late_truncated = _limit_text(stdout_text, max_output_bytes)
    stderr_text, stderr_late_truncated = _limit_text(stderr_text, max_output_bytes)
    return {
        "returncode": process.returncode,
        "timed_out": timed_out,
        "duration_seconds": round(time.monotonic() - started, 3),
        "stdout": stdout_text,
        "stderr": stderr_text,
        "stdout_truncated": stdout_truncated or stdout_late_truncated,
        "stderr_truncated": stderr_truncated or stderr_late_truncated,
        "redaction_count": stdout_redactions + stderr_redactions,
    }


def _utc_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def _state_root() -> Path:
    if STATE_DIR.is_symlink():
        raise PermissionError(f"State directory may not be a symlink: {STATE_DIR}")
    STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    root = STATE_DIR.resolve(strict=True)
    if not root.is_dir():
        raise RuntimeError(f"State root is not a directory: {root}")
    return root


def _state_subdir(path: Path) -> Path:
    root = _state_root()
    if path.is_symlink():
        raise PermissionError(f"State subdirectory may not be a symlink: {path}")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    resolved = path.resolve(strict=True)
    if not _path_inside(resolved, root):
        raise PermissionError(f"State subdirectory escaped state root: {resolved}")
    return resolved


def _new_transaction_dir(operation: str, target: Path) -> tuple[str, Path]:
    root = _state_subdir(QUARANTINE_DIR)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    transaction_id = f"{stamp}-{uuid.uuid4().hex[:12]}"
    directory = root / transaction_id
    directory.mkdir(mode=0o700)
    _write_json_evidence(
        directory / "intent.json",
        {
            "schema_version": 1,
            "transaction_id": transaction_id,
            "operation": operation,
            "path": str(target),
            "created_at": _utc_timestamp(),
        },
    )
    return transaction_id, directory


def _write_json_evidence(path: Path, payload: dict[str, Any]) -> None:
    data = (
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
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



def _audit_record_hash(record: dict[str, Any]) -> str:
    material = {key: value for key, value in record.items() if key != "record_sha256"}
    encoded = json.dumps(
        material,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _raw_line_hash(line: bytes) -> str:
    return hashlib.sha256(line).hexdigest()


def _audit_file_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_nlink,
    )


def _validate_audit_file_contract(
    opened: os.stat_result,
    linked: os.stat_result,
) -> None:
    if (
        not statmod.S_ISREG(opened.st_mode)
        or not statmod.S_ISREG(linked.st_mode)
        or opened.st_dev != linked.st_dev
        or opened.st_ino != linked.st_ino
        or opened.st_uid != os.getuid()
        or opened.st_gid != os.getgid()
        or opened.st_nlink != 1
        or statmod.S_IMODE(opened.st_mode) != 0o600
    ):
        raise PermissionError("Audit log does not satisfy its file contract")
    if opened.st_size > MAX_AUDIT_BYTES:
        raise ValueError("audit-log-too-large")


def _read_audit_descriptor(descriptor: int, path: Path) -> bytes:
    before = os.fstat(descriptor)
    linked_before = os.stat(path, follow_symlinks=False)
    _validate_audit_file_contract(before, linked_before)
    os.lseek(descriptor, 0, os.SEEK_SET)
    chunks: list[bytes] = []
    remaining = before.st_size
    while remaining:
        chunk = os.read(descriptor, min(remaining, 1024 * 1024))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    data = b"".join(chunks)
    after = os.fstat(descriptor)
    linked_after = os.stat(path, follow_symlinks=False)
    if (
        len(data) != before.st_size
        or _audit_file_identity(before) != _audit_file_identity(after)
        or _audit_file_identity(before) != _audit_file_identity(linked_after)
    ):
        raise RuntimeError("Audit log changed while being read")
    return data



def _audit_descriptor_identity(descriptor: int, path: Path) -> tuple[int, ...]:
    opened = os.fstat(descriptor)
    linked = os.stat(path, follow_symlinks=False)
    _validate_audit_file_contract(opened, linked)
    opened_identity = _audit_file_identity(opened)
    linked_identity = _audit_file_identity(linked)
    if opened_identity != linked_identity:
        raise RuntimeError("Audit log changed while being observed")
    return opened_identity

_AUDIT_EXISTING_ONLY: ContextVar[bool] = ContextVar("audit_existing_only", default=False)


@contextmanager
def _existing_audit_files_only() -> Iterator[None]:
    """A historical read must never initialize the live audit store."""
    token = _AUDIT_EXISTING_ONLY.set(True)
    try:
        yield
    finally:
        _AUDIT_EXISTING_ONLY.reset(token)


def _audit_parent(path: Path) -> Path:
    parent = path.parent
    if parent == STATE_DIR and not _AUDIT_EXISTING_ONLY.get():
        _state_root()
    if parent.is_symlink():
        raise PermissionError("Audit parent directory may not be a symlink")
    metadata = os.stat(parent, follow_symlinks=False)
    if (
        not statmod.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.getuid()
        or metadata.st_gid != os.getgid()
        or statmod.S_IMODE(metadata.st_mode) & 0o077
    ):
        raise PermissionError(
            "Audit parent directory does not satisfy its file contract"
        )
    return parent


def _audit_storage_paths(path: Path) -> dict[str, Path]:
    parent = path.parent
    return {
        "segments": parent / "audit-segments",
        "manifests": parent / "audit-segment-manifests",
        "archive": parent / "audit-archive",
        "legacy_receipts": parent / "audit-rotation-receipts",
        "coordination_lock": parent / f"{path.name}.lock",
    }


def _ensure_private_audit_directory(path: Path) -> Path:
    if path.is_symlink():
        raise PermissionError("Audit evidence directory may not be a symlink")
    try:
        path.mkdir(mode=0o700)
        _fsync_directory(path.parent)
    except FileExistsError:
        pass
    metadata = os.stat(path, follow_symlinks=False)
    if (
        not statmod.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.getuid()
        or metadata.st_gid != os.getgid()
        or statmod.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise PermissionError("Audit evidence directory does not satisfy its contract")
    return path


def _acquire_flock(descriptor: int, *, exclusive: bool) -> None:
    operation = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
    deadline = time.monotonic() + AUDIT_LOCK_TIMEOUT_SECONDS
    while True:
        try:
            fcntl.flock(descriptor, operation | fcntl.LOCK_NB)
            return
        except BlockingIOError as exc:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError("Audit lock acquisition timed out") from exc
            time.sleep(min(AUDIT_LOCK_POLL_SECONDS, remaining))


@contextmanager
def _audit_coordination_lock(path: Path, *, exclusive: bool):
    parent = _audit_parent(path)
    lock_path = _audit_storage_paths(path)["coordination_lock"]
    existing_only = _AUDIT_EXISTING_ONLY.get()
    if exclusive and existing_only:
        raise PermissionError("exclusive audit access during historical read")
    mode = os.O_RDONLY if existing_only else os.O_RDWR
    flags = mode | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    created = False
    try:
        try:
            descriptor = os.open(lock_path, flags)
        except FileNotFoundError:
            if existing_only:
                raise
            try:
                descriptor = os.open(
                    lock_path,
                    flags | os.O_CREAT | os.O_EXCL,
                    0o600,
                )
                created = True
            except FileExistsError:
                descriptor = os.open(lock_path, flags)
    except OSError as exc:
        raise PermissionError("Audit coordination lock cannot be opened safely") from exc
    try:
        if created:
            os.fchmod(descriptor, 0o600)
            os.fsync(descriptor)
            _fsync_directory(parent)
        opened = os.fstat(descriptor)
        linked = os.stat(lock_path, follow_symlinks=False)
        if (
            not statmod.S_ISREG(opened.st_mode)
            or not statmod.S_ISREG(linked.st_mode)
            or opened.st_dev != linked.st_dev
            or opened.st_ino != linked.st_ino
            or opened.st_uid != os.getuid()
            or opened.st_gid != os.getgid()
            or opened.st_nlink != 1
            or statmod.S_IMODE(opened.st_mode) != 0o600
        ):
            raise PermissionError("Audit coordination lock violates its file contract")
        _acquire_flock(descriptor, exclusive=exclusive)
        yield
    finally:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)


def _acquire_audit_descriptor_lock(
    descriptor: int,
    path: Path,
    *,
    exclusive: bool,
) -> None:
    _acquire_flock(descriptor, exclusive=exclusive)
    try:
        opened = os.fstat(descriptor)
        linked = os.stat(path, follow_symlinks=False)
        _validate_audit_file_contract(opened, linked)
    except BaseException:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        raise


def _close_audit_descriptor(descriptor: int) -> None:
    try:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        os.close(descriptor)


def _open_audit_read_target(path: Path) -> int | None:
    _audit_parent(path)
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise PermissionError(
            "Audit log cannot be opened safely for verification"
        ) from exc
    try:
        _acquire_audit_descriptor_lock(
            descriptor,
            path,
            exclusive=False,
        )
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _verify_audit_bytes(path: Path, data: bytes, *, exists: bool) -> dict[str, Any]:
    if not exists:
        return {
            "valid": True,
            "path": str(path),
            "exists": False,
            "records": 0,
            "legacy_records": 0,
            "v2_records": 0,
            "last_record_sha256": None,
            "active_bytes": 0,
            "error": None,
        }
    lines = data.splitlines()
    previous: str | None = None
    legacy_records = 0
    v2_records = 0
    records = 0
    seen_v2_record = False
    for index, line in enumerate(lines, start=1):
        if not line:
            return {
                "valid": False,
                "path": str(path),
                "exists": True,
                "records": records,
                "legacy_records": legacy_records,
                "v2_records": v2_records,
                "last_record_sha256": previous,
                "active_bytes": len(data),
                "error": f"blank-line-{index}",
            }
        records += 1
        try:
            parsed = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return {
                "valid": False,
                "path": str(path),
                "exists": True,
                "records": records,
                "legacy_records": legacy_records,
                "v2_records": v2_records,
                "last_record_sha256": previous,
                "active_bytes": len(data),
                "error": f"line-{index}:{type(exc).__name__}",
            }
        if not isinstance(parsed, dict):
            return {
                "valid": False,
                "path": str(path),
                "exists": True,
                "records": records,
                "legacy_records": legacy_records,
                "v2_records": v2_records,
                "last_record_sha256": previous,
                "active_bytes": len(data),
                "error": f"line-{index}:not-object",
            }
        stored_hash = parsed.get("record_sha256")
        if stored_hash is None:
            if seen_v2_record:
                return {
                    "valid": False,
                    "path": str(path),
                    "exists": True,
                    "records": records,
                    "legacy_records": legacy_records,
                    "v2_records": v2_records,
                    "last_record_sha256": previous,
                    "active_bytes": len(data),
                    "error": f"line-{index}:legacy-record-after-v2",
                }
            legacy_records += 1
            previous = _raw_line_hash(line)
            continue
        if not (
            isinstance(stored_hash, str)
            and len(stored_hash) == 64
            and all(char in "0123456789abcdef" for char in stored_hash)
        ):
            return {
                "valid": False,
                "path": str(path),
                "exists": True,
                "records": records,
                "legacy_records": legacy_records,
                "v2_records": v2_records,
                "last_record_sha256": previous,
                "active_bytes": len(data),
                "error": f"line-{index}:invalid-record-hash",
            }
        if parsed.get("previous_record_sha256") != previous:
            return {
                "valid": False,
                "path": str(path),
                "exists": True,
                "records": records,
                "legacy_records": legacy_records,
                "v2_records": v2_records,
                "last_record_sha256": previous,
                "active_bytes": len(data),
                "error": f"line-{index}:previous-hash-mismatch",
            }
        if parsed.get("sequence") != records:
            return {
                "valid": False,
                "path": str(path),
                "exists": True,
                "records": records,
                "legacy_records": legacy_records,
                "v2_records": v2_records,
                "last_record_sha256": previous,
                "active_bytes": len(data),
                "error": f"line-{index}:sequence-mismatch",
            }
        expected_hash = _audit_record_hash(parsed)
        if expected_hash != stored_hash:
            return {
                "valid": False,
                "path": str(path),
                "exists": True,
                "records": records,
                "legacy_records": legacy_records,
                "v2_records": v2_records,
                "last_record_sha256": previous,
                "active_bytes": len(data),
                "error": f"line-{index}:record-hash-mismatch",
            }
        v2_records += 1
        seen_v2_record = True
        previous = stored_hash

    return {
        "valid": True,
        "path": str(path),
        "exists": True,
        "records": records,
        "legacy_records": legacy_records,
        "v2_records": v2_records,
        "last_record_sha256": previous,
        "active_bytes": len(data),
        "error": None,
    }


def _verify_audit_descriptor(path: Path, descriptor: int) -> dict[str, Any]:
    try:
        data = _read_audit_descriptor(descriptor, path)
    except (OSError, PermissionError, RuntimeError, ValueError) as exc:
        return {
            "valid": False,
            "path": str(path),
            "exists": True,
            "records": 0,
            "legacy_records": 0,
            "v2_records": 0,
            "last_record_sha256": None,
            "active_bytes": 0,
            "error": str(exc),
        }
    return _verify_audit_bytes(path, data, exists=True)



def _read_audit_file_snapshot(
    path: Path,
) -> tuple[bytes, bool, tuple[int, ...] | None]:
    """Copy the mutable audit head under its file lock, then release it.

    Expensive JSON/hash verification is deliberately left to the caller so the
    coordination lock never needs to cover active-segment parsing.
    """
    descriptor = _open_audit_read_target(path)
    if descriptor is None:
        return b"", False, None
    try:
        data = _read_audit_descriptor(descriptor, path)
        return data, True, _audit_descriptor_identity(descriptor, path)
    finally:
        _close_audit_descriptor(descriptor)


def _read_audit_file_bytes(path: Path) -> tuple[bytes, bool]:
    """Read one audit file through the hardened descriptor contract without parsing it."""
    data, exists, _identity = _read_audit_file_snapshot(path)
    return data, exists

def _read_audit_file(path: Path) -> tuple[bytes, dict[str, Any]]:
    data, exists = _read_audit_file_bytes(path)
    return data, _verify_audit_bytes(path, data, exists=exists)


def _first_audit_record(data: bytes) -> dict[str, Any] | None:
    lines = data.splitlines()
    if not lines:
        return None
    parsed = json.loads(lines[0].decode("utf-8"))
    return parsed if isinstance(parsed, dict) else None


def _safe_audit_evidence_path(
    active_path: Path,
    value: Any,
    *,
    allowed_directory_names: tuple[str, ...],
) -> Path:
    if not isinstance(value, str) or not value:
        raise ValueError("audit-chain-path-invalid")
    candidate = Path(value)
    if not candidate.is_absolute() or candidate.is_symlink():
        raise ValueError("audit-chain-path-invalid")
    parent = candidate.parent.resolve(strict=True)
    allowed = {
        (active_path.parent / name).resolve(strict=True)
        for name in allowed_directory_names
        if (active_path.parent / name).is_dir()
    }
    if parent not in allowed:
        raise ValueError("audit-chain-path-outside-evidence-roots")
    return candidate


def _private_evidence_identity(path: Path, *, max_bytes: int) -> tuple[int, ...]:
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        linked = os.stat(path, follow_symlinks=False)
        if (
            not statmod.S_ISREG(opened.st_mode)
            or not statmod.S_ISREG(linked.st_mode)
            or opened.st_dev != linked.st_dev
            or opened.st_ino != linked.st_ino
            or opened.st_uid != os.getuid()
            or opened.st_gid != os.getgid()
            or opened.st_nlink != 1
            or statmod.S_IMODE(opened.st_mode) != 0o600
            or opened.st_size > max_bytes
        ):
            raise PermissionError("Audit evidence file violates its file contract")
        return _audit_file_identity(opened)
    finally:
        os.close(descriptor)


def _private_evidence_path_identity(
    path: Path,
    *,
    max_bytes: int,
) -> tuple[int, ...]:
    """Recheck one already-verified immutable evidence path without reopening it.

    The full off-lock verification remains descriptor-bound and uses O_NOFOLLOW.
    This metadata-only recheck intentionally relies on the documented boundary
    that arbitrary hostile code running as the same Unix uid is out of scope.
    Cooperative Grabowski writers serialize through the coordination lock.
    """
    linked = os.stat(path, follow_symlinks=False)
    if (
        not statmod.S_ISREG(linked.st_mode)
        or linked.st_uid != os.getuid()
        or linked.st_gid != os.getgid()
        or linked.st_nlink != 1
        or statmod.S_IMODE(linked.st_mode) != 0o600
        or linked.st_size > max_bytes
    ):
        raise PermissionError("Audit evidence file violates its file contract")
    return _audit_file_identity(linked)


def _segment_binding_key(expected: dict[str, Any]) -> tuple[Any, ...]:
    manifest_path = expected.get("manifest_path")
    return (
        expected.get("sha256"),
        expected.get("bytes"),
        expected.get("records"),
        expected.get("legacy_records"),
        expected.get("v2_records"),
        expected.get("last_record_sha256"),
        str(manifest_path) if manifest_path is not None else None,
        expected.get("manifest_sha256"),
        bool(expected.get("compatibility")),
    )


def _segment_cache_key(
    path: Path,
    expected: dict[str, Any],
) -> tuple[Any, ...]:
    segment_identity = _private_evidence_identity(path, max_bytes=MAX_AUDIT_BYTES)
    manifest_path = expected.get("manifest_path")
    manifest_identity = (
        _private_evidence_identity(
            manifest_path,
            max_bytes=MAX_AUDIT_EVIDENCE_BYTES,
        )
        if isinstance(manifest_path, Path)
        else None
    )
    return (
        str(path),
        segment_identity,
        manifest_identity,
        _segment_binding_key(expected),
    )


def _segment_snapshot_revalidation_key(
    path: Path,
    expected: dict[str, Any],
) -> tuple[Any, ...]:
    """Revalidate a fully verified snapshot through path metadata only."""
    segment_identity = _private_evidence_path_identity(
        path,
        max_bytes=MAX_AUDIT_BYTES,
    )
    manifest_path = expected.get("manifest_path")
    manifest_identity = (
        _private_evidence_path_identity(
            manifest_path,
            max_bytes=MAX_AUDIT_EVIDENCE_BYTES,
        )
        if isinstance(manifest_path, Path)
        else None
    )
    return (
        str(path),
        segment_identity,
        manifest_identity,
        _segment_binding_key(expected),
    )


def _segment_cache_get(key: tuple[Any, ...]) -> dict[str, Any] | None:
    with AUDIT_SEGMENT_CACHE_LOCK:
        cached = AUDIT_SEGMENT_VERIFICATION_CACHE.get(key)
        if cached is None:
            return None
        return {
            "status": dict(cached["status"]),
            "sha256": cached["sha256"],
            "first_record": (
                dict(cached["first_record"])
                if isinstance(cached.get("first_record"), dict)
                else None
            ),
        }


def _segment_cache_put(
    key: tuple[Any, ...],
    *,
    status: dict[str, Any],
    sha256: str,
    first_record: dict[str, Any] | None,
) -> None:
    with AUDIT_SEGMENT_CACHE_LOCK:
        if len(AUDIT_SEGMENT_VERIFICATION_CACHE) >= MAX_AUDIT_SEGMENT_CACHE_ENTRIES:
            AUDIT_SEGMENT_VERIFICATION_CACHE.clear()
        AUDIT_SEGMENT_VERIFICATION_CACHE[key] = {
            "status": dict(status),
            "sha256": sha256,
            "first_record": dict(first_record) if first_record is not None else None,
        }


def _read_private_evidence(path: Path, *, max_bytes: int) -> bytes:
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        linked = os.stat(path, follow_symlinks=False)
        if (
            not statmod.S_ISREG(opened.st_mode)
            or not statmod.S_ISREG(linked.st_mode)
            or opened.st_dev != linked.st_dev
            or opened.st_ino != linked.st_ino
            or opened.st_uid != os.getuid()
            or opened.st_gid != os.getgid()
            or opened.st_nlink != 1
            or statmod.S_IMODE(opened.st_mode) != 0o600
            or opened.st_size > max_bytes
        ):
            raise PermissionError("Audit evidence file violates its file contract")
        chunks: list[bytes] = []
        remaining = opened.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, 1024 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        after = os.fstat(descriptor)
        linked_after = os.stat(path, follow_symlinks=False)
        if (
            len(data) != opened.st_size
            or _audit_file_identity(opened) != _audit_file_identity(after)
            or _audit_file_identity(opened) != _audit_file_identity(linked_after)
        ):
            raise RuntimeError("Audit evidence changed while being read")
        return data
    finally:
        os.close(descriptor)


def _audit_predecessor_binding(
    active_path: Path,
    record: dict[str, Any] | None,
) -> dict[str, Any] | None:
    if not record:
        return None
    operation = record.get("operation")
    if operation == "audit-segment-genesis-v1":
        return {
            "path": _safe_audit_evidence_path(
                active_path,
                record.get("archived_audit_path"),
                allowed_directory_names=("audit-segments", "audit-archive"),
            ),
            "sha256": record.get("archived_audit_sha256"),
            "bytes": record.get("archived_audit_bytes"),
            "records": record.get("archived_audit_records"),
            "legacy_records": record.get("archived_audit_legacy_records"),
            "v2_records": record.get("archived_audit_v2_records"),
            "last_record_sha256": record.get("archived_last_record_sha256"),
            "manifest_path": _safe_audit_evidence_path(
                active_path,
                record.get("segment_manifest_path"),
                allowed_directory_names=("audit-segment-manifests",),
            ),
            "manifest_sha256": record.get("segment_manifest_sha256"),
            "compatibility": False,
        }
    if operation == "audit-capacity-rotation-v1":
        return {
            "path": _safe_audit_evidence_path(
                active_path,
                record.get("archived_audit_path"),
                allowed_directory_names=("audit-segments", "audit-archive"),
            ),
            "sha256": record.get("archived_audit_sha256"),
            "bytes": record.get("archived_audit_bytes"),
            "records": record.get("archived_audit_records"),
            "legacy_records": None,
            "v2_records": None,
            "last_record_sha256": record.get("archived_last_record_sha256"),
            "manifest_path": None,
            "manifest_sha256": None,
            "compatibility": True,
        }
    if operation == "audit-rotation-genesis":
        return {
            "path": _safe_audit_evidence_path(
                active_path,
                record.get("archived_audit_path"),
                allowed_directory_names=("audit-segments", "audit-archive"),
            ),
            "sha256": record.get("archived_audit_sha256"),
            "bytes": record.get("archived_audit_bytes"),
            "records": record.get("archived_audit_records"),
            "legacy_records": None,
            "v2_records": None,
            "last_record_sha256": record.get("archived_audit_last_record_sha256"),
            "manifest_path": _safe_audit_evidence_path(
                active_path,
                record.get("rotation_manifest_path"),
                allowed_directory_names=("audit-rotation-receipts",),
            ),
            "manifest_sha256": record.get("rotation_manifest_sha256"),
            "compatibility": True,
        }
    return None


def _validate_segment_manifest(
    binding: dict[str, Any],
    *,
    segment_status: dict[str, Any],
    segment_bytes: bytes,
) -> None:
    manifest_path = binding.get("manifest_path")
    manifest_sha256 = binding.get("manifest_sha256")
    if manifest_path is None:
        return
    manifest_data = _read_private_evidence(
        manifest_path,
        max_bytes=MAX_AUDIT_EVIDENCE_BYTES,
    )
    if hashlib.sha256(manifest_data).hexdigest() != manifest_sha256:
        raise ValueError("audit-segment-manifest-sha256-mismatch")
    try:
        manifest = json.loads(manifest_data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("audit-segment-manifest-invalid") from exc
    if not isinstance(manifest, dict):
        raise ValueError("audit-segment-manifest-invalid")
    if manifest.get("kind") == "grabowski_audit_segment_manifest":
        expected = {
            "schema_version": AUDIT_SEGMENT_SCHEMA_VERSION,
            "kind": "grabowski_audit_segment_manifest",
            "segment_path": str(binding["path"]),
            "segment_sha256": binding["sha256"],
            "segment_bytes": len(segment_bytes),
            "records": segment_status["records"],
            "legacy_records": segment_status["legacy_records"],
            "v2_records": segment_status["v2_records"],
            "last_record_sha256": segment_status["last_record_sha256"],
            "created_at": manifest.get("created_at"),
        }
        if manifest != expected or not isinstance(manifest.get("created_at"), str):
            raise ValueError("audit-segment-manifest-binding-mismatch")
        return
    if manifest.get("kind") == "grabowski_audit_rotation":
        if (
            manifest.get("archive_path") != str(binding["path"])
            or manifest.get("archive_sha256") != binding["sha256"]
            or manifest.get("source_records") != segment_status["records"]
            or manifest.get("source_last_record_sha256")
            != segment_status["last_record_sha256"]
        ):
            raise ValueError("audit-legacy-rotation-manifest-binding-mismatch")
        return
    raise ValueError("audit-segment-manifest-kind-invalid")




def _capture_verified_audit_head(
    path: Path,
) -> tuple[
    tuple[Path, bytes, dict[str, Any]],
    dict[str, Any] | None,
    tuple[int, ...] | None,
]:
    """Capture stable head bytes, then verify them outside the coordination lock."""
    with _audit_coordination_lock(path, exclusive=False):
        data, exists, identity = _read_audit_file_snapshot(path)
    status = _verify_audit_bytes(path, data, exists=exists)
    if not status["valid"]:
        raise ValueError(str(status["error"]))
    observed_sha = hashlib.sha256(data).hexdigest()
    component_status = dict(status)
    component_status["segment_sha256"] = observed_sha
    predecessor = _audit_predecessor_binding(path, _first_audit_record(data))
    return (path, data, component_status), predecessor, identity

def _read_audit_head_unlocked(
    path: Path,
) -> tuple[tuple[Path, bytes, dict[str, Any]], dict[str, Any] | None]:
    """Compatibility helper returning one fully verified mutable audit head."""
    head, predecessor, _identity = _capture_verified_audit_head(path)
    return head, predecessor

def _read_audit_chain_unlocked(
    path: Path,
    *,
    use_segment_cache: bool = True,
    retain_verified_segment_data: bool = True,
    initial_expected: dict[str, Any] | None = None,
    verification_snapshot: (
        list[tuple[dict[str, Any], tuple[Any, ...]]] | None
    ) = None,
) -> tuple[list[tuple[Path, bytes, dict[str, Any]]], bool]:
    components: list[tuple[Path, bytes, dict[str, Any]]] = []
    expected = dict(initial_expected) if initial_expected is not None else None
    if expected is None:
        current = path
        seen: set[Path] = set()
        component_limit = MAX_AUDIT_SEGMENTS + 1
    else:
        bound_path = expected.get("path")
        if not isinstance(bound_path, Path):
            raise ValueError("audit-chain-deferred-start-path-invalid")
        current = bound_path
        # The active head was already verified by the caller. Preserve the old
        # active+MAX_AUDIT_SEGMENTS chain budget and include that head in cycle
        # detection even though this deferred walk begins at its predecessor.
        seen = {path.resolve(strict=False)}
        component_limit = MAX_AUDIT_SEGMENTS
    compatibility_evidence = False
    for _ in range(component_limit):
        resolved = current.resolve(strict=False)
        if resolved in seen:
            raise ValueError("audit-segment-cycle")
        seen.add(resolved)
        # Reuse the existing reentrant cache lock for one archived segment's
        # entire lookup/verification/publication. Concurrent cold readers must
        # not repeat immutable segment parsing. Active-head and explicitly
        # uncached reads remain outside this lock.
        with (AUDIT_SEGMENT_CACHE_LOCK if expected is not None and use_segment_cache
              else nullcontext()):
            cached: dict[str, Any] | None = None
            cache_key: tuple[Any, ...] | None = None
            verification_key: tuple[Any, ...] | None = None
            if expected is not None and use_segment_cache:
                cache_key = (
                    _segment_snapshot_revalidation_key(current, expected)
                    if verification_snapshot is not None
                    else _segment_cache_key(current, expected)
                )
                cached = _segment_cache_get(cache_key)
            if (
                cached is not None
                and cache_key is not None
                and verification_snapshot is None
                and _segment_cache_key(current, expected) != cache_key
            ):
                cached = None
            if cached is not None:
                verification_key = cache_key
                data = b""
                status = cached["status"]
                observed_sha = str(cached["sha256"])
                first_record = cached.get("first_record")
            else:
                if expected is not None and verification_snapshot is not None:
                    verification_key = cache_key or _segment_cache_key(
                        current,
                        expected,
                    )
                data, status = _read_audit_file(current)
                if not status["valid"]:
                    if expected is None and current == path:
                        raise ValueError(str(status["error"]))
                    raise ValueError(f"audit-segment-invalid:{status['error']}")
                observed_sha = hashlib.sha256(data).hexdigest()
                first_record = _first_audit_record(data)
            if expected is not None:
                if observed_sha != expected.get("sha256"):
                    raise ValueError("audit-segment-sha256-mismatch")
                expected_bytes = expected.get("bytes")
                observed_bytes = int(status.get("active_bytes") or 0)
                if expected_bytes is not None and expected_bytes != observed_bytes:
                    raise ValueError("audit-segment-byte-count-mismatch")
                if status["records"] != expected.get("records"):
                    raise ValueError("audit-segment-record-count-mismatch")
                if status["last_record_sha256"] != expected.get("last_record_sha256"):
                    raise ValueError("audit-segment-last-hash-mismatch")
                if (
                    expected.get("legacy_records") is not None
                    and status["legacy_records"] != expected.get("legacy_records")
                ):
                    raise ValueError("audit-segment-legacy-count-mismatch")
                if (
                    expected.get("v2_records") is not None
                    and status["v2_records"] != expected.get("v2_records")
                ):
                    raise ValueError("audit-segment-v2-count-mismatch")
                if cached is None:
                    _validate_segment_manifest(
                        expected,
                        segment_status=status,
                        segment_bytes=data,
                    )
                    if use_segment_cache and cache_key is not None:
                        _segment_cache_put(
                            cache_key,
                            status=status,
                            sha256=observed_sha,
                            first_record=first_record,
                        )
                compatibility_evidence = compatibility_evidence or bool(
                    expected.get("compatibility")
                )
                if verification_snapshot is not None:
                    current_key = _segment_snapshot_revalidation_key(
                        current,
                        expected,
                    )
                    if verification_key is None:
                        verification_key = _segment_cache_key(
                            current,
                            expected,
                        )
                    if current_key != verification_key:
                        raise RuntimeError(
                            "audit-segment-changed-after-verification"
                        )
                    verification_snapshot.append(
                        (dict(expected), verification_key)
                    )
        component_status = dict(status)
        component_status["segment_sha256"] = observed_sha
        component_data = data
        if expected is not None and not retain_verified_segment_data:
            component_data = b""
        components.append((current, component_data, component_status))
        binding = _audit_predecessor_binding(path, first_record)
        if binding is None:
            return components, compatibility_evidence
        current = binding["path"]
        expected = binding
    raise ValueError("audit-segment-limit-exceeded")


def _audit_capacity_status(
    path: Path,
    audit: dict[str, Any],
) -> dict[str, Any]:
    active_bytes = int(audit.get("active_bytes") or 0)
    remaining = max(0, MAX_AUDIT_BYTES - active_bytes)
    threshold = max(0, MAX_AUDIT_BYTES - AUDIT_ROTATION_RESERVE_BYTES)
    rotation_required = bool(audit.get("exists")) and active_bytes >= threshold
    configuration_valid = (
        MAX_AUDIT_BYTES
        > AUDIT_ROTATION_RESERVE_BYTES + MAX_AUDIT_RECORD_BYTES + 4096
    )
    try:
        free_bytes = shutil.disk_usage(path.parent).free
    except OSError:
        free_bytes = 0
    minimum_free_bytes = (
        active_bytes
        + AUDIT_ROTATION_RESERVE_BYTES
        + MAX_AUDIT_RECORD_BYTES
        + 4096
    )
    writable = (
        bool(audit.get("valid"))
        and configuration_valid
        and free_bytes >= minimum_free_bytes
    )
    if not audit.get("valid"):
        state = "invalid"
    elif not configuration_valid:
        state = "configuration_invalid"
    elif free_bytes < minimum_free_bytes:
        state = "storage_exhausted"
    elif rotation_required:
        state = "rotation_required"
    else:
        state = "ready"
    return {
        "audit_writable": writable,
        "audit_state": state,
        "active_bytes": active_bytes,
        "max_bytes": MAX_AUDIT_BYTES,
        "remaining_bytes": remaining,
        "reserve_bytes": AUDIT_ROTATION_RESERVE_BYTES,
        "max_record_bytes": MAX_AUDIT_RECORD_BYTES,
        "rotation_threshold_bytes": threshold,
        "rotation_required": rotation_required,
        "filesystem_free_bytes": free_bytes,
        "minimum_free_bytes": minimum_free_bytes,
    }


def _audit_status_from_components(
    path: Path,
    components: list[tuple[Path, bytes, dict[str, Any]]],
    compatibility_evidence: bool,
) -> dict[str, Any]:
    if not components:
        status = _verify_audit_bytes(path, b"", exists=False)
        status.update(
            {
                "total_records": 0,
                "total_legacy_records": 0,
                "total_v2_records": 0,
                "archived_segment_count": 0,
                "chain_valid": True,
                "legacy_rotation_compatibility": False,
            }
        )
    else:
        status = dict(components[0][2])
        status.update(
            {
                "total_records": sum(item[2]["records"] for item in components),
                "total_legacy_records": sum(
                    item[2]["legacy_records"] for item in components
                ),
                "total_v2_records": sum(item[2]["v2_records"] for item in components),
                "archived_segment_count": len(components) - 1,
                "chain_valid": True,
                "legacy_rotation_compatibility": compatibility_evidence,
            }
        )
    status.update(_audit_capacity_status(path, status))
    return status


def _verify_audit_log_unlocked(path: Path = AUDIT_LOG) -> dict[str, Any]:
    try:
        components, compatibility_evidence = _read_audit_chain_unlocked(path)
        return _audit_status_from_components(path, components, compatibility_evidence)
    except (OSError, PermissionError, RuntimeError, ValueError) as exc:
        status = {
            "valid": False,
            "path": str(path),
            "exists": path.exists(),
            "records": 0,
            "legacy_records": 0,
            "v2_records": 0,
            "last_record_sha256": None,
            "active_bytes": 0,
            "total_records": 0,
            "total_legacy_records": 0,
            "total_v2_records": 0,
            "archived_segment_count": 0,
            "chain_valid": False,
            "legacy_rotation_compatibility": False,
            "error": str(exc),
        }
        status.update(_audit_capacity_status(path, status))
        return status




def _read_audit_status_snapshot(path: Path = AUDIT_LOG) -> dict[str, Any]:
    """Verify one coherent head plus its bound immutable predecessor history."""
    lock_path = _audit_storage_paths(path)["coordination_lock"]
    if not path.exists() and not lock_path.exists():
        return _verify_audit_log_unlocked(path)
    for _snapshot_attempt in range(4):
        head, predecessor, head_identity = _capture_verified_audit_head(path)
        head_path = head[0]
        head_status = head[2]
        del head

        predecessors: list[tuple[Path, bytes, dict[str, Any]]] = []
        compatibility_evidence = False
        if predecessor is not None:
            predecessors, compatibility_evidence = _read_audit_chain_unlocked(
                path,
                use_segment_cache=True,
                retain_verified_segment_data=False,
                initial_expected=predecessor,
            )

        status = _audit_status_from_components(
            path,
            [(head_path, b"", head_status), *predecessors],
            compatibility_evidence,
        )
        try:
            current_identity = _private_evidence_path_identity(
                path,
                max_bytes=MAX_AUDIT_BYTES,
            )
        except FileNotFoundError:
            current_identity = None
        if current_identity == head_identity:
            return status

        current_head, current_predecessor, _current_identity = (
            _capture_verified_audit_head(path)
        )
        current_head_path = current_head[0]
        current_head_status = current_head[2]
        del current_head
        if current_predecessor == predecessor:
            return _audit_status_from_components(
                path,
                [(current_head_path, b"", current_head_status), *predecessors],
                compatibility_evidence,
            )
    raise RuntimeError("audit-head-raced")

def _verify_audit_log(path: Path = AUDIT_LOG) -> dict[str, Any]:
    try:
        return _read_audit_status_snapshot(path)
    except (OSError, PermissionError, RuntimeError, ValueError) as exc:
        status = {
            "valid": False,
            "path": str(path),
            "exists": path.exists(),
            "records": 0,
            "legacy_records": 0,
            "v2_records": 0,
            "last_record_sha256": None,
            "active_bytes": 0,
            "total_records": 0,
            "total_legacy_records": 0,
            "total_v2_records": 0,
            "archived_segment_count": 0,
            "chain_valid": False,
            "legacy_rotation_compatibility": False,
            "error": str(exc),
        }
        status.update(_audit_capacity_status(path, status))
        return status


def _open_audit_append_target(path: Path) -> tuple[int, bool]:
    parent = _audit_parent(path)
    flags = os.O_RDWR | os.O_APPEND | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    created = False
    try:
        try:
            descriptor = os.open(path, flags)
        except FileNotFoundError:
            try:
                descriptor = os.open(
                    path,
                    flags | os.O_CREAT | os.O_EXCL,
                    0o600,
                )
                created = True
            except FileExistsError:
                descriptor = os.open(path, flags)
    except OSError as exc:
        raise PermissionError("Audit log cannot be opened safely for append") from exc

    try:
        if created:
            os.fchmod(descriptor, 0o600)
        _acquire_audit_descriptor_lock(
            descriptor,
            path,
            exclusive=True,
        )
        if created:
            _fsync_directory(parent)
        return descriptor, created
    except BaseException:
        os.close(descriptor)
        raise


def _require_audit_descriptor_bound(descriptor: int, path: Path) -> None:
    opened = os.fstat(descriptor)
    try:
        linked = os.stat(path, follow_symlinks=False)
    except OSError as exc:
        raise PermissionError("Audit log path changed during append") from exc
    _validate_audit_file_contract(opened, linked)


def _write_all(descriptor: int, payload: bytes) -> None:
    remaining = memoryview(payload)
    while remaining:
        written = os.write(descriptor, remaining)
        if written <= 0:
            raise OSError("Audit append made no forward progress")
        remaining = remaining[written:]


def _rollback_audit_descriptor(descriptor: int, expected_size: int) -> None:
    os.ftruncate(descriptor, expected_size)
    os.fsync(descriptor)
    if os.fstat(descriptor).st_size != expected_size:
        raise RuntimeError("Audit append rollback size postflight mismatch")


def _canonical_json_line(payload: dict[str, Any]) -> bytes:
    return (
        json.dumps(
            payload,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
        + "\n"
    ).encode("utf-8")


def _enriched_audit_record(
    record: dict[str, Any],
    status: dict[str, Any],
) -> tuple[dict[str, Any], bytes]:
    enriched = {**record}
    enriched.setdefault("timestamp", _utc_timestamp())
    enriched["audit_schema_version"] = AUDIT_SCHEMA_VERSION
    enriched["sequence"] = int(status["records"]) + 1
    enriched["previous_record_sha256"] = status["last_record_sha256"]
    enriched["record_sha256"] = _audit_record_hash(enriched)
    payload = _canonical_json_line(enriched)
    if len(payload) > MAX_AUDIT_RECORD_BYTES:
        raise ValueError("Audit record would exceed its byte limit")
    return enriched, payload


def _write_private_create_only(path: Path, data: bytes) -> None:
    descriptor = os.open(
        path,
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | os.O_CLOEXEC
        | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        os.fchmod(descriptor, 0o600)
        _write_all(descriptor, data)
        os.fsync(descriptor)
        if os.fstat(descriptor).st_size != len(data):
            raise RuntimeError("Audit evidence write size mismatch")
    finally:
        os.close(descriptor)
    _fsync_directory(path.parent)


def _rotate_audit_segment(
    path: Path,
    descriptor: int,
    status: dict[str, Any],
    *,
    next_record_bytes: int,
) -> tuple[
    dict[str, Any],
    tuple[dict[str, Any], tuple[Any, ...]],
]:
    _require_audit_descriptor_bound(descriptor, path)
    data = _read_audit_descriptor(descriptor, path)
    if not data or status["records"] <= 0:
        raise ValueError("Audit log would exceed its byte limit")
    segment_sha256 = hashlib.sha256(data).hexdigest()
    paths = _audit_storage_paths(path)
    segment_dir = _ensure_private_audit_directory(paths["segments"])
    manifest_dir = _ensure_private_audit_directory(paths["manifests"])
    timestamp = re.sub(r"[^0-9A-Za-z]+", "", _utc_timestamp())
    unique = uuid.uuid4().hex[:12]
    stem = f"{path.stem}-{timestamp}-{segment_sha256[:12]}-{unique}"
    segment_path = segment_dir / f"{stem}.jsonl"
    manifest_path = manifest_dir / f"{stem}.json"
    manifest = {
        "schema_version": AUDIT_SEGMENT_SCHEMA_VERSION,
        "kind": "grabowski_audit_segment_manifest",
        "segment_path": str(segment_path),
        "segment_sha256": segment_sha256,
        "segment_bytes": len(data),
        "records": status["records"],
        "legacy_records": status["legacy_records"],
        "v2_records": status["v2_records"],
        "last_record_sha256": status["last_record_sha256"],
        "created_at": _utc_timestamp(),
    }
    manifest_data = (
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    manifest_sha256 = hashlib.sha256(manifest_data).hexdigest()
    genesis = {
        "operation": "audit-segment-genesis-v1",
        "reason": "capacity-threshold",
        "segment_schema_version": AUDIT_SEGMENT_SCHEMA_VERSION,
        "archived_audit_path": str(segment_path),
        "archived_audit_sha256": segment_sha256,
        "archived_audit_bytes": len(data),
        "archived_audit_records": status["records"],
        "archived_audit_legacy_records": status["legacy_records"],
        "archived_audit_v2_records": status["v2_records"],
        "archived_last_record_sha256": status["last_record_sha256"],
        "segment_manifest_path": str(manifest_path),
        "segment_manifest_sha256": manifest_sha256,
        "timestamp": _utc_timestamp(),
        "audit_schema_version": AUDIT_SCHEMA_VERSION,
        "sequence": 1,
        "previous_record_sha256": None,
    }
    genesis["record_sha256"] = _audit_record_hash(genesis)
    genesis_data = _canonical_json_line(genesis)
    if (
        len(genesis_data)
        + next_record_bytes
        + AUDIT_ROTATION_RESERVE_BYTES
        > MAX_AUDIT_BYTES
    ):
        raise ValueError("Audit log would exceed its byte limit")
    _write_private_create_only(segment_path, data)
    _write_private_create_only(manifest_path, manifest_data)
    predecessor = _audit_predecessor_binding(path, genesis)
    if predecessor is None:
        raise RuntimeError("Audit rotation predecessor binding unavailable")
    rotation_snapshot_token = (
        dict(predecessor),
        _segment_cache_key(segment_path, predecessor),
    )
    temporary_descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.rotation-",
        dir=path.parent,
    )
    temporary_path = Path(temporary_name)
    replaced = False
    try:
        os.fchmod(temporary_descriptor, 0o600)
        _write_all(temporary_descriptor, genesis_data)
        os.fsync(temporary_descriptor)
        if os.fstat(temporary_descriptor).st_size != len(genesis_data):
            raise RuntimeError("Audit rotation genesis size mismatch")
        _require_audit_descriptor_bound(descriptor, path)
        os.replace(temporary_path, path)
        replaced = True
        _fsync_directory(path.parent)
    finally:
        os.close(temporary_descriptor)
        if not replaced:
            try:
                temporary_path.unlink()
                _fsync_directory(path.parent)
            except FileNotFoundError:
                pass
    return predecessor, rotation_snapshot_token


def _append_payload(descriptor: int, path: Path, payload: bytes) -> None:
    current_size = os.fstat(descriptor).st_size
    if current_size + len(payload) > MAX_AUDIT_BYTES:
        raise ValueError("Audit log would exceed its byte limit")
    _require_audit_descriptor_bound(descriptor, path)
    try:
        _write_all(descriptor, payload)
        os.fsync(descriptor)
        _require_audit_descriptor_bound(descriptor, path)
        appended = os.fstat(descriptor)
        if appended.st_size != current_size + len(payload):
            raise RuntimeError("Audit append size postflight mismatch")
    except BaseException:
        try:
            _rollback_audit_descriptor(descriptor, current_size)
        except BaseException as rollback_error:
            raise RuntimeError(
                "Audit append failed and rollback did not complete"
            ) from rollback_error
        raise


def _raise_audit_verification_failure(exc: BaseException) -> None:
    chain_error = str(exc)
    if isinstance(exc, PermissionError):
        raise PermissionError(chain_error) from exc
    if "parent directory" in chain_error or "symlink" in chain_error:
        raise PermissionError(chain_error) from exc
    raise RuntimeError(
        f"Audit log verification failed: {chain_error}"
    ) from exc


def _verify_bound_audit_predecessors(
    path: Path,
    predecessor: dict[str, Any] | None,
) -> list[tuple[dict[str, Any], tuple[Any, ...]]]:
    """Fail closed unless every bound immutable predecessor verifies.

    _read_audit_chain_unlocked has no invalid-success result: malformed segment
    content, metadata, manifests, hashes, counts, cycles, and path contracts all
    raise. A normal return therefore means the complete bound predecessor chain
    verified successfully.
    """
    if predecessor is None:
        return []
    verification_snapshot: list[
        tuple[dict[str, Any], tuple[Any, ...]]
    ] = []
    try:
        components, _compatibility_evidence = _read_audit_chain_unlocked(
            path,
            use_segment_cache=True,
            retain_verified_segment_data=False,
            initial_expected=predecessor,
            verification_snapshot=verification_snapshot,
        )
        for _segment_path, _segment_data, segment_status in components:
            if not segment_status.get("valid"):
                raise ValueError(
                    f"audit-segment-invalid:{segment_status.get('error')}"
                )
        if (
            not verification_snapshot
            or verification_snapshot[0][0] != predecessor
            or len(verification_snapshot) != len(components)
        ):
            raise RuntimeError(
                "audit-predecessor-verification-snapshot-incomplete"
            )
        return verification_snapshot
    except (OSError, PermissionError, RuntimeError, ValueError) as exc:
        _raise_audit_verification_failure(exc)


def _verify_audit_predecessor_snapshot(
    predecessor: dict[str, Any] | None,
    verification_snapshot: list[
        tuple[dict[str, Any], tuple[Any, ...]]
    ],
) -> None:
    """Revalidate verified predecessor identities without reading payloads."""
    try:
        if predecessor is None:
            if verification_snapshot:
                raise RuntimeError(
                    "audit-predecessor-verification-snapshot-unexpected"
                )
            return
        if (
            not verification_snapshot
            or verification_snapshot[0][0] != predecessor
        ):
            raise RuntimeError(
                "audit-predecessor-verification-snapshot-mismatch"
            )
        for binding, verified_key in verification_snapshot:
            bound_path = binding.get("path")
            if not isinstance(bound_path, Path):
                raise ValueError(
                    "audit-predecessor-verification-path-invalid"
                )
            if (
                _segment_snapshot_revalidation_key(bound_path, binding)
                != verified_key
            ):
                raise RuntimeError(
                    "audit-predecessor-verification-snapshot-drift"
                )
    except (OSError, PermissionError, RuntimeError, ValueError) as exc:
        _raise_audit_verification_failure(exc)



def _append_audit_with_digest(record: dict[str, Any]) -> str:
    with AUDIT_APPEND_LOCK:
        if AUDIT_LOG.is_symlink():
            raise PermissionError(f"Audit log may not be a symlink: {AUDIT_LOG}")
        # A cold chain verification can outlast the contention budget.
        # Start it once, on the first pre-append conflict, never on a write.
        contention_deadline: float | None = None
        contention_attempt = 0
        while True:
            if contention_attempt:
                now = time.monotonic()
                if contention_deadline is None:
                    contention_deadline = now + AUDIT_APPEND_CONTENTION_TIMEOUT_SECONDS
                remaining = contention_deadline - now
                if remaining <= 0:
                    raise RuntimeError(
                        "Audit append contention retry timed out"
                    )
                delay = min(
                    AUDIT_LOCK_POLL_SECONDS
                    * (2 ** min(contention_attempt - 1, 2)),
                    remaining,
                )
                time.sleep(delay)
            contention_attempt += 1
            try:
                head, predecessor, head_identity = _capture_verified_audit_head(
                    AUDIT_LOG
                )
            except (OSError, PermissionError, RuntimeError, ValueError) as exc:
                _raise_audit_verification_failure(exc)
            head_status = head[2]
            del head

            predecessor_snapshot = _verify_bound_audit_predecessors(
                AUDIT_LOG,
                predecessor,
            )

            with _audit_coordination_lock(AUDIT_LOG, exclusive=True):
                descriptor: int | None = None
                try:
                    descriptor, created = _open_audit_append_target(AUDIT_LOG)
                    current_identity = _audit_descriptor_identity(
                        descriptor,
                        AUDIT_LOG,
                    )
                    if head_identity is None:
                        if not created:
                            continue
                    elif created or current_identity != head_identity:
                        continue

                    # Full active-head and predecessor verification happened
                    # outside the coordination lock. The exact mutable-file
                    # identity plus immutable predecessor identities are the
                    # cheap CAS readback immediately before the effect.
                    _verify_audit_predecessor_snapshot(
                        predecessor,
                        predecessor_snapshot,
                    )

                    status = dict(head_status)
                    _enriched, payload = _enriched_audit_record(record, status)
                    current_size = os.fstat(descriptor).st_size
                    if current_size != int(status.get("active_bytes") or 0):
                        continue
                    needs_rotation = (
                        current_size > 0
                        and current_size
                        + len(payload)
                        + AUDIT_ROTATION_RESERVE_BYTES
                        > MAX_AUDIT_BYTES
                    )
                    postflight_predecessor = predecessor
                    postflight_snapshot = predecessor_snapshot
                    if needs_rotation:
                        if (
                            MAX_AUDIT_BYTES
                            <= AUDIT_ROTATION_RESERVE_BYTES
                            + MAX_AUDIT_RECORD_BYTES
                            + 4096
                        ):
                            raise ValueError(
                                "Audit log would exceed its byte limit"
                            )
                        (
                            postflight_predecessor,
                            rotation_snapshot_token,
                        ) = _rotate_audit_segment(
                            AUDIT_LOG,
                            descriptor,
                            status,
                            next_record_bytes=len(payload),
                        )
                        postflight_snapshot = [
                            rotation_snapshot_token,
                            *predecessor_snapshot,
                        ]
                        closing_descriptor = descriptor
                        descriptor = None
                        _close_audit_descriptor(closing_descriptor)
                        descriptor, _created = _open_audit_append_target(AUDIT_LOG)
                        status = _verify_audit_descriptor(AUDIT_LOG, descriptor)
                        if not status["valid"]:
                            raise RuntimeError(
                                "Audit rotation verification failed: "
                                f"{status['error']}"
                            )
                        _enriched, payload = _enriched_audit_record(record, status)
                    elif current_size + len(payload) > MAX_AUDIT_BYTES:
                        raise ValueError("Audit log would exceed its byte limit")
                    append_start_size = os.fstat(descriptor).st_size
                    _append_payload(descriptor, AUDIT_LOG, payload)
                    try:
                        _verify_audit_predecessor_snapshot(
                            postflight_predecessor,
                            postflight_snapshot,
                        )
                    except BaseException:
                        try:
                            _rollback_audit_descriptor(
                                descriptor,
                                append_start_size,
                            )
                        except BaseException as rollback_error:
                            raise RuntimeError(
                                "Audit predecessor postflight failed and "
                                "append rollback did not complete"
                            ) from rollback_error
                        raise
                    record_sha256 = _enriched.get("record_sha256")
                    if not isinstance(record_sha256, str):
                        raise RuntimeError("Audit append digest unavailable")
                    return record_sha256
                finally:
                    if descriptor is not None:
                        _close_audit_descriptor(descriptor)

def _append_audit(record: dict[str, Any]) -> None:
    _append_audit_with_digest(record)


_AUDIT_EVIDENCE_RECORD_SHA256_FIELD = "__grabowski_audit_evidence_record_sha256"


def _audit_records_from_components(
    components: list[tuple[Path, bytes, dict[str, Any]]],
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for _path, data, _status in reversed(components):
        for line in data.splitlines():
            parsed = json.loads(line.decode("utf-8"))
            if isinstance(parsed, dict):
                # This metadata is derived from already-verified bytes and is never
                # appended to the audit chain.  It lets downstream read-only
                # projections reference legacy records that predate record_sha256
                # with the exact same sha256(raw_line) identity used by Audit Query.
                parsed.pop(_AUDIT_EVIDENCE_RECORD_SHA256_FIELD, None)
                stored = parsed.get("record_sha256")
                if not (
                    isinstance(stored, str)
                    and len(stored) == 64
                    and all(char in "0123456789abcdef" for char in stored)
                ):
                    parsed[_AUDIT_EVIDENCE_RECORD_SHA256_FIELD] = hashlib.sha256(
                        line
                    ).hexdigest()
                records.append(parsed)
    return records



def _audit_records_snapshot() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    head, predecessor, _identity = _capture_verified_audit_head(AUDIT_LOG)
    predecessors: list[tuple[Path, bytes, dict[str, Any]]] = []
    compatibility = False
    if predecessor is not None:
        predecessors, compatibility = _read_audit_chain_unlocked(
            AUDIT_LOG,
            use_segment_cache=False,
            retain_verified_segment_data=True,
            initial_expected=predecessor,
        )
    components = [head, *predecessors]
    status = _audit_status_from_components(AUDIT_LOG, components, compatibility)
    records = _audit_records_from_components(components)
    return records, status

def _audit_records() -> list[dict[str, Any]]:
    records, _status = _audit_records_snapshot()
    return records


def _find_transaction_record(transaction_id: str) -> dict[str, Any]:
    if not re.fullmatch(r"\d{8}T\d{6}\.\d{6}Z-[0-9a-f]{12}", transaction_id):
        raise ValueError("Invalid transaction_id")
    # Verify the entire captured chain before returning any transaction.
    # Unlike the bulk compatibility reader, keep only the active bytes and
    # verified predecessor metadata, then decode at most one segment at a time.
    head, predecessor, _identity = _capture_verified_audit_head(AUDIT_LOG)
    predecessors = []
    if predecessor is not None:
        predecessors, _compatibility = _read_audit_chain_unlocked(
            AUDIT_LOG,
            use_segment_cache=False,
            retain_verified_segment_data=False,
            initial_expected=predecessor,
        )
    for index, (path, data, status) in enumerate([head, *predecessors]):
        if index:
            data, exists = _read_audit_file_bytes(path)
            if not exists or hashlib.sha256(data).hexdigest() != status["segment_sha256"]:
                raise ValueError("audit-segment-changed-after-verification")
        for record in reversed(_audit_records_from_components([(path, data, status)])):
            if record.get("transaction_id") == transaction_id:
                return record
    raise ValueError(f"Transaction not found in audit log: {transaction_id}")


_DEPLOYMENT_IDENTITY_KEYS = (
    "manifest_parse_valid",
    "manifest_schema_valid",
    "release_path_valid",
    "release_id_valid",
    "repo_head_valid",
    "stable_runtime_manifest_valid",
    "runtime_pointer_valid",
    "runtime_input_identity_valid",
    "lock_identity_valid",
    "source_snapshot_identity_valid",
    "source_identity_valid",
    "embedded_contract_valid",
    "entrypoint_contract_identity_valid",
    "agent_instructions_identity_valid",
    "entrypoint_path_valid",
    "release_python_identity_valid",
    "executable_identity_valid",
    "pip_identity_valid",
    "protocol_identity_valid",
    "python_runtime_identity_valid",
    "platform_identity_valid",
    "artifact_integrity_valid",
    "runtime_binding_valid",
    "environment_compatibility_valid",
)


def _platform_environment_compatible(recorded: Any, current: str) -> bool:
    """Distinguish exact build identity from the observed Debian kernel patch drift.

    A Debian stable-kernel update within the same major/minor series does not
    by itself change the user-space Python/wheel ABI. Only this known platform
    format is admitted: distribution release, kernel flavour, machine and
    glibc version must match exactly. Other platform changes remain strict.
    """
    if not isinstance(recorded, str):
        return False
    if recorded == current:
        return True
    pattern = (
        r"Linux-([0-9]+\.[0-9]+)\.(?:0|[1-9][0-9]*)"
        r"(\+deb[0-9]+-[A-Za-z0-9_]+-[A-Za-z0-9_]+"
        r"-with-glibc[0-9]+(?:\.[0-9]+)+)"
    )
    before = re.fullmatch(pattern, recorded)
    after = re.fullmatch(pattern, current)
    return bool(before and after and before.groups() == after.groups())


def _false_deployment_metadata(base: dict[str, Any], **extra: Any) -> dict[str, Any]:
    result = {**base}
    for key in _DEPLOYMENT_IDENTITY_KEYS:
        result[key] = False
    result["provenance_valid"] = False
    result.update(extra)
    return result


def _path_inside(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _is_lower_hex(value: Any, length: int) -> bool:
    return (
        isinstance(value, str)
        and len(value) == length
        and all(char in "0123456789abcdef" for char in value)
    )


def _safe_relative_path(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    path = Path(value)
    return not path.is_absolute() and ".." not in path.parts and path.as_posix() != "."


def _manifest_schema_valid(raw: dict[str, Any]) -> bool:
    """Validate the manifest against the one canonical deployment schema.

    Both the deployment builder and the watchdog validate with this same
    definition, so a release cannot be judged differently depending on which
    layer is looking at it.
    """
    return grabowski_runtime_contract.manifest_is_valid(raw)


def _read_bound_regular_file(
    recorded: Any,
    expected: Path,
    release_root: Path,
    *,
    max_bytes: int,
) -> bytes | None:
    """Read only the exact expected regular file after binding path and inode."""
    if not isinstance(recorded, str) or Path(recorded) != expected:
        return None
    fd: int | None = None
    try:
        release_real = release_root.resolve(strict=True)
        parent_real = expected.parent.resolve(strict=True)
        if not _path_inside(parent_real, release_real):
            return None
        flags = os.O_RDONLY | os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(expected, flags)
        opened = os.fstat(fd)
        linked = os.stat(expected, follow_symlinks=False)
        if (
            not statmod.S_ISREG(opened.st_mode)
            or not statmod.S_ISREG(linked.st_mode)
            or opened.st_dev != linked.st_dev
            or opened.st_ino != linked.st_ino
            or opened.st_nlink != 1
            or opened.st_size > max_bytes
        ):
            return None
        resolved = expected.resolve(strict=True)
        if not _path_inside(resolved, release_real):
            return None
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(1024 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        return data if len(data) <= max_bytes else None
    except (OSError, RuntimeError, ValueError):
        return None
    finally:
        if fd is not None:
            os.close(fd)


def _deployment_metadata() -> dict[str, Any]:
    """Return fail-closed deployment evidence without leaking manifest errors."""
    try:
        return _deployment_metadata_impl()
    except Exception as exc:  # pragma: no cover - final status containment
        try:
            manifest_exists = DEPLOYMENT_MANIFEST.is_file()
        except OSError:
            manifest_exists = False
        return _false_deployment_metadata(
            {
                "manifest_path": str(DEPLOYMENT_MANIFEST),
                "manifest_exists": manifest_exists,
            },
            error_type=type(exc).__name__,
        )


def _deployment_metadata_impl() -> dict[str, Any]:
    manifest_path = DEPLOYMENT_MANIFEST
    base: dict[str, Any] = {
        "manifest_path": str(manifest_path),
        "manifest_exists": manifest_path.is_file(),
    }
    if not manifest_path.is_file():
        return _false_deployment_metadata(base)
    try:
        info = manifest_path.stat()
        if not statmod.S_ISREG(info.st_mode) or info.st_size > MAX_MANIFEST_BYTES:
            return _false_deployment_metadata(base, error_type="UnsafeManifest")
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        return _false_deployment_metadata(base, error_type=type(exc).__name__)
    if not isinstance(raw, dict):
        return _false_deployment_metadata(base, manifest_parse_valid=True)

    schema_valid = _manifest_schema_valid(raw)
    agent_instructions_identity_valid = (
        raw.get("agent_instructions") == _agent_instructions_metadata()
    )
    release_root = manifest_path.parent.resolve()
    snapshot_paths = (
        raw.get("snapshot_paths") if isinstance(raw.get("snapshot_paths"), dict) else {}
    )
    canonical_runtime = EXPECTED_STABLE_RUNTIME
    canonical_releases = canonical_runtime.parent / "grabowski-mcp-releases"

    stable_runtime_manifest_valid = (
        isinstance(raw.get("expected_stable_runtime_path"), str)
        and Path(raw["expected_stable_runtime_path"]) == canonical_runtime
    )
    release_path_valid = False
    try:
        release_path_valid = (
            isinstance(raw.get("immutable_release_path"), str)
            and Path(raw["immutable_release_path"]).resolve(strict=True) == release_root
            and release_root.parent == canonical_releases.resolve(strict=True)
        )
    except (OSError, RuntimeError):
        release_path_valid = False
    release_id_valid = (
        isinstance(raw.get("release_id"), str)
        and raw.get("release_id") == release_root.name
    )
    repo_head_valid = _is_lower_hex(raw.get("repo_head"), 40)
    runtime_pointer_valid = False
    try:
        runtime_pointer_valid = (
            canonical_runtime.is_symlink()
            and canonical_runtime.resolve(strict=True) == release_root
        )
    except (OSError, RuntimeError):
        runtime_pointer_valid = False

    def snapshot_bytes(
        key: str, relative: str, limit: int = MAX_SNAPSHOT_BYTES
    ) -> bytes | None:
        return _read_bound_regular_file(
            snapshot_paths.get(key),
            release_root / relative,
            release_root,
            max_bytes=limit,
        )

    runtime_input_data = snapshot_bytes("runtime_input", "inputs/runtime.in")
    runtime_lock_data = snapshot_bytes("runtime_lock", "inputs/runtime.lock.txt")
    runtime_input_identity_valid = runtime_input_data is not None and hashlib.sha256(
        runtime_input_data
    ).hexdigest() == raw.get("runtime_input_sha256")
    lock_identity_valid = runtime_lock_data is not None and hashlib.sha256(
        runtime_lock_data
    ).hexdigest() == raw.get("runtime_lock_sha256")

    expected_contract = release_root / "inputs/runtime-entrypoint.json"
    contract_data = _read_bound_regular_file(
        snapshot_paths.get("runtime_entrypoint"),
        expected_contract,
        release_root,
        max_bytes=MAX_CONTRACT_BYTES,
    )
    contract_raw: dict[str, Any] | None = None
    if contract_data is not None:
        try:
            parsed = json.loads(contract_data.decode("utf-8"))
            if isinstance(parsed, dict):
                contract_raw = parsed
        except (UnicodeDecodeError, json.JSONDecodeError):
            pass
    entrypoint_contract_identity_valid = (
        contract_data is not None
        and contract_raw is not None
        and hashlib.sha256(contract_data).hexdigest()
        == raw.get("entrypoint_contract_sha256")
        and _manifest_schema_valid({**raw, "entrypoint_contract": contract_raw})
    )
    embedded_contract_valid = (
        isinstance(raw.get("entrypoint_contract"), dict)
        and raw.get("entrypoint_contract") == contract_raw
    )

    contract_sources: list[tuple[str, str]] = []
    contract_assets: list[tuple[str, str]] = []
    if contract_raw is not None:
        main_module = contract_raw.get("module")
        main_source = contract_raw.get("source")
        if (
            isinstance(main_module, str)
            and MODULE_RE.fullmatch(main_module) is not None
            and _safe_relative_path(main_source)
        ):
            contract_sources.append((main_module, main_source))
        supporting = contract_raw.get("supporting_sources", [])
        if isinstance(supporting, list):
            for item in supporting:
                if (
                    isinstance(item, dict)
                    and isinstance(item.get("module"), str)
                    and MODULE_RE.fullmatch(item["module"]) is not None
                    and _safe_relative_path(item.get("source"))
                ):
                    contract_sources.append((item["module"], item["source"]))
        runtime_assets = contract_raw.get("runtime_assets", [])
        if isinstance(runtime_assets, list):
            for item in runtime_assets:
                if (
                    isinstance(item, dict)
                    and _safe_relative_path(item.get("source"))
                    and _safe_relative_path(item.get("destination"))
                ):
                    contract_assets.append((item["source"], item["destination"]))

    source_hashes = raw.get("source_sha256s")
    module_paths = raw.get("module_paths")
    supporting_snapshot_paths = snapshot_paths.get("supporting_sources")
    snapshot_identity_by_module: dict[str, bool] = {}
    module_identity_by_module: dict[str, bool] = {}
    module_origins: dict[str, Path] = {}

    for index, (module_name, source_name) in enumerate(contract_sources):
        recorded_snapshot = (
            snapshot_paths.get("source")
            if index == 0
            else (
                supporting_snapshot_paths.get(module_name)
                if isinstance(supporting_snapshot_paths, dict)
                else None
            )
        )
        snapshot_data = _read_bound_regular_file(
            recorded_snapshot,
            release_root / "inputs" / source_name,
            release_root,
            max_bytes=MAX_SNAPSHOT_BYTES,
        )
        expected_hash = (
            source_hashes.get(module_name) if isinstance(source_hashes, dict) else None
        )
        snapshot_identity_by_module[module_name] = (
            snapshot_data is not None
            and hashlib.sha256(snapshot_data).hexdigest() == expected_hash
        )

        origin: Path | None = None
        if module_name == "grabowski_mcp":
            try:
                origin = Path(__file__).resolve(strict=True)
            except (OSError, RuntimeError):
                origin = None
        else:
            try:
                spec = importlib.util.find_spec(module_name)
                if spec is not None and isinstance(spec.origin, str):
                    origin = Path(spec.origin).resolve(strict=True)
            except (ImportError, OSError, RuntimeError, ValueError):
                origin = None
        if origin is not None:
            module_origins[module_name] = origin
        recorded_module = (
            module_paths.get(module_name) if isinstance(module_paths, dict) else None
        )
        module_data = (
            _read_bound_regular_file(
                recorded_module,
                origin,
                release_root,
                max_bytes=MAX_SNAPSHOT_BYTES,
            )
            if origin is not None
            else None
        )
        module_identity_by_module[module_name] = (
            module_data is not None
            and hashlib.sha256(module_data).hexdigest() == expected_hash
        )

    runtime_asset_hashes = raw.get("runtime_asset_sha256s")
    runtime_asset_paths = raw.get("runtime_asset_paths")
    runtime_asset_snapshot_paths = snapshot_paths.get("runtime_assets")
    runtime_asset_snapshot_identity_by_destination: dict[str, bool] = {}
    runtime_asset_identity_by_destination: dict[str, bool] = {}
    for asset_source, destination in contract_assets:
        expected_hash = (
            runtime_asset_hashes.get(destination)
            if isinstance(runtime_asset_hashes, dict)
            else None
        )
        snapshot_data = _read_bound_regular_file(
            runtime_asset_snapshot_paths.get(destination)
            if isinstance(runtime_asset_snapshot_paths, dict)
            else None,
            release_root / "inputs" / asset_source,
            release_root,
            max_bytes=MAX_SNAPSHOT_BYTES,
        )
        runtime_asset_snapshot_identity_by_destination[destination] = (
            snapshot_data is not None
            and hashlib.sha256(snapshot_data).hexdigest() == expected_hash
        )
        installed_data = _read_bound_regular_file(
            runtime_asset_paths.get(destination)
            if isinstance(runtime_asset_paths, dict)
            else None,
            release_root / destination,
            release_root,
            max_bytes=MAX_SNAPSHOT_BYTES,
        )
        runtime_asset_identity_by_destination[destination] = (
            installed_data is not None
            and hashlib.sha256(installed_data).hexdigest() == expected_hash
        )

    runtime_asset_snapshot_identity_valid = (
        len(runtime_asset_snapshot_identity_by_destination) == len(contract_assets)
        and all(runtime_asset_snapshot_identity_by_destination.values())
    )
    runtime_asset_identity_valid = (
        len(runtime_asset_identity_by_destination) == len(contract_assets)
        and all(runtime_asset_identity_by_destination.values())
    )
    source_snapshot_identity_valid = (
        bool(contract_sources)
        and len(snapshot_identity_by_module) == len(contract_sources)
        and all(snapshot_identity_by_module.values())
    )
    source_identity_valid = (
        bool(contract_sources)
        and len(module_identity_by_module) == len(contract_sources)
        and all(module_identity_by_module.values())
    )
    entrypoint_module = contract_sources[0][0] if contract_sources else None
    entrypoint_origin = (
        module_origins.get(entrypoint_module) if entrypoint_module is not None else None
    )
    entrypoint_path_valid = (
        entrypoint_origin is not None
        and raw.get("entrypoint_path") == str(entrypoint_origin)
        and isinstance(module_paths, dict)
        and module_paths.get(entrypoint_module) == str(entrypoint_origin)
        and module_identity_by_module.get(entrypoint_module, False)
    )

    release_python_identity_valid = False
    executable_identity_valid = False
    try:
        release_python = Path(str(raw.get("release_python_path")))
        expected_python = release_root / ".venv/bin/python"
        current_python = Path(sys.executable)
        release_python_identity_valid = (
            release_python == expected_python
            and release_python.exists()
            and release_python.resolve(strict=True)
            == current_python.resolve(strict=True)
        )
        executable_identity_valid = (
            isinstance(raw.get("executable"), str)
            and Path(raw["executable"]) == release_python
            and Path(raw["executable"]).resolve(strict=True)
            == current_python.resolve(strict=True)
        )
    except (OSError, RuntimeError, ValueError):
        pass

    try:
        pip_identity_valid = (
            raw.get("pip_version") == f"pip {importlib.metadata.version('pip')}"
        )
    except importlib.metadata.PackageNotFoundError:
        pip_identity_valid = False
    protocol_identity_valid = (
        raw.get("mcp_protocol_version") in DEPLOYMENT_PROTOCOL_VERSIONS
    )
    python_runtime_identity_valid = (
        raw.get("python_version") == platform.python_version()
        and raw.get("python_implementation") == platform.python_implementation()
    )
    recorded_platform = raw.get("platform")
    current_platform = platform.platform()
    platform_identity_valid = recorded_platform == current_platform

    artifact_integrity_valid = all(
        (
            schema_valid,
            repo_head_valid,
            runtime_input_identity_valid,
            lock_identity_valid,
            source_snapshot_identity_valid,
            runtime_asset_snapshot_identity_valid,
            embedded_contract_valid,
            entrypoint_contract_identity_valid,
            agent_instructions_identity_valid,
            protocol_identity_valid,
        )
    )
    runtime_binding_valid = all(
        (
            release_path_valid,
            release_id_valid,
            stable_runtime_manifest_valid,
            runtime_pointer_valid,
            source_identity_valid,
            runtime_asset_identity_valid,
            entrypoint_path_valid,
            release_python_identity_valid,
            executable_identity_valid,
            pip_identity_valid,
        )
    )
    environment_compatibility_valid = all(
        (
            python_runtime_identity_valid,
            _platform_environment_compatible(recorded_platform, current_platform),
        )
    )
    provenance_valid = all(
        (
            artifact_integrity_valid,
            runtime_binding_valid,
            environment_compatibility_valid,
        )
    )

    allowed = {
        key: raw.get(key)
        for key in (
            "schema_version",
            "release_id",
            "repo_head",
            "entrypoint_contract_sha256",
            "agent_instructions",
            "source_sha256",
            "source_sha256s",
            "runtime_asset_sha256s",
            "runtime_input_sha256",
            "runtime_lock_sha256",
            "mcp_protocol_version",
            "python_version",
            "python_implementation",
            "platform",
            "executable",
            "pip_version",
            "created_at_unix",
            "completion_status",
        )
    }
    return {
        **base,
        "manifest_parse_valid": True,
        "manifest_schema_valid": schema_valid,
        "release_path_valid": release_path_valid,
        "release_id_valid": release_id_valid,
        "repo_head_valid": repo_head_valid,
        "stable_runtime_manifest_valid": stable_runtime_manifest_valid,
        "runtime_pointer_valid": runtime_pointer_valid,
        "runtime_input_identity_valid": runtime_input_identity_valid,
        "lock_identity_valid": lock_identity_valid,
        "source_snapshot_identity_valid": source_snapshot_identity_valid,
        "source_snapshot_identity_by_module": snapshot_identity_by_module,
        "runtime_asset_snapshot_identity_valid": runtime_asset_snapshot_identity_valid,
        "runtime_asset_snapshot_identity_by_destination": (
            runtime_asset_snapshot_identity_by_destination
        ),
        "source_identity_valid": source_identity_valid,
        "source_identity_by_module": module_identity_by_module,
        "runtime_asset_identity_valid": runtime_asset_identity_valid,
        "runtime_asset_identity_by_destination": runtime_asset_identity_by_destination,
        "embedded_contract_valid": embedded_contract_valid,
        "entrypoint_contract_identity_valid": entrypoint_contract_identity_valid,
        "agent_instructions_identity_valid": agent_instructions_identity_valid,
        "entrypoint_path_valid": entrypoint_path_valid,
        "release_python_identity_valid": release_python_identity_valid,
        "executable_identity_valid": executable_identity_valid,
        "pip_identity_valid": pip_identity_valid,
        "protocol_identity_valid": protocol_identity_valid,
        "python_runtime_identity_valid": python_runtime_identity_valid,
        "platform_identity_valid": platform_identity_valid,
        "artifact_integrity_valid": artifact_integrity_valid,
        "runtime_binding_valid": runtime_binding_valid,
        "environment_compatibility_valid": environment_compatibility_valid,
        "provenance_valid": provenance_valid,
        **allowed,
    }


def _runtime_connector_observed_tools() -> dict[str, Any]:
    manager = getattr(mcp, "_tool_manager", None)
    raw_registered = getattr(manager, "_tools", {})
    if not isinstance(raw_registered, dict) or not raw_registered:
        raise RuntimeError("runtime tool registry is unavailable")
    runtime_tools: list[dict[str, Any]] = []
    for name, info in sorted(raw_registered.items()):
        parameters = getattr(info, "parameters", None)
        if not isinstance(parameters, dict):
            raise RuntimeError(f"runtime schema is unavailable for {name}")
        runtime_tools.append({"name": str(name), "inputSchema": parameters})
    return grabowski_connector_contract.mixed_artifact_from_runtime_tools(
        runtime_tools
    )


def _transport_roundtrip_runtime_binding() -> dict[str, str]:
    deployment = _deployment_metadata()
    if (
        deployment.get("completion_status") != "complete"
        or deployment.get("runtime_binding_valid") is not True
        or deployment.get("artifact_integrity_valid") is not True
        or deployment.get("agent_instructions_identity_valid") is not True
    ):
        raise RuntimeError(
            "transport roundtrip requires a complete integrity-valid runtime"
        )
    release_id = deployment.get("release_id")
    repo_head = deployment.get("repo_head")
    if not isinstance(release_id, str) or not release_id:
        raise RuntimeError("transport runtime release id is unavailable")
    if (
        not isinstance(repo_head, str)
        or re.fullmatch(r"[0-9a-f]{40}", repo_head) is None
    ):
        raise RuntimeError("transport runtime repository head is unavailable")
    manager = getattr(mcp, "_tool_manager", None)
    raw_registered = getattr(manager, "_tools", {})
    if not isinstance(raw_registered, dict) or not raw_registered:
        raise RuntimeError("transport runtime tool registry is unavailable")
    registered = sorted(str(name) for name in raw_registered)
    registered_names_sha256 = hashlib.sha256(
        json.dumps(
            registered,
            ensure_ascii=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    return grabowski_transport_roundtrip.validate_runtime_binding(
        {
            "release_id": release_id,
            "repo_head": repo_head,
            "registered_names_sha256": registered_names_sha256,
            "agent_instructions_sha256": AGENT_INSTRUCTIONS_SHA256,
        }
    )


def _transport_secure_owned_file(path: Path, *, maximum_bytes: int) -> bytes:
    try:
        linked = os.lstat(path)
    except FileNotFoundError:
        raise
    if (
        statmod.S_ISLNK(linked.st_mode)
        or not statmod.S_ISREG(linked.st_mode)
        or linked.st_uid != os.geteuid()
        or (statmod.S_IMODE(linked.st_mode) & 0o077) != 0
        or linked.st_nlink != 1
    ):
        raise RuntimeError(f"transport connector identity file is unsafe: {path.name}")
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        if (
            opened.st_dev != linked.st_dev
            or opened.st_ino != linked.st_ino
            or opened.st_mode != linked.st_mode
            or opened.st_uid != linked.st_uid
            or opened.st_gid != linked.st_gid
            or opened.st_nlink != linked.st_nlink
        ):
            raise RuntimeError(
                f"transport connector identity changed during open: {path.name}"
            )
        payload = os.read(fd, maximum_bytes + 1)
        if len(payload) > maximum_bytes or os.read(fd, 1):
            raise RuntimeError(
                f"transport connector identity file exceeds size bound: {path.name}"
            )
        return payload
    finally:
        os.close(fd)


def _transport_connector_identity_root_ready() -> bool:
    try:
        linked = os.lstat(_TRANSPORT_CONNECTOR_IDENTITY_ROOT)
    except FileNotFoundError:
        return False
    if (
        statmod.S_ISLNK(linked.st_mode)
        or not statmod.S_ISDIR(linked.st_mode)
        or linked.st_uid != os.geteuid()
        or (statmod.S_IMODE(linked.st_mode) & 0o077) != 0
    ):
        raise RuntimeError("transport connector identity root is unsafe")
    return True


def _transport_connector_identity_required() -> bool:
    if not _transport_connector_identity_root_ready():
        return False
    try:
        payload = _transport_secure_owned_file(
            _TRANSPORT_CONNECTOR_ENFORCEMENT_MARKER, maximum_bytes=64
        )
    except FileNotFoundError:
        return False
    if payload not in {b"required-v1", b"required-v1\n"}:
        raise RuntimeError("transport connector enforcement marker is invalid")
    return True


def _transport_enrolled_connector_capabilities() -> list[tuple[str, str]]:
    if not _transport_connector_identity_root_ready():
        return []
    paths = sorted(
        path
        for path in _TRANSPORT_CONNECTOR_IDENTITY_ROOT.iterdir()
        if path.name.endswith(_TRANSPORT_CONNECTOR_TOKEN_SUFFIX)
    )
    if len(paths) > _TRANSPORT_CONNECTOR_MAX_IDENTITIES:
        raise RuntimeError("too many transport connector identities are enrolled")
    identities: list[tuple[str, str]] = []
    token_digests: set[str] = set()
    for path in paths:
        connector_id = path.name[: -len(_TRANSPORT_CONNECTOR_TOKEN_SUFFIX)]
        if _TRANSPORT_CONNECTOR_ID_RE.fullmatch(connector_id) is None:
            raise RuntimeError("transport connector identity name is invalid")
        payload = _transport_secure_owned_file(path, maximum_bytes=256)
        try:
            token = payload.decode("ascii")
        except UnicodeDecodeError as exc:
            raise RuntimeError(
                f"transport connector capability is not ASCII: {connector_id}"
            ) from exc
        if token.endswith("\n"):
            token = token[:-1]
        if _TRANSPORT_CONNECTOR_TOKEN_RE.fullmatch(token) is None:
            raise RuntimeError(
                f"transport connector capability has invalid format: {connector_id}"
            )
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        if digest in token_digests:
            raise RuntimeError("duplicate transport connector capability is enrolled")
        token_digests.add(digest)
        identities.append((connector_id, token))
    return identities


def _transport_context_connector_capability(ctx: Context | None) -> str | None:
    if ctx is None:
        return None
    try:
        request_context = ctx.request_context
    except (AttributeError, RuntimeError, ValueError):
        return None
    request = getattr(request_context, "request", None)
    headers = getattr(request, "headers", None)
    if headers is None:
        return None
    try:
        raw = headers.get(_TRANSPORT_CONNECTOR_CAPABILITY_HEADER)
    except (AttributeError, RuntimeError, TypeError, ValueError):
        return None
    if raw is None:
        return None
    if not isinstance(raw, str) or _TRANSPORT_CONNECTOR_TOKEN_RE.fullmatch(raw) is None:
        raise RuntimeError("transport connector capability header is invalid")
    return raw


def _transport_context_header(ctx: Context | None, name: str) -> str | None:
    if ctx is None:
        return None
    try:
        request_context = ctx.request_context
    except (AttributeError, RuntimeError, ValueError):
        return None
    request = getattr(request_context, "request", None)
    headers = getattr(request, "headers", None)
    if headers is None:
        return None
    try:
        raw = headers.get(name)
    except (AttributeError, RuntimeError, TypeError, ValueError):
        return None
    if raw is None:
        return None
    if not isinstance(raw, str) or "\x00" in raw or "\r" in raw or "\n" in raw:
        raise RuntimeError(f"transport header is invalid: {name}")
    return raw


def _transport_connector_identity(ctx: Context | None) -> str | None:
    """Resolve a server-enrolled connector capability to its canonical id.

    Missing capability headers remain a non-connector/local-read condition here;
    callers that require a connector identity enforce that requirement separately.
    Supplied but unknown capabilities always fail closed.
    """
    supplied = _transport_context_connector_capability(ctx)
    if supplied is None:
        return None
    matches = [
        connector_id
        for connector_id, enrolled in _transport_enrolled_connector_capabilities()
        if hmac.compare_digest(supplied, enrolled)
    ]
    if len(matches) != 1:
        raise RuntimeError("transport connector capability is not enrolled")
    return matches[0]


def _flowlines_verified_identity(request_context: Any) -> dict[str, str] | None:
    """Return the server-enrolled connector identity for telemetry when present."""
    class _ContextAdapter:
        def __init__(self, request_context: Any) -> None:
            self.request_context = request_context

    connector_id = _transport_connector_identity(_ContextAdapter(request_context))
    if connector_id is None:
        # Streamable HTTP/SSE attach the transport request to RequestContext.
        # A transport request without an enrolled connector must never fall back
        # to client-supplied telemetry identity. Stdio/local contexts keep the
        # existing metadata fallback because their transport request is absent.
        if getattr(request_context, "request", None) is not None:
            raise RuntimeError(
                "Flowlines transport telemetry requires an enrolled connector identity"
            )
        return None
    return {"id": connector_id}


def _transport_registered_tool_names() -> list[str]:
    manager = getattr(mcp, "_tool_manager", None)
    raw_registered = getattr(manager, "_tools", {})
    if not isinstance(raw_registered, dict) or not raw_registered:
        raise RuntimeError("transport connector tool registry is unavailable")
    return sorted(str(name) for name in raw_registered)


def _transport_connector_tool_policy(
    ctx: Context | None,
) -> dict[str, Any] | None:
    connector_id = _transport_connector_identity(ctx)
    if connector_id is None:
        return None
    try:
        return grabowski_connector_policy.load_policy(
            _TRANSPORT_CONNECTOR_IDENTITY_ROOT,
            connector_id,
            registered_tools=_transport_registered_tool_names(),
        )
    except grabowski_connector_policy.ConnectorPolicyError as exc:
        raise RuntimeError(str(exc)) from exc


def _transport_tool_read_only_hint(tool: Any) -> bool | None:
    annotations = getattr(tool, "annotations", None)
    hint = getattr(annotations, "readOnlyHint", None)
    if hint is None:
        values = getattr(annotations, "values", None)
        if isinstance(values, dict):
            hint = values.get("readOnlyHint")
    return hint if isinstance(hint, bool) else None


def _transport_exact_argument_read_only_call(
    tool_name: str, arguments: Any
) -> bool:
    return (
        tool_name == "grabowski_operation_run"
        and isinstance(arguments, dict)
        and arguments.get("operation") == "maulwurf-recovery-status"
        and set(arguments) <= {"operation", "parameters"}
        and arguments.get("parameters") is None
    )


def _transport_authorize_connector_tool(
    ctx: Context | None,
    tool_name: str,
    arguments: Any = None,
) -> dict[str, Any] | None:
    """Enforce the principal-bound tool policy before any domain tool runs."""
    connector_id = _transport_connector_identity(ctx)
    if connector_id is None:
        if _transport_connector_identity_required():
            tool = getattr(mcp, "_tool_manager", None)
            lookup = getattr(tool, "get_tool", None)
            registered = lookup(tool_name) if callable(lookup) else None
            if (_transport_tool_read_only_hint(registered) is not True
                    and not _transport_exact_argument_read_only_call(tool_name, arguments)):
                raise RuntimeError("stable transport connector identity is required")
        return None
    if connector_id == "nabu" and not grabowski_connector_policy.nabu_allowed(
        tool_name, arguments, lambda: grabowski_status(view="minimal", ctx=ctx)
    ):
        raise RuntimeError("transport connector nabu is not authorized for this action")
    try:
        policy = grabowski_connector_policy.load_policy(
            _TRANSPORT_CONNECTOR_IDENTITY_ROOT,
            connector_id,
            registered_tools=_transport_registered_tool_names(),
        )
        if not grabowski_connector_policy.tool_allowed(policy, tool_name):
            raise RuntimeError(
                f"transport connector {connector_id} is not authorized for tool {tool_name}"
            )
        if policy.get("read_only_only") is True:
            manager = getattr(mcp, "_tool_manager", None)
            get_tool = getattr(manager, "get_tool", None)
            tool = get_tool(tool_name) if callable(get_tool) else None
            if (
                _transport_tool_read_only_hint(tool) is not True
                and not _transport_exact_argument_read_only_call(tool_name, arguments)
            ):
                raise RuntimeError(
                    f"transport connector {connector_id} requires an explicitly read-only tool: {tool_name}"
                )
    except grabowski_connector_policy.ConnectorPolicyError as exc:
        raise RuntimeError(str(exc)) from exc
    return {
        "connector_id": connector_id,
        "policy_mode": policy.get("mode"),
        "read_only_only": bool(policy.get("read_only_only")),
        "policy_enforced": bool(policy.get("enforced")),
    }


def _transport_connector_capability_scope(
    ctx: Context | None,
) -> dict[str, str] | None:
    connector_id = _transport_connector_identity(ctx)
    required = _transport_connector_identity_required()
    if connector_id is None:
        if required:
            raise RuntimeError("stable transport connector identity is required")
        return None
    label = hashlib.sha256(
        b"grabowski-connector-identity-scope-v2\x00"
        + connector_id.encode("utf-8")
    ).hexdigest()
    return grabowski_transport_roundtrip.validate_client_scope(
        {"kind": "connector_capability", "label": label}
    )

def _retirement_state_scope_sha256() -> str:
    return grabowski_client_snapshot._retirement_state_scope_sha256()


def _reposkop_retirement_server_binding(ctx: Context | None) -> dict[str, Any]:
    connector_id = _transport_connector_identity(ctx)
    surface_id = _REPOSKOP_RETIREMENT_SURFACE_BY_CONNECTOR_ID.get(connector_id)
    if surface_id is None:
        raise RuntimeError("Reposkop retirement requires a supported enrolled connector identity")
    scope = _transport_connector_capability_scope(ctx)
    if scope is None or scope.get("kind") != "connector_capability":
        raise RuntimeError("Reposkop retirement requires a connector-capability client scope")
    runtime = _transport_roundtrip_runtime_binding()
    return {
        "schema_version": 1,
        "connector_id": connector_id,
        "surface_id": surface_id,
        "client_scope_kind": scope["kind"],
        "client_scope_sha256": grabowski_transport_roundtrip.client_scope_sha256(scope),
        "state_scope_sha256": _retirement_state_scope_sha256(),
        "runtime_binding_sha256": grabowski_transport_assertion.runtime_binding_sha256(runtime),
        "release_id": runtime["release_id"],
        "repo_head": runtime["repo_head"],
        "registered_names_sha256": runtime["registered_names_sha256"],
        "agent_instructions_sha256": runtime["agent_instructions_sha256"],
    }


def _transport_signed_one_call_evidence(
    ctx: Context | None,
    *,
    tool_name: str,
    arguments_sha256: str,
    runtime_binding: dict[str, str],
    arguments: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    # Atomic transport execution already owns one server-created, exact-target
    # capability.  Do not consume the outer signed carrier a second time inside
    # that in-process dispatch.  The operator gate must still consume the
    # reserved roundtrip verification for this exact tool + argument digest.
    if grabowski_transport_roundtrip.execution_capability_active():
        return None
    version = _transport_context_header(ctx, _TRANSPORT_INGRESS_VERSION_HEADER)
    if version is None:
        return None
    if version != grabowski_transport_assertion.ASSERTION_VERSION:
        raise RuntimeError("transport ingress assertion version is unsupported")
    supplied = _transport_context_connector_capability(ctx)
    scope = _transport_connector_capability_scope(ctx)
    if supplied is None or scope is None:
        raise RuntimeError("signed one-call transport requires an enrolled connector capability")
    request_id = _transport_context_header(ctx, _TRANSPORT_REQUEST_ID_HEADER)
    issued_raw = _transport_context_header(ctx, _TRANSPORT_REQUEST_TIMESTAMP_HEADER)
    audience = _transport_context_header(ctx, _TRANSPORT_REQUEST_AUDIENCE_HEADER)
    body_sha256 = _transport_context_header(ctx, _TRANSPORT_REQUEST_BODY_SHA256_HEADER)
    session_id = _transport_context_header(ctx, _TRANSPORT_MCP_SESSION_ID_HEADER) or ""
    asserted_runtime_binding_sha256 = _transport_context_header(
        ctx, _TRANSPORT_RUNTIME_BINDING_SHA256_HEADER
    )
    mac_sha256 = _transport_context_header(ctx, _TRANSPORT_REQUEST_MAC_HEADER)
    if None in {
        request_id,
        issued_raw,
        audience,
        body_sha256,
        asserted_runtime_binding_sha256,
        mac_sha256,
    }:
        raise RuntimeError("signed one-call transport assertion is incomplete")
    try:
        issued_at_unix = int(str(issued_raw), 10)
    except ValueError as exc:
        raise RuntimeError("signed one-call transport timestamp is invalid") from exc
    runtime_binding_sha256 = grabowski_transport_assertion.runtime_binding_sha256(
        runtime_binding
    )
    try:
        evidence = grabowski_transport_assertion.consume_assertion(
            secret=supplied,
            client_scope_sha256=grabowski_transport_roundtrip.client_scope_sha256(scope),
            runtime_binding_sha256=runtime_binding_sha256,
            asserted_runtime_binding_sha256=str(asserted_runtime_binding_sha256),
            request_id=str(request_id),
            issued_at_unix=issued_at_unix,
            audience=str(audience),
            tool_name=tool_name,
            arguments_sha256=arguments_sha256,
            body_sha256=str(body_sha256),
            mac_sha256=str(mac_sha256),
            session_id=session_id,
            arguments=arguments,
        )
    except grabowski_transport_assertion.TransportAssertionReplay:
        # A durable replay is materially different from a malformed or invalid
        # signed assertion.  The operator may recover it only by consuming an
        # already-existing exact transport-roundtrip verification; do not erase
        # the type here.
        raise
    except grabowski_transport_assertion.TransportAssertionError as exc:
        raise RuntimeError(str(exc)) from exc
    return {**evidence, "client_scope_kind": scope["kind"]}


def _transport_signed_one_call_status(
    ctx: Context | None,
    *,
    runtime_binding: dict[str, str],
) -> dict[str, Any]:
    """Project whether the normal signed-ingress carrier is available.

    This is deliberately not mutation authorization and does not consume the
    request assertion. Exact MAC, request digest and replay checks remain at
    the mutating tool boundary in ``_transport_signed_one_call_evidence``.
    """
    version = _transport_context_header(ctx, _TRANSPORT_INGRESS_VERSION_HEADER)
    if version is None:
        return {
            "schema_version": 1,
            "state": "not_observed",
            "observed": False,
            "ready": False,
            "recommended_next_action": (
                "use signed ingress or the legacy transport roundtrip compatibility path"
            ),
            "does_not_establish": [
                "absence of a signed ingress on another request",
                "future mutation authority",
            ],
        }
    if version != grabowski_transport_assertion.ASSERTION_VERSION:
        return {
            "schema_version": 1,
            "state": "unsupported_assertion_version",
            "observed": True,
            "ready": False,
            "assertion_version": version,
            "recommended_next_action": "repair signed ingress version convergence",
            "does_not_establish": ["future mutation authority"],
        }
    try:
        scope = _transport_connector_capability_scope(ctx)
    except RuntimeError as exc:
        return {
            "schema_version": 1,
            "state": "connector_identity_invalid",
            "observed": True,
            "ready": False,
            "error": type(exc).__name__,
            "recommended_next_action": "repair enrolled connector capability binding",
            "does_not_establish": ["future mutation authority"],
        }
    if scope is None or scope.get("kind") != "connector_capability":
        return {
            "schema_version": 1,
            "state": "connector_identity_missing",
            "observed": True,
            "ready": False,
            "recommended_next_action": "use an enrolled signed-ingress connector",
            "does_not_establish": ["future mutation authority"],
        }
    headers = {
        "request_id": _transport_context_header(ctx, _TRANSPORT_REQUEST_ID_HEADER),
        "issued_at_unix": _transport_context_header(
            ctx, _TRANSPORT_REQUEST_TIMESTAMP_HEADER
        ),
        "audience": _transport_context_header(ctx, _TRANSPORT_REQUEST_AUDIENCE_HEADER),
        "body_sha256": _transport_context_header(
            ctx, _TRANSPORT_REQUEST_BODY_SHA256_HEADER
        ),
        "runtime_binding_sha256": _transport_context_header(
            ctx, _TRANSPORT_RUNTIME_BINDING_SHA256_HEADER
        ),
        "mac_sha256": _transport_context_header(ctx, _TRANSPORT_REQUEST_MAC_HEADER),
    }
    missing = sorted(key for key, value in headers.items() if value is None)
    if missing:
        return {
            "schema_version": 1,
            "state": "assertion_incomplete",
            "observed": True,
            "ready": False,
            "missing_headers": missing,
            "recommended_next_action": "repair signed ingress assertion forwarding",
            "does_not_establish": ["future mutation authority"],
        }
    expected_runtime_binding_sha256 = (
        grabowski_transport_assertion.runtime_binding_sha256(runtime_binding)
    )
    asserted_runtime_binding_sha256 = str(headers["runtime_binding_sha256"])
    if not hmac.compare_digest(
        asserted_runtime_binding_sha256, expected_runtime_binding_sha256
    ):
        return {
            "schema_version": 1,
            "state": "runtime_binding_mismatch",
            "observed": True,
            "ready": False,
            "runtime_binding_sha256": expected_runtime_binding_sha256,
            "recommended_next_action": "converge signed ingress to the current runtime",
            "does_not_establish": ["future mutation authority"],
        }
    try:
        issued_at_unix = int(str(headers["issued_at_unix"]), 10)
        grabowski_transport_assertion.assertion_material(
            request_id=str(headers["request_id"]),
            issued_at_unix=issued_at_unix,
            audience=str(headers["audience"]),
            tool_name="grabowski_status",
            arguments_sha256="0" * 64,
            body_sha256=str(headers["body_sha256"]),
            runtime_binding_sha256=asserted_runtime_binding_sha256,
        )
        mac_sha256 = str(headers["mac_sha256"])
        if len(mac_sha256) != 64 or any(
            char not in "0123456789abcdef" for char in mac_sha256
        ):
            raise grabowski_transport_assertion.TransportAssertionError(
                "transport assertion MAC must be a lowercase SHA-256"
            )
    except (
        ValueError,
        grabowski_transport_assertion.TransportAssertionError,
    ) as exc:
        return {
            "schema_version": 1,
            "state": "assertion_malformed",
            "observed": True,
            "ready": False,
            "error": type(exc).__name__,
            "recommended_next_action": "repair signed ingress assertion forwarding",
            "does_not_establish": ["future mutation authority"],
        }
    try:
        observed_at_unix = int(time.time())
        grabowski_transport_assertion.validate_assertion_freshness(
            issued_at_unix=issued_at_unix,
            now_unix=observed_at_unix,
        )
    except grabowski_transport_assertion.TransportAssertionError as exc:
        return {
            "schema_version": 1,
            "state": "assertion_freshness_invalid",
            "observed": True,
            "ready": False,
            "reason": str(exc),
            "recommended_next_action": (
                "repair signed ingress clock convergence or request latency"
            ),
            "does_not_establish": ["future mutation authority"],
        }
    if headers["audience"] != grabowski_transport_assertion.ASSERTION_AUDIENCE:
        return {
            "schema_version": 1,
            "state": "audience_mismatch",
            "observed": True,
            "ready": False,
            "recommended_next_action": "repair signed ingress audience binding",
            "does_not_establish": ["future mutation authority"],
        }
    return {
        "schema_version": 1,
        "state": "ready",
        "observed": True,
        "ready": True,
        "assertion_version": version,
        "client_scope_kind": scope["kind"],
        "runtime_binding_sha256": expected_runtime_binding_sha256,
        "recommended_next_action": "none",
        "does_not_establish": [
            "MAC verification for this read-only status projection",
            "authorization of any future mutation",
            "application-level success of any mutating tool",
        ],
    }


def _transport_roundtrip_client_scope(
    ctx: Context | None,
) -> dict[str, str]:
    connector_scope = _transport_connector_capability_scope(ctx)
    if connector_scope is not None:
        return connector_scope
    # Rollout-only compatibility: until the secure enforcement marker is
    # installed, callers without the server-validated tunnel capability remain
    # in the existing shared atomic-execution partition.  Client-declared meta
    # is deliberately ignored and never becomes authority.
    return grabowski_transport_roundtrip.validate_client_scope(
        {
            "kind": "shared_unlabeled",
            "label": grabowski_transport_roundtrip.SHARED_UNLABELED_SCOPE,
        }
    )


def _transport_roundtrip_status(ctx: Context | None) -> dict[str, Any]:
    try:
        client_scope = _transport_roundtrip_client_scope(ctx)
    except RuntimeError as exc:
        return {
            "schema_version": 1,
            "state": "connector_identity_required",
            "mutation_gate_open": False,
            "error": type(exc).__name__,
            "recommended_next_action": (
                "use an enrolled tunnel connector capability before mutation"
            ),
            "does_not_establish": [
                "authenticated human identity",
                "mutation authority without a connector capability",
                "application-level success of any mutating tool",
            ],
        }
    try:
        runtime_binding = _transport_roundtrip_runtime_binding()
    except (RuntimeError, ValueError) as exc:
        return {
            "schema_version": 1,
            "state": "runtime_invalid",
            "mutation_gate_open": False,
            "error": type(exc).__name__,
            "recommended_next_action": (
                "repair runtime integrity before transport verification"
            ),
            "does_not_establish": [
                "application-level success of any mutating tool",
                "absence of response loss after a later mutation",
            ],
        }
    legacy_status = grabowski_transport_roundtrip.status(
        client_scope=client_scope,
        runtime_binding=runtime_binding,
    )
    signed_one_call = _transport_signed_one_call_status(
        ctx, runtime_binding=runtime_binding
    )
    legacy_recommended_next_action = str(
        legacy_status.get(
            "recommended_next_action",
            "complete a fresh transport roundtrip before mutation",
        )
    )
    if signed_one_call.get("ready") is True:
        return {
            **legacy_status,
            "normal_mutation_path": "signed_one_call",
            "normal_mutation_path_ready": True,
            "legacy_roundtrip_required": False,
            "legacy_recommended_next_action": legacy_recommended_next_action,
            "signed_one_call": signed_one_call,
            "recommended_next_action": "none",
        }
    if signed_one_call.get("observed") is True:
        return {
            **legacy_status,
            "normal_mutation_path": "signed_one_call",
            "normal_mutation_path_ready": False,
            "legacy_roundtrip_required": False,
            "legacy_recommended_next_action": legacy_recommended_next_action,
            "signed_one_call": signed_one_call,
            "recommended_next_action": str(
                signed_one_call.get(
                    "recommended_next_action",
                    "repair signed ingress before mutation",
                )
            ),
        }
    return {
        **legacy_status,
        "normal_mutation_path": "legacy_roundtrip",
        "normal_mutation_path_ready": legacy_status.get("mutation_gate_open") is True,
        "legacy_roundtrip_required": True,
        "signed_one_call": signed_one_call,
    }


def _runtime_tool_contract_summary(
    deployment: dict[str, Any] | None = None,
) -> dict[str, Any]:
    expected: list[str] = []
    manifest_error: str | None = None
    try:
        payload = json.loads(
            _ensure_regular_text_file(DEPLOYMENT_MANIFEST, 2_000_000).decode("utf-8")
        )
        contract = payload.get("entrypoint_contract", {})
        raw_expected = contract.get("expected_tools", [])
        if not isinstance(raw_expected, list) or not all(
            isinstance(item, str) for item in raw_expected
        ):
            raise ValueError("deployment manifest expected_tools is not a string list")
        expected = sorted(set(raw_expected))
    except Exception as exc:
        manifest_error = f"{type(exc).__name__}: {exc}"

    manager = getattr(mcp, "_tool_manager", None)
    raw_registered = getattr(manager, "_tools", {})
    registered = (
        sorted(str(name) for name in raw_registered)
        if isinstance(raw_registered, dict)
        else []
    )

    def names_sha256(names: list[str]) -> str:
        return hashlib.sha256(
            json.dumps(
                names,
                ensure_ascii=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()

    expected_set = set(expected)
    registered_set = set(registered)
    expected_names_sha256 = names_sha256(expected)
    registered_names_sha256 = names_sha256(registered)
    runtime_matches = manifest_error is None and expected_set == registered_set
    deployment = _deployment_metadata() if deployment is None else deployment
    release_id = deployment.get("release_id")
    repo_head = deployment.get("repo_head")
    if (
        runtime_matches
        and isinstance(release_id, str)
        and release_id
        and isinstance(repo_head, str)
        and re.fullmatch(r"[0-9a-f]{40}", repo_head) is not None
    ):
        try:
            runtime_observed_tools = _runtime_connector_observed_tools()
        except RuntimeError:
            runtime_observed_tools = None
        client_snapshot = grabowski_client_snapshot.snapshot_status(
            expected_tool_count=len(registered),
            expected_names_sha256=registered_names_sha256,
            expected_release_id=release_id,
            expected_repo_head=repo_head,
            expected_agent_instructions_sha256=AGENT_INSTRUCTIONS_SHA256,
            expected_runtime_tools=runtime_observed_tools,
        )
    else:
        client_snapshot = {
            "state": "server_contract_invalid",
            "observable": False,
            "fresh": False,
            "matched": False,
            "recommended_next_action": (
                "repair the server tool or deployment contract before binding a client snapshot"
            ),
            "does_not_establish": [
                "platform-enforced client snapshot identity",
                "client instruction compliance",
                "resistance to compromised same-uid code",
            ],
        }
    return {
        "expected_tool_count": len(expected),
        "registered_tool_count": len(registered),
        "name_hash_contract": "sha256-json-sorted-utf8-v1",
        "expected_names_sha256": expected_names_sha256,
        "registered_names_sha256": registered_names_sha256,
        "runtime_matches_deployment_contract": runtime_matches,
        "missing_from_runtime": sorted(expected_set - registered_set)[:50],
        "unexpected_in_runtime": sorted(registered_set - expected_set)[:50],
        "manifest_error": manifest_error,
        "client_snapshot": client_snapshot,
        "client_snapshot_observable": bool(client_snapshot.get("observable")),
        "client_schema_snapshot_observable": bool(
            client_snapshot.get("schema_observable")
        ),
        "platform_connector_snapshot_observable": bool(
            client_snapshot.get("platform_connector_snapshot_observable")
        ),
        "platform_connector_schema_observable": bool(
            client_snapshot.get("platform_connector_schema_observable")
        ),
        "platform_connector_snapshot_fresh": bool(
            client_snapshot.get("platform_connector_snapshot_fresh")
        ),
        "platform_connector_snapshot_matched": bool(
            client_snapshot.get("platform_connector_snapshot_matched")
        ),
        "platform_publication_contract_matches": bool(
            client_snapshot.get("platform_publication_contract_matches")
        ),
        "platform_publication_pending": bool(
            client_snapshot.get("platform_publication_pending")
        ),
        "platform_publication_state": client_snapshot.get(
            "platform_publication_state"
        ),
        "platform_publication_request_id": client_snapshot.get(
            "platform_publication_request_id"
        ),
        "platform_publication_contract_sha256": client_snapshot.get(
            "platform_publication_contract_sha256"
        ),
        "platform_observation_scope": client_snapshot.get(
            "platform_observation_scope"
        ),
        "platform_observation_id": client_snapshot.get("platform_observation_id"),
        "platform_missing_tools": client_snapshot.get("platform_missing_tools", []),
        "platform_extra_tools": client_snapshot.get("platform_extra_tools", []),
        "platform_schema_mismatches": client_snapshot.get(
            "platform_schema_mismatches", []
        ),
        "platform_evidence_state": client_snapshot.get("platform_evidence_state"),
        "client_snapshot_verification_model": client_snapshot.get("verification_model"),
        "refresh_required_when_client_count_or_hash_differs": True,
    }


def _operator_relay_protocol() -> dict[str, Any]:
    return grabowski_operator_relay.operator_relay_protocol()


STATUS_VIEWS = consumer_surface.CONSUMER_VIEWS
STATUS_VIEW_ALIASES = consumer_surface.CONSUMER_VIEW_ALIASES


def _normalize_status_view(value: str) -> str:
    return consumer_surface.normalize_view(value)


def _project_status_fields(
    payload: dict[str, Any],
    fields: list[str] | None,
) -> dict[str, Any]:
    return consumer_surface.project_fields(
        payload,
        fields=fields,
        required=(
            "schema_version",
            "view",
            "healthy",
            "warnings",
            "recommended_next_action",
            "does_not_establish",
        ),
    )


def _coding_agent_catalog_health() -> dict[str, Any]:
    try:
        import grabowski_coding_agent_router

        return grabowski_coding_agent_router.coding_agent_catalog_health()
    except Exception as exc:  # pragma: no cover - defensive status boundary
        return {
            "ready": False,
            "error_type": type(exc).__name__,
            "error": str(exc)[:512],
        }


def _operator_system_overview(
    *,
    runtime_healthy: bool,
    client_snapshot: dict[str, Any],
    coding_agent_catalog: dict[str, Any],
    normal_mutation_path_ready: bool,
) -> dict[str, Any]:
    tasks: dict[str, Any] = {
        "available": False,
        "projection_counts": {},
        "unknown_state_count": None,
    }
    leases: dict[str, Any] = {"available": False, "active_count": None}
    obligations: dict[str, Any] = {
        "available": False,
        "attention_count": None,
        "integrity_error_count": None,
    }
    errors: list[dict[str, str]] = []
    try:
        import grabowski_tasks

        task_payload = grabowski_tasks.grabowski_task_list(
            limit=1,
            view="minimal",
            read_only=True,
        )
        tasks = {
            "available": True,
            "state_counts": task_payload.get("state_counts", {}),
            "projection_counts": task_payload.get("projection_counts", {}),
            "projection_counts_overlap": task_payload.get("projection_counts_overlap"),
            "unknown_state_count": task_payload.get("unknown_state_count"),
            "snapshot_complete": task_payload.get("state_counts_complete"),
            "reconciliation_performed": task_payload.get("reconciliation_performed"),
            "reconciliation_evidence": (
                grabowski_tasks.task_reconcile_ready_evidence_readonly()
                if callable(
                    getattr(grabowski_tasks, "task_reconcile_ready_evidence_readonly", None)
                )
                else task_payload.get("reconciliation_evidence", {"status": "missing"})
            ),
        }
    except Exception as exc:  # pragma: no cover - defensive status boundary
        errors.append({"component": "tasks", "error": type(exc).__name__})
    try:
        import grabowski_resources

        active_count = grabowski_resources.count_resources(
            include_expired=False,
            read_only=True,
        )
        leases = {
            "available": True,
            "active_count": active_count,
            "count_complete": True,
            "may_be_truncated": False,
        }
    except Exception as exc:  # pragma: no cover - defensive status boundary
        errors.append({"component": "leases", "error": type(exc).__name__})
    try:
        import grabowski_operator_obligation

        obligation_limit = 100
        obligation_payload = grabowski_operator_obligation.list_obligations(
            {
                "state": "attention",
                "limit": obligation_limit,
                "summary_only": True,
            }
        )
        obligations = {
            "available": True,
            "attention_count": obligation_payload.get("record_count"),
            "integrity_error_count": len(
                obligation_payload.get("integrity_errors", [])
            ),
            "scan_truncated": obligation_payload.get("scan_truncated"),
            "bounded_limit": obligation_limit,
        }
    except Exception as exc:  # pragma: no cover - defensive status boundary
        errors.append(
            {"component": "operator_obligations", "error": type(exc).__name__}
        )

    snapshot_observable = bool(client_snapshot.get("observable"))
    platform_connector_snapshot_observable = bool(
        client_snapshot.get("platform_connector_snapshot_observable")
    )
    platform_connector_snapshot_fresh = bool(
        client_snapshot.get(
            "platform_connector_snapshot_fresh", client_snapshot.get("fresh")
        )
    )
    platform_connector_snapshot_matched = bool(
        client_snapshot.get(
            "platform_connector_snapshot_matched", client_snapshot.get("matched")
        )
    )
    platform_connector_snapshot_ready = (
        platform_connector_snapshot_observable
        and platform_connector_snapshot_fresh
        and platform_connector_snapshot_matched
    )
    platform_publication_state = client_snapshot.get("platform_publication_state")
    platform_publication_ready = (
        platform_publication_state == "platform_converged"
        and client_snapshot.get("platform_publication_pending") is False
    )
    platform_publication_blocking = platform_publication_state in {
        "invalid",
        "outcome_unknown",
        "runtime_contract_changed",
    }
    external_client_schema_fault = (
        bool(client_snapshot.get("external_client_snapshot_observable"))
        and bool(client_snapshot.get("schema_evidence_observed"))
        and not bool(client_snapshot.get("historical_schema_evidence_only"))
        and client_snapshot.get("schema_contract_matches") is not True
    )
    schema_match_explicit = (
        client_snapshot.get("server_loopback_schema_contract_matches") is True
        or client_snapshot.get("schema_contract_matches") is True
    )
    schema_evidence_explicit = (
        "server_loopback_schema_contract_matches" in client_snapshot
        or "schema_contract_matches" in client_snapshot
        or bool(client_snapshot.get("schema_evidence_observed"))
    )
    client_schema_execution_ready = (
        not external_client_schema_fault
        and (
            schema_match_explicit
            or (not schema_evidence_explicit and bool(client_snapshot.get("matched")))
        )
    )
    client_execution_ready = (
        snapshot_observable
        and bool(client_snapshot.get("fresh"))
        and bool(client_snapshot.get("matched"))
        and client_schema_execution_ready
        and not bool(client_snapshot.get("runtime_fault_indicated"))
    )
    coding_agent_catalog_ready = coding_agent_catalog.get("ready") is True
    unknown_state_count = tasks.get("unknown_state_count")
    # Read-only status never performs recovery. Only fresh, revision-bound
    # evidence of an authorized quiescent reconciliation can prove readiness.
    reconciliation_evidence = tasks.get("reconciliation_evidence") or {}
    truth_model_ready = (
        tasks.get("available") is True
        and tasks.get("snapshot_complete") is True
        and reconciliation_evidence.get("status") == "verified"
        and unknown_state_count == 0
        and (tasks.get("projection_counts") or {}).get("active") == 0
    )
    components_observable = (
        not errors
        and leases.get("available") is True
        and not leases.get("may_be_truncated")
        and obligations.get("available") is True
        and not obligations.get("scan_truncated")
    )
    execution_ready = (
        runtime_healthy
        and coding_agent_catalog_ready
        and client_execution_ready
        and normal_mutation_path_ready
        and not platform_publication_blocking
        and truth_model_ready
        and components_observable
    )
    operator_ready = execution_ready
    end_to_end_ready = execution_ready and platform_publication_ready
    if not runtime_healthy:
        next_action = "repair runtime integrity before operator mutation"
    elif not coding_agent_catalog_ready:
        next_action = "repair coding-agent catalog semantics before routed execution"
    elif not client_execution_ready:
        next_action = str(
            client_snapshot.get(
                "recommended_next_action",
                "bind a fresh matching connector client snapshot",
            )
        )
    elif not normal_mutation_path_ready:
        next_action = "restore normal signed mutation path before operator mutation"
    elif platform_publication_blocking:
        next_action = str(
            client_snapshot.get(
                "recommended_next_action",
                "repair the invalid platform publication state",
            )
        )
    elif not tasks.get("available"):
        next_action = "restore task projection observability"
    elif errors:
        next_action = "restore observability for the unavailable overview components"
    elif leases.get("may_be_truncated") or obligations.get("scan_truncated"):
        next_action = "narrow or extend bounded component projections before relying on the overview"
    elif unknown_state_count:
        next_action = "resolve unknown task states before relying on projections"
    elif not tasks.get("snapshot_complete"):
        next_action = "restore complete task state counts before relying on readiness"
    elif (tasks.get("projection_counts") or {}).get("active", 0) > 0:
        # An authorized reconciliation cannot certify quiescence while
        # tasks remain active. Do not recommend an impossible retry loop.
        next_action = "wait for active tasks to terminalize, then run authorized reconciliation"
    elif reconciliation_evidence.get("status") == "privileged_live_unverified":
        # READ_ONLY cannot certify a live rootbroker unit from a persisted
        # terminal observation. Repeating reconciliation alone cannot make
        # the cached proof current. Verified terminal tasks require an
        # authorized archival closeout before this cohort can be quiescent.
        next_action = (
            "inspect current privileged tasks with authorized live observation; "
            "archive independently verified terminal tasks through the "
            "authorized task-closeout-archive workflow"
        )
    elif (
        reconciliation_evidence.get("status") == "local_terminal_budget_exceeded"
        and (
            reconciliation_evidence.get("budget") == "scan"
            or (
                type(reconciliation_evidence.get("archive_excess")) is int
                and type(reconciliation_evidence.get("archive_headroom")) is int
                and reconciliation_evidence["archive_excess"]
                > reconciliation_evidence["archive_headroom"]
            )
        )
    ):
        # Archived task rows stay in the live task table and still count toward
        # the readiness scan; neither reconciliation nor archival shrinks it.
        # An observed excess beyond the archive headroom cannot be archived.
        exhausted = (
            "retained terminal task history exceeds the readiness scan budget"
            if reconciliation_evidence.get("budget") == "scan"
            else "the local terminal excess exceeds the remaining archive-history budget"
        )
        next_action = (
            f"{exhausted} and archival cannot resolve it; escalate an authorized "
            "bounded compaction of the retained task history together with its "
            "archive projection before relying on readiness"
        )
    elif reconciliation_evidence.get("status") == "local_terminal_budget_exceeded":
        # READ_ONLY observes at most a bounded local terminal cohort; another
        # reconciliation leaves it unchanged. Archiving exactly the excess fits
        # the archive history budget; archiving more can exceed it.
        excess = reconciliation_evidence.get("archive_excess")
        count = (
            f"exactly {excess} " if type(excess) is int and excess > 0 else "only the excess "
        )
        next_action = (
            "verify current local terminal tasks with authorized live observation; "
            f"archive {count}independently verified terminal tasks through the "
            "authorized task-closeout-archive workflow, no more, so the local "
            "terminal readiness budget fits within the archive history budget"
        )
    elif reconciliation_evidence.get("status") == "local_terminal_transport_unverified":
        # A remote unit cannot be certified by the local read-only observer.
        # Only recommend archive when a complete bounded cohort fits within
        # the remaining archive history; otherwise fail closed.
        remote_count = reconciliation_evidence.get("non_local_terminal_count")
        headroom = reconciliation_evidence.get("archive_headroom")
        if (
            type(remote_count) is int and remote_count > 0
            and type(headroom) is int and headroom >= remote_count
        ):
            next_action = (
                "inspect current remote-host terminal tasks with authorized live "
                f"observation; archive exactly {remote_count} independently verified "
                "terminal tasks through the authorized task-closeout-archive workflow, "
                "no more, within the remaining archive-history budget"
            )
        elif type(remote_count) is int and remote_count > 0 and type(headroom) is int:
            next_action = (
                "inspect current remote-host terminal tasks with authorized live "
                f"observation; {remote_count} non-local tasks exceed the remaining "
                f"archive-history headroom of {headroom}; do not archive further; "
                "escalate authorized bounded compaction of retained task history "
                "and archive projection before relying on readiness"
            )
        else:
            next_action = (
                "inspect current remote-host terminal tasks with authorized live "
                "observation; no verified non-local cohort size and archive headroom "
                "are available, so do not archive until a bounded budget check "
                "proves complete closeout is possible"
            )
    elif reconciliation_evidence.get("status") != "verified":
        next_action = "reconcile live task outcomes through an authorized mutation-capable path"
    elif obligations.get("integrity_error_count"):
        next_action = "inspect operator obligation integrity errors"
    elif obligations.get("attention_count"):
        next_action = "resume or close the highest-priority operator obligation"
    elif (tasks.get("projection_counts") or {}).get("attention", 0):
        next_action = "inspect the highest-priority attention task"
    elif not platform_publication_ready:
        next_action = str(
            client_snapshot.get(
                "recommended_next_action",
                "complete the semantic platform publication lifecycle",
            )
        )
    else:
        next_action = "none"
    source_registry = {
        "grabowski_runtime": {
            "authority": "deployment manifest and audit log",
            "observation_state": "observed",
            "freshness": "current status call",
        },
        "task_store": {
            "authority": "Grabowski task database",
            "observation_state": (
                "observed" if tasks.get("available") else "unavailable"
            ),
            "freshness": "read-only persistent snapshot without terminalization recovery",
        },
        "resource_leases": {
            "authority": "Grabowski resource lease database",
            "observation_state": (
                "observed" if leases.get("available") else "unavailable"
            ),
            "freshness": "current bounded query",
        },
        "operator_obligations": {
            "authority": "operator obligation store",
            "observation_state": (
                "observed" if obligations.get("available") else "unavailable"
            ),
            "freshness": "current bounded scan",
        },
        "platform_publication": {
            "authority": "user-owned immutable platform publication journal",
            "observation_state": platform_publication_state,
            "request_id": client_snapshot.get("platform_publication_request_id"),
            "contract_sha256": client_snapshot.get(
                "platform_publication_contract_sha256"
            ),
            "pending": client_snapshot.get("platform_publication_pending"),
            "freshness": "semantic convergence persists until the tool contract changes",
        },
        "platform_connector_catalog": {
            "authority": "trusted platform connector catalog snapshot",
            "observation_state": client_snapshot.get("platform_evidence_state"),
            "freshness": (client_snapshot.get("platform_snapshot") or {}).get(
                "fresh"
            ),
            "source": (client_snapshot.get("platform_snapshot") or {}).get("source"),
            "trust_contract": (client_snapshot.get("platform_snapshot") or {}).get(
                "authority"
            ),
        },
        "bureau": {
            "authority": "Bureau",
            "observation_state": "target_required",
            "required_binding": ["bureau task or obligation id"],
            "freshness": "not inferred by global status",
        },
        "github_ci": {
            "authority": "GitHub pull request and checks",
            "observation_state": "target_required",
            "required_binding": ["repository", "pull request"],
            "freshness": "must be read live for the selected target",
        },
        "repobrief": {
            "display_name": "RepoGround",
            "authority": "RepoGround bundle receipts",
            "observation_state": "target_required",
            "required_binding": ["repository", "bundle stem"],
            "freshness": "must be verified against the selected source commit",
        },
        "systemkatalog": {
            "authority": "Systemkatalog",
            "observation_state": "target_required",
            "required_binding": ["system identity"],
            "freshness": "not inferred by global status",
        },
        "chronik": {
            "authority": "Chronik operation receipts",
            "observation_state": "target_required",
            "required_binding": ["operation or receipt identity"],
            "freshness": "receipt-bound per operation",
        },
    }
    component_map_snapshot = dict(client_snapshot)
    component_map = grabowski_system_map.build_component_map(
        runtime_healthy=runtime_healthy, client_snapshot=component_map_snapshot, coding_agent_catalog=coding_agent_catalog, tasks=tasks, leases=leases, obligations=obligations, source_registry=source_registry,
    )
    return {
        "schema_version": 2,
        "operator_ready": operator_ready,
        "readiness": {
            "execution_ready": execution_ready,
            "end_to_end_ready": end_to_end_ready,
            "runtime_ready": runtime_healthy,
            "coding_agent_catalog_ready": coding_agent_catalog_ready,
            "client_execution_ready": client_execution_ready,
            "client_schema_execution_ready": client_schema_execution_ready,
            "external_client_schema_fault": external_client_schema_fault,
            "normal_mutation_path_ready": normal_mutation_path_ready,
            "connector_snapshot_ready": platform_connector_snapshot_ready,
            "platform_publication_ready": platform_publication_ready,
            "platform_publication_blocking": platform_publication_blocking,
            "platform_publication_state": platform_publication_state,
            "truth_model_ready": truth_model_ready,
            "components_observable": components_observable,
        },
        "runtime": {"healthy": runtime_healthy},
        "coding_agent_catalog": coding_agent_catalog,
        "connector": {
            "state": client_snapshot.get("state"),
            "observable": snapshot_observable,
            "external_client_snapshot_observable": client_snapshot.get(
                "external_client_snapshot_observable"
            ),
            "platform_snapshot_observable": platform_connector_snapshot_observable,
            "platform_schema_observable": client_snapshot.get(
                "platform_connector_schema_observable"
            ),
            "platform_fresh": client_snapshot.get(
                "platform_connector_snapshot_fresh"
            ),
            "platform_matched": client_snapshot.get(
                "platform_connector_snapshot_matched"
            ),
            "platform_publication_contract_matches": client_snapshot.get(
                "platform_publication_contract_matches"
            ),
            "platform_publication_pending": client_snapshot.get(
                "platform_publication_pending"
            ),
            "platform_publication_state": client_snapshot.get(
                "platform_publication_state"
            ),
            "platform_publication_request_id": client_snapshot.get(
                "platform_publication_request_id"
            ),
            "platform_publication_contract_sha256": client_snapshot.get(
                "platform_publication_contract_sha256"
            ),
            "platform_observation_scope": client_snapshot.get(
                "platform_observation_scope"
            ),
            "platform_observation_id": client_snapshot.get("platform_observation_id"),
            "platform_missing_tools": client_snapshot.get("platform_missing_tools", []),
            "platform_extra_tools": client_snapshot.get("platform_extra_tools", []),
            "platform_schema_mismatches": client_snapshot.get(
                "platform_schema_mismatches", []
            ),
            "platform_evidence_state": client_snapshot.get("platform_evidence_state"),
            "platform_snapshot": client_snapshot.get("platform_snapshot"),
            "server_loopback_observable": client_snapshot.get("server_loopback_observable"),
            "fresh": client_snapshot.get("fresh"),
            "matched": client_snapshot.get("matched"),
            "verification_model": client_snapshot.get("verification_model"),
        },
        "tasks": tasks,
        "leases": leases,
        "operator_obligations": obligations,
        "source_registry": source_registry,
        "component_map": component_map,
        "component_errors": errors,
        "recommended_next_action": next_action,
        "does_not_establish": [
            "platform-enforced client snapshot identity",
            "task output correctness",
            "that attention work is safe to retry unchanged",
            "future mutation authority",
        ],
    }


@mcp.tool(name="grabowski_status", annotations=READ_ANNOTATIONS)
def grabowski_status(
    view: str = "minimal",
    fields: list[str] | None = None,
    ctx: Context | None = None,
) -> dict[str, Any]:
    """Return a consumer-shaped Grabowski status with opt-in evidence detail."""
    selected_view = _normalize_status_view(view)
    policy = _load_policy()
    active_profile = _active_profile(policy)
    deployment = _deployment_metadata()
    tool_contract = _runtime_tool_contract_summary(deployment)
    coding_agent_catalog = _coding_agent_catalog_health()
    audit = _verify_audit_log(AUDIT_LOG)
    audit_writable = bool(audit.get("audit_writable", audit.get("valid")))
    kill_switch = _kill_switch_state()
    integrity_fields = (
        "manifest_parse_valid",
        "manifest_schema_valid",
        "repo_head_valid",
        "agent_instructions_identity_valid",
        "runtime_binding_valid",
        "environment_compatibility_valid",
        "provenance_valid",
        "artifact_integrity_valid",
    )
    integrity = {key: bool(deployment.get(key)) for key in integrity_fields}
    warnings: list[dict[str, Any]] = []
    if deployment.get("completion_status") != "complete" or not all(integrity.values()):
        warnings.append(
            {
                "code": "deployment_integrity_incomplete",
                "failed_checks": sorted(
                    key for key, value in integrity.items() if not value
                ),
            }
        )
    if not bool(audit.get("valid")):
        warnings.append({"code": "audit_invalid", "error": audit.get("error")})
    elif not audit_writable:
        warnings.append(
            {
                "code": "audit_not_writable",
                "state": audit.get("audit_state"),
                "remaining_bytes": audit.get("remaining_bytes"),
            }
        )
    if bool(audit.get("rotation_required")):
        warnings.append(
            {
                "code": "audit_rotation_required",
                "active_bytes": audit.get("active_bytes"),
                "rotation_threshold_bytes": audit.get("rotation_threshold_bytes"),
            }
        )
    if bool(kill_switch.get("engaged")):
        warnings.append({"code": "kill_switch_engaged"})
    if not bool(tool_contract.get("runtime_matches_deployment_contract")):
        warnings.append({"code": "runtime_tool_contract_drift"})
    if coding_agent_catalog.get("ready") is not True:
        warnings.append(
            {
                "code": "coding_agent_catalog_invalid",
                "error_type": coding_agent_catalog.get("error_type"),
                "detail": coding_agent_catalog.get("error"),
            }
        )
    if not bool(deployment.get("agent_instructions_identity_valid")):
        warnings.append({"code": "agent_instructions_drift"})
    client_snapshot = tool_contract.get("client_snapshot", {})
    connector_policy = _transport_connector_tool_policy(ctx)
    connector_principal = (
        {
            "connector_id": connector_policy["connector_id"],
            "policy_mode": connector_policy["mode"],
            "read_only_only": bool(connector_policy.get("read_only_only")),
            "policy_enforced": bool(connector_policy.get("enforced")),
        }
        if connector_policy is not None
        else None
    )
    transport_roundtrip = _transport_roundtrip_status(ctx)
    normal_mutation_path_ready = (
        transport_roundtrip.get("normal_mutation_path_ready") is True
    )
    if not bool(tool_contract.get("client_snapshot_observable")):
        snapshot_state = str(client_snapshot.get("state", "unavailable"))
        warnings.append(
            {
                "code": f"client_snapshot_{snapshot_state}",
                "verification_model": client_snapshot.get("verification_model"),
                "detail": client_snapshot.get(
                    "recommended_next_action",
                    "bind the connector client snapshot to the current server contract",
                ),
            }
        )
    # Platform publication evidence is surfaced explicitly in tool_contract and
    # system_overview. Its absence must not inflate the compact operational warning
    # channel, which is reserved for immediate runtime/action gates.
    if not normal_mutation_path_ready:
        warnings.append(
            {
                "code": "transport_roundtrip_required",
                "state": transport_roundtrip.get("state"),
                "detail": transport_roundtrip.get(
                    "recommended_next_action",
                    "complete a fresh transport roundtrip before mutation",
                ),
            }
        )
    healthy = (
        deployment.get("completion_status") == "complete"
        and all(integrity.values())
        and bool(audit.get("valid"))
        and audit_writable
        and not bool(kill_switch.get("engaged"))
        and bool(tool_contract.get("runtime_matches_deployment_contract"))
    )
    system_overview: dict[str, Any] | None = None
    if selected_view in {"standard", "evidence"}:
        system_overview = _operator_system_overview(
            runtime_healthy=healthy,
            client_snapshot=client_snapshot,
            coding_agent_catalog=coding_agent_catalog,
            normal_mutation_path_ready=normal_mutation_path_ready,
        )
    if bool(audit.get("valid")) and not audit_writable:
        recommended_next_action = "restore audit writability before operator mutation"
    elif not healthy:
        recommended_next_action = "repair runtime integrity before operator mutation"
    elif coding_agent_catalog.get("ready") is not True:
        recommended_next_action = (
            "repair coding-agent catalog semantics before routed execution"
        )
    elif not bool(client_snapshot.get("observable")):
        recommended_next_action = str(
            client_snapshot.get(
                "recommended_next_action",
                "bind the current connector client snapshot",
            )
        )
    elif not normal_mutation_path_ready:
        recommended_next_action = str(
            transport_roundtrip.get(
                "recommended_next_action",
                "complete a fresh transport roundtrip before mutation",
            )
        )
    elif system_overview is not None:
        recommended_next_action = str(system_overview["recommended_next_action"])
    elif client_snapshot.get("platform_publication_state") in {
        "invalid",
        "outcome_unknown",
        "runtime_contract_changed",
    }:
        recommended_next_action = str(
            client_snapshot.get(
                "recommended_next_action",
                "repair the invalid platform publication state",
            )
        )
    elif warnings:
        recommended_next_action = "inspect warnings before mutation"
    elif client_snapshot.get("platform_publication_state") != "platform_converged":
        recommended_next_action = str(
            client_snapshot.get(
                "recommended_next_action",
                "complete the semantic platform publication lifecycle",
            )
        )
    else:
        recommended_next_action = "none"
    base_payload: dict[str, Any] = {
        "schema_version": 3 if selected_view == "minimal" else 2,
        "view": selected_view,
        "service": "grabowski-mcp",
        "healthy": healthy,
        "mode": policy.get("mode", "bounded-read-write"),
        "active_profile": active_profile["name"],
        "access_profiles": sorted(policy.get("profiles", {})),
        "runtime": {
            "release_id": deployment.get("release_id"),
            "repo_head": deployment.get("repo_head"),
            "completion_status": deployment.get("completion_status"),
            "integrity": integrity,
        },
        "tool_contract": {
            "expected_tool_count": tool_contract.get("expected_tool_count"),
            "registered_tool_count": tool_contract.get("registered_tool_count"),
            "name_hash_contract": tool_contract.get("name_hash_contract"),
            "expected_names_sha256": tool_contract.get("expected_names_sha256"),
            "registered_names_sha256": tool_contract.get("registered_names_sha256"),
            "runtime_matches_deployment_contract": tool_contract.get(
                "runtime_matches_deployment_contract"
            ),
            "client_snapshot_observable": tool_contract.get(
                "client_snapshot_observable"
            ),
            "client_schema_snapshot_observable": tool_contract.get(
                "client_schema_snapshot_observable"
            ),
            "platform_connector_snapshot_observable": tool_contract.get(
                "platform_connector_snapshot_observable"
            ),
            "platform_connector_schema_observable": tool_contract.get(
                "platform_connector_schema_observable"
            ),
            "platform_evidence_state": tool_contract.get("platform_evidence_state"),
            "platform_publication_contract_matches": tool_contract.get(
                "platform_publication_contract_matches"
            ),
            "platform_publication_pending": tool_contract.get(
                "platform_publication_pending"
            ),
            "platform_publication_state": tool_contract.get(
                "platform_publication_state"
            ),
            "platform_publication_request_id": tool_contract.get(
                "platform_publication_request_id"
            ),
            "platform_publication_contract_sha256": tool_contract.get(
                "platform_publication_contract_sha256"
            ),
            "platform_observation_scope": tool_contract.get(
                "platform_observation_scope"
            ),
            "platform_observation_id": tool_contract.get("platform_observation_id"),
            "platform_missing_tools": tool_contract.get("platform_missing_tools", []),
            "platform_extra_tools": tool_contract.get("platform_extra_tools", []),
            "platform_schema_mismatches": tool_contract.get(
                "platform_schema_mismatches", []
            ),
            "client_snapshot": client_snapshot,
            "refresh_required_when_client_count_or_hash_differs": tool_contract.get(
                "refresh_required_when_client_count_or_hash_differs"
            ),
        },
        "coding_agent_catalog": coding_agent_catalog,
        "connector_principal": connector_principal,
        "transport_roundtrip": transport_roundtrip,
        "agent_instructions": {
            **_agent_instructions_metadata(),
            "runtime_matches_deployment_manifest": deployment.get(
                "agent_instructions_identity_valid"
            ),
            "client_compliance_observable": False,
        },
        "warnings": warnings,
        "recommended_next_action": recommended_next_action,
        "evidence_refs": {
            "release_id": deployment.get("release_id"),
            "repo_head": deployment.get("repo_head"),
            "audit_last_record_sha256": audit.get("last_record_sha256"),
            "agent_instructions_sha256": AGENT_INSTRUCTIONS_SHA256,
        },
        "does_not_establish": [
            "platform-enforced client snapshot identity",
            "client_instruction_compliance",
            "resistance to compromised same-uid code",
            "individual_tool_behavior_correctness",
            "absence_of_response_loss_after_a_later_mutation",
            "future_action_authority",
        ],
    }
    if selected_view == "minimal":
        compact_tool_contract_keys = (
            "expected_tool_count",
            "registered_tool_count",
            "registered_names_sha256",
            "runtime_matches_deployment_contract",
            "client_snapshot_observable",
            "platform_evidence_state",
            "platform_publication_contract_matches",
            "platform_publication_pending",
            "platform_publication_state",
        )
        compact_snapshot_keys = (
            "state",
            "observable",
            "fresh",
            "matched",
            "verification_model",
            "schema_contract_matches",
            "platform_evidence_state",
            "platform_publication_contract_matches",
            "platform_publication_pending",
            "platform_publication_state",
            "recommended_next_action",
        )
        base_payload["tool_contract"] = {
            key: base_payload["tool_contract"].get(key)
            for key in compact_tool_contract_keys
            if key in base_payload["tool_contract"]
        }
        base_payload["tool_contract"]["client_snapshot"] = {
            key: client_snapshot.get(key)
            for key in compact_snapshot_keys
            if key in client_snapshot
        }
        compact_transport_keys = (
            "state",
            "normal_mutation_path",
            "normal_mutation_path_ready",
            "legacy_roundtrip_required",
            "recommended_next_action",
        )
        base_payload["transport_roundtrip"] = {
            key: transport_roundtrip.get(key)
            for key in compact_transport_keys
            if key in transport_roundtrip
        }
        # Schema 3 preserves the published selected-path readiness field when
        # the transport status exposes it, and adds one always-present,
        # fail-closed effective mutation gate. Schema-2 standard/evidence retain
        # the raw legacy roundtrip gate.
        base_payload["transport_roundtrip"]["mutation_gate_open"] = (
            normal_mutation_path_ready
        )

    if selected_view in {"standard", "evidence"}:
        assert system_overview is not None
        operating_protocol = _operator_relay_protocol()
        workspace_model = operating_protocol.get("workspace_execution_model", {})
        base_payload.update(
            {
                "system_overview": system_overview,
                "capabilities": sorted(_effective_capabilities(policy)),
                "roots": {
                    "read": _profile_values(policy, "read_roots"),
                    "write": _profile_values(policy, "write_roots"),
                    "write_excluded": _profile_values(policy, "write_excluded_roots")
                    or [],
                },
                "kill_switch": kill_switch,
                "audit": {
                    "valid": audit.get("valid"),
                    "writable": audit_writable,
                    "state": audit.get("audit_state"),
                    "records": audit.get("records"),
                    "total_records": audit.get("total_records"),
                    "archived_segment_count": audit.get("archived_segment_count"),
                    "active_bytes": audit.get("active_bytes"),
                    "max_bytes": audit.get("max_bytes"),
                    "remaining_bytes": audit.get("remaining_bytes"),
                    "reserve_bytes": audit.get("reserve_bytes"),
                    "rotation_required": audit.get("rotation_required"),
                    "last_record_sha256": audit.get("last_record_sha256"),
                    "error": audit.get("error"),
                },
                "operating_protocol": {
                    "name": operating_protocol.get("name"),
                    "control_loop": operating_protocol.get("control_loop", []),
                    "external_agent_delegation": workspace_model.get(
                        "external_agent_delegation"
                    ),
                    "automatic_patch_apply": workspace_model.get(
                        "automatic_patch_apply"
                    ),
                    "automatic_winner_selection": workspace_model.get(
                        "automatic_winner_selection"
                    ),
                    "does_not_establish": operating_protocol.get(
                        "does_not_establish", []
                    ),
                },
            }
        )
    if selected_view == "evidence":
        base_payload.update(
            {
                "operating_protocol": _operator_relay_protocol(),
                "trusted_owner": _trusted_owner_enabled(policy),
                "state_dir": str(STATE_DIR),
                "policy_path": str(POLICY_PATH),
                "read_roots": _profile_values(policy, "read_roots"),
                "write_roots": _profile_values(policy, "write_roots"),
                "write_excluded_roots": _profile_values(policy, "write_excluded_roots")
                or [],
                "secret_roots": _secret_root_values(policy),
                "browser_profile_roots": _browser_profile_root_values(policy),
                "secret_export_roots": _secret_export_root_values(policy),
                "latest_complete_bundles_path": str(BUNDLE_REGISTRY),
                "latest_complete_bundles_exists": BUNDLE_REGISTRY.is_file(),
                "deployment": deployment,
                "tool_contract_evidence": tool_contract,
                "capability_requirements": _capability_requirement_summary(policy),
                "forbidden_capabilities": policy.get("forbidden_capabilities", []),
            }
        )
    return _project_status_fields(base_payload, fields)


_FIRST_PARTY_CONSUMED_SIGNED_EVIDENCE: ContextVar[dict[str, Any] | None] = ContextVar(
    "grabowski_first_party_consumed_signed_evidence", default=None,
)


@contextmanager
def _first_party_preconsumed_transport(evidence: dict[str, Any]) -> Iterator[None]:
    """Carry one server-consumed ingress receipt into this exact tool execution.

    FastMCP dispatch admits and consumes the signed request before invoking a
    synchronous handler in a worker thread. The handler must authenticate the
    same already-consumed receipt, never consume the MAC a second time. Caller
    arguments cannot set this private, execution-scoped transport context.
    """
    if (
        _FIRST_PARTY_CONSUMED_SIGNED_EVIDENCE.get() is not None
        or not isinstance(evidence, dict)
        or evidence.get("state") != "consumed"
        or evidence.get("transport_mode") != "signed-one-call-v1"
    ):
        raise RuntimeError("first-party signed transport handoff invalid")
    token = _FIRST_PARTY_CONSUMED_SIGNED_EVIDENCE.set(dict(evidence))
    try:
        yield
    finally:
        _FIRST_PARTY_CONSUMED_SIGNED_EVIDENCE.reset(token)


def _authenticated_self_review_issuer(
    ctx: Context | None, *, tool_name: str, arguments: dict[str, Any],
) -> dict[str, Any]:
    """Use the same real signed request consumed by the outer MCP dispatcher."""
    authorization = _transport_authorize_connector_tool(ctx, tool_name, arguments)
    if not isinstance(authorization, dict):
        raise RuntimeError(
            "first-party semantic review requires an enrolled authenticated connector"
        )
    runtime_binding = _transport_roundtrip_runtime_binding()
    arguments_sha256 = grabowski_transport_assertion.canonical_arguments_sha256(
        arguments
    )
    evidence = _FIRST_PARTY_CONSUMED_SIGNED_EVIDENCE.get()
    if evidence is None:
        # Direct, non-wrapped test or transport entrypoints still require a
        # genuine one-call MAC and exactly one durable replay-filter consume.
        evidence = _transport_signed_one_call_evidence(
            ctx,
            tool_name=tool_name,
            arguments_sha256=arguments_sha256,
            runtime_binding=runtime_binding,
        )
    else:
        # The transport proof was already consumed by this *same* server-owned
        # dispatch. Rebind it to the handler's exact tool, domain arguments,
        # primary connector scope, request identity and immutable release.
        scope = _transport_connector_capability_scope(ctx)
        if (
            not isinstance(scope, dict)
            or evidence.get("tool_name") != tool_name
            or evidence.get("arguments_sha256") != arguments_sha256
            or evidence.get("request_id")
               != _transport_context_header(ctx, _TRANSPORT_REQUEST_ID_HEADER)
            or evidence.get("runtime_binding_sha256")
               != grabowski_transport_assertion.runtime_binding_sha256(
                   runtime_binding
               )
            or evidence.get("client_scope_sha256")
               != grabowski_transport_roundtrip.client_scope_sha256(scope)
        ):
            raise RuntimeError("first-party signed transport handoff mismatch")
    if not isinstance(evidence, dict):
        raise RuntimeError(
            "first-party semantic review requires fresh signed one-call ingress"
        )
    return self_review_execution.authenticated_first_party_issuer(
        authorization["connector_id"], evidence, expected_tool=tool_name,
    )


@mcp.tool(
    name="grabowski_self_review_session_start", annotations=CREATE_ANNOTATIONS,
)
def grabowski_self_review_session_start(
    review_batch_id: str,
    reason: str,
    user_intent: str,
    ctx: Context | None = None,
    workspace_id: str | None = None,
) -> dict[str, Any]:
    """Start a stored-plan review, or derive a frozen Candidate with workspace_id and an empty batch ID."""
    _require_mutations_enabled(
        "file_write", path=str(self_review_execution.FIRST_PARTY_REVIEW_ROOT),
    )
    arguments = {
        "review_batch_id": review_batch_id,
        "reason": reason,
        "user_intent": user_intent,
    }
    if workspace_id is not None:
        arguments["workspace_id"] = workspace_id
    issuer = _authenticated_self_review_issuer(
        ctx, tool_name=self_review_execution.FIRST_PARTY_TOOL_START,
        arguments=arguments,
    )
    from grabowski_self_review_producer import _load_plan, _store_plan, plan_frozen_candidate_review
    if workspace_id is not None:
        if review_batch_id != "":
            raise ValueError("Candidate session derives its batch; review_batch_id must be empty")
        plan = plan_frozen_candidate_review(workspace_id)
        _store_plan(plan)
    else:
        plan = _load_plan(review_batch_id)
    response = self_review_execution.start_first_party_review_session(plan, issuer)
    if workspace_id is None:
        # The signed five-axis session already exists. Provider unavailability
        # is advisory, never grounds to undo or block the first-party review.
        from grabowski_critical_review_dispatch import maybe_start_claude_review
        response["claude_advisory"] = maybe_start_claude_review(plan)
    return response


@mcp.tool(
    name="grabowski_self_review_source_read", annotations=CREATE_ANNOTATIONS,
)
def grabowski_self_review_source_read(
    review_session_id: str,
    session_nonce: str,
    axis: str,
    read_kind: str,
    path: str,
    revision: str,
    start_line: int,
    end_line: int,
    reason: str,
    user_intent: str,
    ctx: Context | None = None,
) -> dict[str, Any]:
    """Read and persist exact immutable Git bytes for one semantic axis."""
    _require_mutations_enabled(
        "file_write", path=str(self_review_execution.FIRST_PARTY_REVIEW_ROOT),
    )
    arguments = {
        "review_session_id": review_session_id,
        "session_nonce": session_nonce,
        "axis": axis,
        "read_kind": read_kind,
        "path": path,
        "revision": revision,
        "start_line": start_line,
        "end_line": end_line,
        "reason": reason,
        "user_intent": user_intent,
    }
    issuer = _authenticated_self_review_issuer(
        ctx, tool_name=self_review_execution.FIRST_PARTY_TOOL_READ,
        arguments=arguments,
    )
    result = self_review_execution.record_first_party_source_read(
        review_session_id, session_nonce, axis, read_kind,
        path, revision, start_line, end_line, issuer,
    )
    # FastMCP 1.30 otherwise emits the same large dict twice.  Retain the
    # declared dict output schema in structuredContent and one short text note.
    from mcp.types import CallToolResult, TextContent

    return CallToolResult(
        content=[TextContent(
            type="text",
            text=self_review_execution.FIRST_PARTY_MCP_BRIEF_TEXT,
        )],
        structuredContent=result,
    )


@mcp.tool(
    name="grabowski_self_review_axis_submit", annotations=CREATE_ANNOTATIONS,
)
def grabowski_self_review_axis_submit(
    review_session_id: str,
    session_nonce: str,
    report: dict[str, Any],
    reason: str,
    user_intent: str,
    ctx: Context | None = None,
) -> dict[str, Any]:
    """Persist a substantive axis verdict; report={"finalize": true} seals a five-axis Candidate handoff."""
    _require_mutations_enabled(
        "file_write", path=str(self_review_execution.FIRST_PARTY_REVIEW_ROOT),
    )
    arguments = {
        "review_session_id": review_session_id,
        "session_nonce": session_nonce,
        "report": report,
        "reason": reason,
        "user_intent": user_intent,
    }
    issuer = _authenticated_self_review_issuer(
        ctx, tool_name=self_review_execution.FIRST_PARTY_TOOL_SUBMIT,
        arguments=arguments,
    )
    if set(report) == {"finalize"} and report["finalize"] is True:
        sealed = self_review_execution.finalize_first_party_candidate(
            review_session_id, session_nonce, issuer,
        )
        from grabowski_self_review_producer import candidate_review_command
        return {
            "status": "candidate_review_finalized",
            "workspace_id": sealed["binding"]["candidate_binding"]["workspace_id"],
            "candidate_id": sealed["binding"]["candidate_binding"]["candidate"]["candidate_id"],
            "replacement_argv": candidate_review_command(sealed["binding"]["review_batch_id"]),
            "next_action": "grabowski_agent_workspace_role_retry",
            "role": "review", "review_task_started": False,
        }
    return self_review_execution.submit_first_party_axis_review(
        review_session_id, session_nonce, report, issuer,
    )


@mcp.tool(name="grabowski_list_directory", annotations=READ_ANNOTATIONS)
def grabowski_list_directory(path: str, max_entries: int = 200) -> dict[str, Any]:
    """List one allowed directory without recursion or symlink traversal."""
    _require_capability("file_read")
    directory = _resolve_existing(path, "read")
    if not directory.is_dir():
        raise ValueError(f"Not a directory: {directory}")

    policy = _load_policy()
    hard_limit = _policy_limit(policy, "max_list_entries")
    limit = min(max(1, int(max_entries)), hard_limit)
    entries: list[dict[str, Any]] = []

    for child in sorted(directory.iterdir(), key=lambda p: p.name):
        if len(entries) >= limit:
            break
        try:
            _reject_sensitive(child)
        except PermissionError:
            continue

        kind, size = _nofollow_kind_and_size(child)
        if kind != "symlink-blocked":
            if _path_is_secret(child.resolve(strict=False)):
                kind = "secret-root"
                size = None
            elif _path_is_browser_profile(child.resolve(strict=False)):
                kind = "browser-profile-root"
                size = None

        entries.append({"name": child.name, "type": kind, "size": size})

    return {
        "path": str(directory),
        "entries": entries,
        "returned": len(entries),
        "limit": limit,
    }


@mcp.tool(name="grabowski_stat", annotations=READ_ANNOTATIONS)
def grabowski_stat(path: str) -> dict[str, Any]:
    """Return metadata and SHA-256 for one allowed regular file."""
    _require_capability("file_read")
    target = _resolve_existing(path, "read")
    st = _nofollow_metadata(target)
    kind = (
        "directory"
        if statmod.S_ISDIR(st.st_mode)
        else "file"
        if statmod.S_ISREG(st.st_mode)
        else "other"
    )
    result: dict[str, Any] = {
        "path": str(target),
        "type": kind,
        "size": st.st_size,
        "mtime_ns": st.st_mtime_ns,
        "mode": oct(statmod.S_IMODE(st.st_mode)),
    }
    if kind == "file":
        result["sha256"] = _sha256(target)
    return result


@mcp.tool(name="grabowski_read_text", annotations=READ_ANNOTATIONS)
def grabowski_read_text(
    path: str, start_line: int = 1, max_lines: int = 400
) -> dict[str, Any]:
    """Read UTF-8 text from an allowed file and return a concurrency hash."""
    _require_capability("file_read")
    target = _resolve_existing(path, "read")
    policy = _load_policy()
    data = _ensure_regular_text_file(
        target,
        _policy_limit(policy, "max_read_bytes"),
    )
    text = data.decode("utf-8")
    lines = text.splitlines()

    start = max(1, int(start_line))
    count = min(max(1, int(max_lines)), 2000)
    selected = lines[start - 1 : start - 1 + count]

    return {
        "path": str(target),
        "sha256": hashlib.sha256(data).hexdigest(),
        "start_line": start,
        "end_line": start + len(selected) - 1 if selected else start - 1,
        "total_lines": len(lines),
        "text": "\n".join(selected),
    }


@mcp.tool(name="grabowski_secret_inspect", annotations=READ_ANNOTATIONS)
def grabowski_secret_inspect(path: str, max_entries: int = 100) -> dict[str, Any]:
    """Inspect one configured secret path without returning file content."""
    _require_capability("secret_inspect")
    target = _resolve_secret_existing(path)
    st = _nofollow_metadata(target)
    kind = (
        "directory"
        if statmod.S_ISDIR(st.st_mode)
        else "file"
        if statmod.S_ISREG(st.st_mode)
        else "other"
    )
    result: dict[str, Any] = {
        "path": str(target),
        "type": kind,
        "size": st.st_size,
        "mtime_ns": st.st_mtime_ns,
        "ctime_ns": st.st_ctime_ns,
        "mode": oct(statmod.S_IMODE(st.st_mode)),
        "content_returned": False,
    }
    if kind == "file":
        policy = _load_policy()
        snapshot = _read_bound_regular_bytes(
            target,
            _policy_limit(policy, "max_read_bytes"),
        )
        result.update(
            {
                "sha256": snapshot["sha256"],
                "race_checked": True,
            }
        )
        return result

    if kind != "directory":
        return result

    policy = _load_policy()
    hard_limit = _policy_limit(policy, "max_list_entries")
    limit = min(max(1, int(max_entries)), hard_limit)
    entries: list[dict[str, Any]] = []
    for child in sorted(target.iterdir(), key=lambda p: p.name):
        if len(entries) >= limit:
            break
        child_kind, size = _nofollow_kind_and_size(child)
        entries.append(
            {
                "name": child.name,
                "type": child_kind,
                "size": size,
            }
        )

    result.update(
        {
            "entries": entries,
            "returned": len(entries),
            "limit": limit,
        }
    )
    return result


@mcp.tool(name="grabowski_secret_reveal", annotations=SECRET_REVEAL_ANNOTATIONS)
def grabowski_secret_reveal(
    path: str,
    expected_sha256: str,
    max_bytes: int | None = None,
    justification: str = "",
    acknowledge_context_exposure: bool = False,
) -> dict[str, Any]:
    """Break-glass reveal after hash, justification and exposure acknowledgement."""
    _require_capability("secret_reveal")
    _require_valid_audit_chain()
    _validate_sha256(expected_sha256, "expected_sha256")
    target = _resolve_secret_existing(path)
    snapshot = _secret_text_snapshot(
        target,
        expected_sha256=expected_sha256,
        max_bytes=max_bytes,
    )
    trusted_owner = _trusted_owner_enabled()
    if not trusted_owner and not acknowledge_context_exposure:
        raise PermissionError(
            "Secret reveal requires explicit context-exposure acknowledgement"
        )
    if trusted_owner and not justification.strip():
        justification = "trusted-owner implicit reveal"
    if not isinstance(justification, str) or not justification.strip():
        raise ValueError("Secret reveal requires a non-empty justification")
    if len(justification.encode("utf-8")) > 1000 or "\x00" in justification:
        raise ValueError("Secret reveal justification is too large or contains NUL")
    if _redact_sensitive_text(justification)[0] != justification:
        raise ValueError(
            "Secret reveal justification appears to contain secret material"
        )
    justification_sha256 = hashlib.sha256(justification.encode("utf-8")).hexdigest()
    exposure_mode = (
        "trusted-owner-policy" if trusted_owner else "explicit-acknowledgement"
    )
    transaction_id, transaction_dir = _new_transaction_dir("secret-reveal", target)
    active_profile = _active_profile(_load_policy())
    evidence = {
        "schema_version": 1,
        "transaction_id": transaction_id,
        "operation": "secret-reveal",
        "path": str(target),
        "sha256": snapshot["sha256"],
        "size": snapshot["size"],
        "profile": active_profile["name"],
        "capability": "secret_reveal",
        "justification_sha256": justification_sha256,
        "context_exposure_acknowledged": bool(acknowledge_context_exposure),
        "exposure_mode": exposure_mode,
        "postflight": {
            "sha256_precondition_valid": True,
            "race_checked": True,
            "content_returned": True,
        },
    }
    _write_json_evidence(transaction_dir / "reveal.json", evidence)
    _append_audit(
        {
            "timestamp": _utc_timestamp(),
            "operation": "secret-reveal",
            "transaction_id": transaction_id,
            "path": str(target),
            "before_sha256": None,
            "after_sha256": snapshot["sha256"],
            "bytes": snapshot["size"],
            "backup": None,
            "profile": active_profile["name"],
            "capability": "secret_reveal",
            "justification_sha256": justification_sha256,
            "context_exposure_acknowledged": bool(acknowledge_context_exposure),
            "exposure_mode": exposure_mode,
            "postflight": evidence["postflight"],
            "quarantine": {"directory": str(transaction_dir), "preimage_path": None},
            "rollback": {
                "available": False,
                "reason": "secret reveal has no rollback artifact",
                "created_sha256": None,
            },
        }
    )
    return {
        "path": str(target),
        "sha256": snapshot["sha256"],
        "size": snapshot["size"],
        "race_checked": True,
        "content_returned": True,
        "transaction_id": transaction_id,
        "text": snapshot["text"],
        "audit_record_sha256": _verify_audit_log(AUDIT_LOG)["last_record_sha256"],
    }


@mcp.tool(name="grabowski_secret_use", annotations=SECRET_USE_ANNOTATIONS)
def grabowski_secret_use(
    source_path: str,
    expected_source_sha256: str,
    argv: list[str],
    cwd: str | None = None,
    timeout_seconds: int = DEFAULT_SECRET_USE_TIMEOUT_SECONDS,
    max_output_bytes: int = DEFAULT_SECRET_USE_OUTPUT_BYTES,
    environment: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run one hash-bound command while keeping secret bytes out of model-visible argv/environment."""
    _require_mutations_enabled("secret_use")
    _validate_sha256(expected_source_sha256, "expected_source_sha256")
    source = _resolve_secret_use_source(source_path)
    policy = _load_policy()
    snapshot = _read_bound_regular_bytes(
        source,
        _policy_limit(policy, "max_read_bytes"),
    )
    if snapshot["sha256"] != expected_source_sha256:
        raise RuntimeError(
            "SHA-256 precondition failed: "
            f"expected {expected_source_sha256}, current {snapshot['sha256']}"
        )

    hard_timeout = _policy_limit_or_default(
        policy,
        "max_secret_use_seconds",
        DEFAULT_SECRET_USE_TIMEOUT_SECONDS,
    )
    hard_output = _policy_limit_or_default(
        policy,
        "max_secret_use_output_bytes",
        DEFAULT_SECRET_USE_OUTPUT_BYTES,
    )
    if (
        not isinstance(timeout_seconds, int)
        or isinstance(timeout_seconds, bool)
        or timeout_seconds < 1
        or timeout_seconds > hard_timeout
    ):
        raise ValueError(f"timeout_seconds must be between 1 and {hard_timeout}")
    if (
        not isinstance(max_output_bytes, int)
        or isinstance(max_output_bytes, bool)
        or max_output_bytes < 1
        or max_output_bytes > hard_output
    ):
        raise ValueError(f"max_output_bytes must be between 1 and {hard_output}")

    working_directory = _resolve_secret_use_cwd(cwd)
    command_template = _validate_secret_use_argv(
        argv,
        cwd=working_directory,
        secret_data=snapshot["data"],
    )
    child_environment = _secret_use_environment(environment, snapshot["data"])
    reference = _materialize_secret_reference(snapshot["data"])
    command = [
        item.replace(SECRET_FD_PLACEHOLDER, str(reference["path"]))
        for item in command_template
    ]
    try:
        result = _run_secret_command(
            command,
            cwd=working_directory,
            environment=child_environment,
            pass_fd=reference["fd"],
            timeout_seconds=timeout_seconds,
            max_output_bytes=max_output_bytes,
            secret_data=snapshot["data"],
        )
    finally:
        _cleanup_secret_reference(reference)

    transaction_id, transaction_dir = _new_transaction_dir("secret-use", source)
    evidence = {
        "schema_version": 1,
        "transaction_id": transaction_id,
        "operation": "secret-use",
        "source_path": str(source),
        "source_sha256": snapshot["sha256"],
        "source_size": snapshot["size"],
        "argv_sha256": _argv_sha256(command_template),
        "cwd": str(working_directory),
        "secret_transport": reference["transport"],
        "returncode": result["returncode"],
        "timed_out": result["timed_out"],
        "stdout_truncated": result["stdout_truncated"],
        "stderr_truncated": result["stderr_truncated"],
        "redaction_count": result["redaction_count"],
    }
    _write_json_evidence(transaction_dir / "use.json", evidence)
    record = {
        "timestamp": _utc_timestamp(),
        "operation": "secret-use",
        "transaction_id": transaction_id,
        "path": str(source),
        "source_path": str(source),
        "before_sha256": None,
        "after_sha256": snapshot["sha256"],
        "bytes": snapshot["size"],
        "backup": None,
        "argv_sha256": _argv_sha256(command_template),
        "cwd": str(working_directory),
        "returncode": result["returncode"],
        "timed_out": result["timed_out"],
        "quarantine": {
            "directory": str(transaction_dir),
            "preimage_path": None,
        },
        "rollback": {
            "available": False,
            "reason": "secret use has no rollback artifact",
            "created_sha256": None,
        },
    }
    _append_audit(record)
    return {
        "schema_version": 1,
        "transaction_id": transaction_id,
        "source_path": str(source),
        "source_sha256": snapshot["sha256"],
        "source_size": snapshot["size"],
        "argv_sha256": _argv_sha256(command_template),
        "cwd": str(working_directory),
        "secret_transport": reference["transport"],
        **result,
        "audit_record_sha256": _verify_audit_log(AUDIT_LOG)["last_record_sha256"],
    }


@mcp.tool(name="grabowski_secret_export", annotations=CREATE_ANNOTATIONS)
def grabowski_secret_export(
    source_path: str,
    destination_path: str,
    expected_source_sha256: str,
) -> dict[str, Any]:
    """Atomically export one secret to a configured local destination root."""
    _require_mutations_enabled("secret_export")
    _validate_sha256(expected_source_sha256, "expected_source_sha256")
    source = _resolve_secret_existing(source_path)
    target = _resolve_secret_export_target(destination_path)
    policy = _load_policy()
    snapshot = _read_bound_regular_bytes(
        source,
        _minimum_policy_limit(policy, "max_read_bytes", "max_write_bytes"),
    )
    if snapshot["sha256"] != expected_source_sha256:
        raise RuntimeError(
            "SHA-256 precondition failed: "
            f"expected {expected_source_sha256}, current {snapshot['sha256']}"
        )

    transaction_id, transaction_dir = _new_transaction_dir(
        "secret-export",
        target,
    )
    created_target = False
    try:
        _atomic_create_bytes(target, snapshot["data"], mode=0o600)
        created_target = True
        written = _read_bound_regular_bytes(
            target,
            _minimum_policy_limit(policy, "max_read_bytes", "max_write_bytes"),
        )
        if written["sha256"] != snapshot["sha256"]:
            raise RuntimeError("Secret export hash mismatch")
        mode = statmod.S_IMODE(os.stat(target, follow_symlinks=False).st_mode)
        if mode != 0o600:
            raise RuntimeError(f"Secret export mode mismatch: {oct(mode)}")
    except Exception:
        if created_target:
            try:
                target.unlink()
                _fsync_directory(target.parent)
            except FileNotFoundError:
                pass
        raise

    evidence = {
        "schema_version": 1,
        "transaction_id": transaction_id,
        "operation": "secret-export",
        "source_path": str(source),
        "destination_path": str(target),
        "source_sha256": snapshot["sha256"],
        "destination_sha256": written["sha256"],
        "bytes": written["size"],
        "mode": oct(mode),
    }
    _write_json_evidence(transaction_dir / "export.json", evidence)
    record = {
        "timestamp": _utc_timestamp(),
        "operation": "secret-export",
        "transaction_id": transaction_id,
        "path": str(target),
        "source_path": str(source),
        "before_sha256": None,
        "after_sha256": written["sha256"],
        "bytes": written["size"],
        "backup": None,
        "quarantine": {
            "directory": str(transaction_dir),
            "preimage_path": None,
        },
        "rollback": {
            "available": False,
            "reason": "secret export is create-only",
            "created_sha256": written["sha256"],
        },
    }
    _append_audit(record)
    return {
        **evidence,
        "audit_record_sha256": _verify_audit_log(AUDIT_LOG)["last_record_sha256"],
    }


@mcp.tool(name="grabowski_browser_profile_read", annotations=READ_ANNOTATIONS)
def grabowski_browser_profile_read(
    path: str,
    start_line: int = 1,
    max_lines: int = 200,
    max_entries: int = 100,
) -> dict[str, Any]:
    """Read bounded metadata/text under configured browser profile roots."""
    _require_capability("browser_profile_read")
    target = _resolve_browser_profile_existing(path)
    if _is_operator_browser_profile_path(target):
        raise PermissionError(
            "managed operator browser profiles are opaque and cannot be exported"
        )
    st = _nofollow_metadata(target)
    kind = (
        "directory"
        if statmod.S_ISDIR(st.st_mode)
        else "file"
        if statmod.S_ISREG(st.st_mode)
        else "other"
    )
    result: dict[str, Any] = {
        "path": str(target),
        "type": kind,
        "size": st.st_size,
        "mtime_ns": st.st_mtime_ns,
        "ctime_ns": st.st_ctime_ns,
        "mode": oct(statmod.S_IMODE(st.st_mode)),
    }
    if kind == "directory":
        policy = _load_policy()
        hard_limit = _policy_limit(policy, "max_list_entries")
        limit = min(max(1, int(max_entries)), hard_limit)
        entries: list[dict[str, Any]] = []
        for child in sorted(target.iterdir(), key=lambda p: p.name):
            if len(entries) >= limit:
                break
            child_kind, size = _nofollow_kind_and_size(child)
            entries.append({"name": child.name, "type": child_kind, "size": size})
        result.update(
            {
                "entries": entries,
                "returned": len(entries),
                "limit": limit,
                "content_returned": False,
            }
        )
        return result
    if kind != "file":
        result["content_returned"] = False
        return result

    policy = _load_policy()
    snapshot = _read_bound_regular_bytes(
        target,
        _policy_limit(policy, "max_read_bytes"),
    )
    result.update({"sha256": snapshot["sha256"], "race_checked": True})
    binary_suffixes = {
        ".db",
        ".sqlite",
        ".sqlite3",
        ".ldb",
        ".log",
        ".pma",
        ".ico",
        ".png",
        ".jpg",
        ".jpeg",
    }
    if target.suffix.lower() in binary_suffixes or b"\x00" in snapshot["data"]:
        result.update(
            {
                "content_returned": False,
                "metadata_only_reason": "binary-browser-profile-file",
            }
        )
        return result
    try:
        text = snapshot["data"].decode("utf-8")
    except UnicodeDecodeError:
        result.update(
            {
                "content_returned": False,
                "metadata_only_reason": "non-utf8-browser-profile-file",
            }
        )
        return result
    lines = text.splitlines()
    start = max(1, int(start_line))
    count = min(max(1, int(max_lines)), 1000)
    selected = lines[start - 1 : start - 1 + count]
    selected_text, redaction_count = _redact_sensitive_text("\n".join(selected))
    result.update(
        {
            "content_returned": True,
            "start_line": start,
            "end_line": start + len(selected) - 1 if selected else start - 1,
            "total_lines": len(lines),
            "text": selected_text,
            "redaction_count": redaction_count,
        }
    )
    return result


@contextmanager
def _file_mutation(target: Path) -> Iterator[bool]:
    import grabowski_resources

    with grabowski_resources.file_mutation(target):
        current, exists = _resolve_write_target(str(target))
        if current != target:
            raise RuntimeError("Write target changed while awaiting its lease")
        yield exists


@mcp.tool(name="grabowski_create_text", annotations=CREATE_ANNOTATIONS)
def grabowski_create_text(path: str, content: str) -> dict[str, Any]:
    """Use this when a new UTF-8 text file must be created inside an allowed write root. It fails if the path already exists."""
    target, _ = _resolve_write_target(path)
    _require_mutations_enabled("file_write", path=str(target))
    with _file_mutation(target) as exists:
        return _leased_create_text(target, exists, content)


def _leased_create_text(
    target: Path, exists: bool, content: str,
) -> dict[str, Any]:
    if exists:
        raise FileExistsError(f"Refusing to overwrite existing path: {target}")

    policy = _load_policy()
    encoded = content.encode("utf-8")
    if b"\x00" in encoded:
        raise ValueError("NUL-containing content is not allowed")
    if len(encoded) > _policy_limit(policy, "max_write_bytes"):
        raise ValueError("Content exceeds configured write limit")

    transaction_id, transaction_dir = _new_transaction_dir("create", target)
    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{target.name}.grabowski.",
        dir=str(target.parent),
    )
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_name, target)
        os.chmod(target, 0o600)
    except Exception:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise

    after_sha = _sha256(target)
    rollback = {
        "available": False,
        "reason": "create rollback would require file_delete capability",
        "created_sha256": after_sha,
    }
    _write_json_evidence(
        transaction_dir / "rollback.json",
        {
            "schema_version": 1,
            "transaction_id": transaction_id,
            "operation": "create",
            "path": str(target),
            "after_sha256": after_sha,
            "rollback": rollback,
        },
    )
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "operation": "create",
        "transaction_id": transaction_id,
        "path": str(target),
        "before_sha256": None,
        "after_sha256": after_sha,
        "bytes": len(encoded),
        "backup": None,
        "quarantine": {
            "directory": str(transaction_dir),
            "preimage_path": None,
        },
        "rollback": rollback,
    }
    _append_audit(record)
    return record


@mcp.tool(name="grabowski_replace_text", annotations=REPLACE_ANNOTATIONS)
def grabowski_replace_text(
    path: str, content: str, expected_sha256: str
) -> dict[str, Any]:
    """Use this when an existing allowed UTF-8 text file must be replaced atomically. The exact SHA-256 returned by grabowski_read_text or grabowski_stat is required."""
    target, _ = _resolve_write_target(path)
    _require_mutations_enabled("file_write", path=str(target))
    with _file_mutation(target) as exists:
        return _leased_replace_text(target, exists, content, expected_sha256)


def _leased_replace_text(
    target: Path, exists: bool, content: str, expected_sha256: str,
) -> dict[str, Any]:
    if not exists:
        raise FileNotFoundError(f"Use grabowski_create_text for new files: {target}")

    policy = _load_policy()
    encoded = content.encode("utf-8")
    if b"\x00" in encoded:
        raise ValueError("NUL-containing content is not allowed")
    if len(encoded) > _policy_limit(policy, "max_write_bytes"):
        raise ValueError("Content exceeds configured write limit")

    _ensure_regular_text_file(target, _policy_limit(policy, "max_read_bytes"))
    before_sha = _sha256(target)
    if expected_sha256 != before_sha:
        raise RuntimeError(
            f"SHA-256 precondition failed: expected {expected_sha256}, current {before_sha}"
        )

    mode = statmod.S_IMODE(target.stat().st_mode)
    transaction_id, transaction_dir = _new_transaction_dir("replace", target)
    quarantine = transaction_dir / f"before-{before_sha[:12]}.txt"
    shutil.copy2(target, quarantine, follow_symlinks=False)
    os.chmod(quarantine, 0o600)
    if _sha256(quarantine) != before_sha:
        raise RuntimeError("Quarantine preimage hash mismatch")

    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{target.name}.grabowski.",
        dir=str(target.parent),
    )
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_name, target)
        os.chmod(target, mode)
    except Exception:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise

    after_sha = _sha256(target)
    rollback = {
        "available": True,
        "tool": "grabowski_rollback_text",
        "transaction_id": transaction_id,
        "expected_current_sha256": after_sha,
        "restore_sha256": before_sha,
        "quarantine_path": str(quarantine),
    }
    _write_json_evidence(
        transaction_dir / "rollback.json",
        {
            "schema_version": 1,
            "transaction_id": transaction_id,
            "operation": "replace",
            "path": str(target),
            "before_sha256": before_sha,
            "after_sha256": after_sha,
            "rollback": rollback,
        },
    )
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "operation": "replace",
        "transaction_id": transaction_id,
        "path": str(target),
        "before_sha256": before_sha,
        "after_sha256": after_sha,
        "bytes": len(encoded),
        "backup": str(quarantine),
        "quarantine": {
            "directory": str(transaction_dir),
            "preimage_path": str(quarantine),
            "preimage_sha256": before_sha,
        },
        "rollback": rollback,
    }
    _append_audit(record)
    return record


@mcp.tool(name="grabowski_remove_path", annotations=REMOVE_ANNOTATIONS)
def grabowski_remove_path(
    path: str,
    expected_type: str,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    """Remove one allowed regular file or empty directory into quarantine for audit-backed restoration."""
    target, _ = _resolve_write_target(path)
    _require_mutations_enabled("file_delete", path=str(target))
    with _file_mutation(target) as exists:
        return _leased_remove_path(target, exists, expected_type, expected_sha256)


def _leased_remove_path(
    target: Path, exists: bool, expected_type: str, expected_sha256: str | None,
) -> dict[str, Any]:
    if not exists:
        raise FileNotFoundError(f"Removal target is missing: {target}")
    snapshot = _removal_snapshot(target, expected_type, expected_sha256)
    transaction_id, transaction_dir = _new_transaction_dir("remove", target)

    holding: Path | None = None
    try:
        holding = _move_to_holding(target, snapshot)
        quarantine = _quarantine_removed_entry(holding, snapshot, transaction_dir)
        _remove_holding_entry(holding, snapshot)
        holding = None
    except Exception:
        if holding is not None and holding.exists() and not target.exists():
            os.replace(holding, target)
            _fsync_directory(target.parent)
        raise

    rollback = {
        "available": True,
        "tool": "grabowski_restore_removed_path",
        "transaction_id": transaction_id,
        "expected_current_absent": True,
        "restore_sha256": snapshot["sha256"],
        "restore_type": snapshot["type"],
        "quarantine_path": str(quarantine),
    }
    evidence = {
        "schema_version": 1,
        "transaction_id": transaction_id,
        "operation": "remove",
        "path": str(target),
        "path_type": snapshot["type"],
        "before_sha256": snapshot["sha256"],
        "after_sha256": None,
        "bytes": snapshot["bytes"],
        "mode": oct(snapshot["mode"]),
        "rollback": rollback,
    }
    _write_json_evidence(transaction_dir / "remove.json", evidence)
    record = {
        "timestamp": _utc_timestamp(),
        "operation": "remove",
        "transaction_id": transaction_id,
        "path": str(target),
        "path_type": snapshot["type"],
        "before_sha256": snapshot["sha256"],
        "after_sha256": None,
        "bytes": snapshot["bytes"],
        "mode": oct(snapshot["mode"]),
        "backup": str(quarantine),
        "capability": "file_delete",
        "quarantine": {
            "directory": str(transaction_dir),
            "preimage_path": str(quarantine),
            "preimage_sha256": snapshot["sha256"],
            "path_type": snapshot["type"],
            "mode": oct(snapshot["mode"]),
        },
        "rollback": rollback,
    }
    _append_audit(record)
    return record


@mcp.tool(name="grabowski_restore_removed_path", annotations=REMOVE_ANNOTATIONS)
def grabowski_restore_removed_path(transaction_id: str) -> dict[str, Any]:
    """Restore one path from a reversible audited filesystem removal transaction."""
    _require_capability("file_delete")
    source = _find_transaction_record(transaction_id)
    if source.get("operation") != "remove":
        raise ValueError("Only remove transactions can be restored")

    raw_path = source.get("path")
    if not isinstance(raw_path, str):
        raise ValueError("Audit transaction has no target path")
    target, _ = _resolve_write_target(raw_path)
    _require_mutations_enabled("file_delete", path=str(target))
    with _file_mutation(target) as exists:
        return _leased_restore_removed_path(target, exists, source, transaction_id)


def _leased_restore_removed_path(
    target: Path, exists: bool, source: dict[str, Any], transaction_id: str,
) -> dict[str, Any]:
    if exists:
        raise FileExistsError(f"Restore target already exists: {target}")

    path_type = _validate_removal_type(str(source.get("path_type")))
    quarantine_info = source.get("quarantine")
    if not isinstance(quarantine_info, dict):
        raise ValueError("Audit transaction has no quarantine metadata")
    quarantine = _audit_quarantine_path(
        quarantine_info.get("preimage_path"),
        path_type,
    )
    before_sha = source.get("before_sha256")
    if path_type == "file":
        if not isinstance(before_sha, str):
            raise ValueError("Audit transaction has no file preimage hash")
        _validate_sha256(before_sha, "before_sha256")
        if _sha256(quarantine) != before_sha:
            raise RuntimeError("Quarantine preimage hash mismatch")
    elif any(quarantine.iterdir()):
        raise RuntimeError("Quarantine directory preimage is not empty")

    mode_text = quarantine_info.get("mode", source.get("mode"))
    if not isinstance(mode_text, str) or not re.fullmatch(r"0o[0-7]{3,4}", mode_text):
        raise ValueError("Audit transaction has invalid restore mode")
    restore_mode = int(mode_text, 8)

    restore_id, restore_dir = _new_transaction_dir("restore-remove", target)
    if path_type == "file":
        data = quarantine.read_bytes()
        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{target.name}.grabowski-restore.",
            dir=str(target.parent),
        )
        try:
            os.fchmod(fd, restore_mode)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.link(temporary_name, target)
            os.chmod(target, restore_mode)
            _fsync_directory(target.parent)
        finally:
            try:
                os.unlink(temporary_name)
            except FileNotFoundError:
                pass
        restored_sha = _sha256(target)
        if restored_sha != before_sha:
            raise RuntimeError("Restored file hash mismatch")
        restored_bytes = target.stat().st_size
    else:
        target.mkdir(mode=restore_mode)
        os.chmod(target, restore_mode)
        _fsync_directory(target.parent)
        restored_sha = None
        restored_bytes = 0

    record = {
        "timestamp": _utc_timestamp(),
        "operation": "restore-remove",
        "transaction_id": restore_id,
        "restored_transaction_id": transaction_id,
        "path": str(target),
        "path_type": path_type,
        "before_sha256": None,
        "after_sha256": restored_sha,
        "bytes": restored_bytes,
        "mode": oct(restore_mode),
        "backup": None,
        "capability": "file_delete",
        "quarantine": {
            "directory": str(restore_dir),
            "preimage_path": None,
            "path_type": path_type,
        },
        "rollback": {
            "available": False,
            "reason": "restored removals require a new explicit remove operation",
            "created_sha256": restored_sha,
        },
    }
    _write_json_evidence(
        restore_dir / "restore.json",
        {
            "schema_version": 1,
            "transaction_id": restore_id,
            "operation": "restore-remove",
            "restored_transaction_id": transaction_id,
            "path": str(target),
            "path_type": path_type,
            "after_sha256": restored_sha,
            "bytes": restored_bytes,
        },
    )
    _append_audit(record)
    return record


@mcp.tool(name="grabowski_destroy_path", annotations=REMOVE_ANNOTATIONS)
def grabowski_destroy_path(
    path: str,
    expected_type: str,
    confirmation: str,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    """Irreversibly remove one allowed regular file or empty directory with a separate explicit capability."""
    _require_capability("file_destroy")
    if confirmation != "permanently-delete":
        raise ValueError("confirmation must be exactly 'permanently-delete'")
    target, _ = _resolve_write_target(path)
    _require_mutations_enabled("file_destroy", path=str(target))
    with _file_mutation(target) as exists:
        return _leased_destroy_path(target, exists, expected_type, expected_sha256)


def _leased_destroy_path(
    target: Path, exists: bool, expected_type: str, expected_sha256: str | None,
) -> dict[str, Any]:
    if not exists:
        raise FileNotFoundError(f"Destroy target is missing: {target}")
    snapshot = _removal_snapshot(target, expected_type, expected_sha256)
    transaction_id, transaction_dir = _new_transaction_dir("destroy", target)

    holding: Path | None = None
    try:
        holding = _move_to_holding(target, snapshot)
        _remove_holding_entry(holding, snapshot)
        holding = None
    except Exception:
        if holding is not None and holding.exists() and not target.exists():
            os.replace(holding, target)
            _fsync_directory(target.parent)
        raise

    evidence = {
        "schema_version": 1,
        "transaction_id": transaction_id,
        "operation": "destroy",
        "path": str(target),
        "path_type": snapshot["type"],
        "before_sha256": snapshot["sha256"],
        "after_sha256": None,
        "bytes": snapshot["bytes"],
        "mode": oct(snapshot["mode"]),
        "rollback": {
            "available": False,
            "reason": "irreversible removal was explicitly requested",
            "destroyed_sha256": snapshot["sha256"],
        },
    }
    _write_json_evidence(transaction_dir / "destroy.json", evidence)
    record = {
        "timestamp": _utc_timestamp(),
        "operation": "destroy",
        "transaction_id": transaction_id,
        "path": str(target),
        "path_type": snapshot["type"],
        "before_sha256": snapshot["sha256"],
        "after_sha256": None,
        "bytes": snapshot["bytes"],
        "mode": oct(snapshot["mode"]),
        "backup": None,
        "capability": "file_destroy",
        "quarantine": {
            "directory": str(transaction_dir),
            "preimage_path": None,
            "path_type": snapshot["type"],
        },
        "rollback": evidence["rollback"],
    }
    _append_audit(record)
    return record


@mcp.tool(name="grabowski_rollback_text", annotations=REPLACE_ANNOTATIONS)
def grabowski_rollback_text(transaction_id: str) -> dict[str, Any]:
    """Restore the quarantined preimage for one audited replace transaction."""
    _require_capability("rollback_text")
    source = _find_transaction_record(transaction_id)
    if source.get("operation") != "replace":
        raise ValueError("Only replace transactions can be rolled back")

    raw_path = source.get("path")
    if not isinstance(raw_path, str):
        raise ValueError("Audit transaction has no target path")
    target, _ = _resolve_write_target(raw_path)
    _require_mutations_enabled("rollback_text", path=str(target))
    with _file_mutation(target) as exists:
        return _leased_rollback_text(target, exists, source, transaction_id)


def _leased_rollback_text(
    target: Path, exists: bool, source: dict[str, Any], transaction_id: str,
) -> dict[str, Any]:
    if not exists:
        raise FileNotFoundError(f"Rollback target is missing: {target}")

    before_sha = source.get("before_sha256")
    after_sha = source.get("after_sha256")
    if not isinstance(before_sha, str) or not isinstance(after_sha, str):
        raise ValueError("Audit transaction has invalid hashes")
    current_sha = _sha256(target)
    if current_sha != after_sha:
        raise RuntimeError(
            f"Rollback precondition failed: expected current {after_sha}, "
            f"found {current_sha}"
        )

    quarantine_info = source.get("quarantine")
    quarantine_path: Path | None = None
    if isinstance(quarantine_info, dict) and isinstance(
        quarantine_info.get("preimage_path"),
        str,
    ):
        quarantine_path = Path(quarantine_info["preimage_path"])
    elif isinstance(source.get("backup"), str):
        quarantine_path = Path(str(source["backup"]))
    if quarantine_path is None:
        raise ValueError("Audit transaction has no quarantine preimage")
    if quarantine_path.is_symlink() or not quarantine_path.is_file():
        raise ValueError(
            f"Quarantine preimage is not a regular file: {quarantine_path}"
        )
    quarantine_root = _state_subdir(QUARANTINE_DIR)
    if not _path_inside(quarantine_path.resolve(strict=True), quarantine_root):
        raise PermissionError("Quarantine preimage is outside Grabowski state")
    if _sha256(quarantine_path) != before_sha:
        raise RuntimeError("Quarantine preimage hash mismatch")

    mode = statmod.S_IMODE(target.stat().st_mode)
    rollback_id, rollback_dir = _new_transaction_dir("rollback", target)
    postimage = rollback_dir / f"rolled-back-current-{after_sha[:12]}.txt"
    shutil.copy2(target, postimage, follow_symlinks=False)
    os.chmod(postimage, 0o600)

    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{target.name}.grabowski.",
        dir=str(target.parent),
    )
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(quarantine_path.read_bytes())
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_name, target)
        os.chmod(target, mode)
    except Exception:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise

    restored_sha = _sha256(target)
    if restored_sha != before_sha:
        raise RuntimeError("Rollback restore hash mismatch")
    record = {
        "timestamp": _utc_timestamp(),
        "operation": "rollback",
        "transaction_id": rollback_id,
        "rolled_back_transaction_id": transaction_id,
        "path": str(target),
        "before_sha256": after_sha,
        "after_sha256": restored_sha,
        "bytes": target.stat().st_size,
        "backup": str(postimage),
        "quarantine": {
            "directory": str(rollback_dir),
            "preimage_path": str(postimage),
            "preimage_sha256": after_sha,
        },
        "rollback": {
            "available": True,
            "tool": "grabowski_rollback_text",
            "transaction_id": rollback_id,
            "expected_current_sha256": restored_sha,
            "restore_sha256": after_sha,
            "quarantine_path": str(postimage),
        },
    }
    _write_json_evidence(
        rollback_dir / "rollback.json",
        {
            "schema_version": 1,
            "transaction_id": rollback_id,
            "operation": "rollback",
            "rolled_back_transaction_id": transaction_id,
            "path": str(target),
            "before_sha256": after_sha,
            "after_sha256": restored_sha,
        },
    )
    _append_audit(record)
    return record


@mcp.tool(name="grabowski_verify_audit", annotations=READ_ANNOTATIONS)
def grabowski_verify_audit() -> dict[str, Any]:
    """Verify the tamper-evident write audit hash chain."""
    _require_capability("audit_verify")
    return _verify_audit_log(AUDIT_LOG)


_BUNDLE_MANIFEST_SUFFIX = "_merge.bundle.manifest.json"
_BUNDLE_HEALTH_SUFFIX = "_merge.bundle_health.post.json"
_BUNDLE_SURFACE_SUFFIX = "_merge.bundle_surface_validation.json"
_BUNDLE_OUTPUT_HEALTH_SUFFIX = "_merge.output_health.json"
BUNDLE_REGISTRY_HEADER = (
    "repo",
    "stem",
    "latest_mtime",
    "has_agent_reading_pack",
    "canonical_md",
    "bundle_manifest",
    "output_health",
    "agent_reading_pack",
)
_REPOGROUND_STEM_RE = re.compile(r"[A-Za-z0-9_.-]{1,160}\Z")
_REPOGROUND_REPO_RE = re.compile(r"[A-Za-z0-9_.-]{1,120}\Z")


@dataclass(frozen=True)
class _RepoGroundPinnedPublication:
    manifest_path: Path
    manifest_sha256: str
    stem: str
    publication_run_id: str | None
    expected_commits: tuple[str, ...] = ()


def _repoground_pin_publication_record(
    record: dict[str, Any],
) -> _RepoGroundPinnedPublication:
    raw_path = record.get("manifest_path")
    manifest_sha256 = record.get("manifest_sha256")
    stem = record.get("stem")
    publication_run_id = record.get("publication_run_id")
    if (
        not isinstance(raw_path, str)
        or not raw_path
        or not isinstance(manifest_sha256, str)
        or re.fullmatch(r"[a-f0-9]{64}\Z", manifest_sha256) is None
        or not isinstance(stem, str)
    ):
        raise ValueError("RepoGround publication record is incomplete")
    if publication_run_id is not None and not isinstance(publication_run_id, str):
        raise ValueError("RepoGround publication run identity is invalid")
    return _RepoGroundPinnedPublication(
        manifest_path=Path(raw_path),
        manifest_sha256=manifest_sha256,
        stem=_repoground_validate_stem(stem),
        publication_run_id=publication_run_id,
    )


def _repoground_pin_publication_from_selection(
    manifest_path: Path,
    selected_stem: str,
    freshness: dict[str, Any],
) -> _RepoGroundPinnedPublication:
    bundle = freshness.get("bundle")
    if not isinstance(bundle, dict) or bundle.get("manifest_path") != str(manifest_path):
        raise ValueError("RepoGround selected publication evidence is incomplete")
    return _repoground_pin_publication_record(
        {
            "manifest_path": str(manifest_path),
            "manifest_sha256": bundle.get("manifest_sha256"),
            "stem": selected_stem,
            "publication_run_id": bundle.get("publication_run_id"),
        }
    )


def _repoground_json(path: Path, *, max_bytes: int = 2_000_000) -> dict[str, Any]:
    data = _ensure_regular_text_file(path, max_bytes)
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid RepoGround JSON artifact: {path.name}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"RepoGround artifact must be a JSON object: {path.name}")
    return value


def _repoground_validate_repo(repo: str | None) -> str | None:
    if repo is None or repo == "":
        return None
    if not isinstance(repo, str):
        raise ValueError(
            "repo must be a repository name, owner__repository, or owner/repository identity"
        )
    if "/" in repo:
        if repo.count("/") != 1:
            raise ValueError(
                "repo must be a repository name, owner__repository, or owner/repository identity"
            )
        owner, repository = repo.split("/", 1)
        if not _REPOGROUND_REPO_RE.fullmatch(owner) or not _REPOGROUND_REPO_RE.fullmatch(
            repository
        ):
            raise ValueError(
                "repo must be a repository name, owner__repository, or owner/repository identity"
            )
        canonical = f"{owner}__{repository}"
        canonical = repoground_catalog.RETIRED_CANONICAL_REPOSITORY_ALIASES.get(
            canonical, canonical
        )
        canonical_owner, canonical_repository = canonical.split("__", 1)
        return f"{canonical_owner}/{canonical_repository}"
    if not _REPOGROUND_REPO_RE.fullmatch(repo):
        raise ValueError(
            "repo must be a repository name, owner__repository, or owner/repository identity"
        )
    if "__" in repo:
        return repoground_catalog.RETIRED_CANONICAL_REPOSITORY_ALIASES.get(repo, repo)
    return repo


def _repoground_validate_stem(stem: str) -> str:
    if not isinstance(stem, str) or not _REPOGROUND_STEM_RE.fullmatch(stem):
        raise ValueError("stem must be a simple RepoGround bundle stem")
    return stem


def _repoground_repo_from_stem(stem: str) -> str:
    if "-full-max-" in stem:
        return stem.split("-full-max-", 1)[0]
    if "-max-" in stem:
        return stem.split("-max-", 1)[0]
    return stem.split("-", 1)[0]


def _repoground_stem_from_manifest(path: Path) -> str:
    name = path.name
    if not name.endswith(_BUNDLE_MANIFEST_SUFFIX):
        raise ValueError("not a RepoGround bundle manifest")
    return name[: -len(_BUNDLE_MANIFEST_SUFFIX)]


def _repoground_path_is_bounded(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _repoground_manifest_catalog_info(path: Path) -> dict[str, Any]:
    stem = _repoground_stem_from_manifest(path)
    resolved = path.resolve(strict=False)
    canonical_root = REPOGROUND_PUBLICATION_ROOT.resolve(strict=False)
    if _repoground_path_is_bounded(resolved, canonical_root):
        relative = resolved.relative_to(canonical_root)
        parts = relative.parts
        if len(parts) == 4:
            repo_id, ref, run_id, _name = parts
            owner, separator, repo = repo_id.partition("__")
            if (
                separator
                and _REPOGROUND_REPO_RE.fullmatch(owner)
                and _REPOGROUND_REPO_RE.fullmatch(repo)
            ):
                return {
                    "authority": "canonical_publication",
                    "publication_root": str(canonical_root),
                    "owner": owner,
                    "repo": repo,
                    "repo_id": repo_id,
                    "ref": ref,
                    "publication_run_id": run_id,
                    "stem": stem,
                }
    legacy_root = MERGES_ROOT.resolve(strict=False)
    if _repoground_path_is_bounded(resolved, legacy_root):
        return {
            "authority": "legacy_merges_fallback",
            "publication_root": str(legacy_root),
            "repo": _repoground_repo_from_stem(stem),
            "repo_id": None,
            "ref": None,
            "publication_run_id": None,
            "stem": stem,
        }
    raise PermissionError(
        "RepoGround manifest path is outside configured catalog roots"
    )


def _repoground_manifest_path(stem: str) -> Path:
    stem = _repoground_validate_stem(stem)
    resolution = repoground_catalog.resolve_catalog(
        REPOGROUND_PUBLICATION_ROOT, MERGES_ROOT, stem=stem
    )
    selected = resolution.get("selected")
    if (
        resolution.get("available")
        and isinstance(selected, list)
        and len(selected) == 1
    ):
        manifest_path = selected[0].get("manifest_path")
        if isinstance(manifest_path, str):
            return Path(manifest_path)
    reason = resolution.get("reason")
    if reason in {"ambiguous_stem", "ambiguous_publication"}:
        raise ValueError(str(reason))
    return MERGES_ROOT / f"{stem}{_BUNDLE_MANIFEST_SUFFIX}"


def _repoground_sidecar_path(
    stem: str,
    suffix: str,
    *,
    manifest_path: Path | None = None,
) -> Path:
    selected_manifest = manifest_path or _repoground_manifest_path(stem)
    return selected_manifest.parent / f"{stem}{suffix}"


def _repoground_sidecar_status(path: Path, *, keys: tuple[str, ...]) -> dict[str, Any]:
    if not path.is_file() or path.is_symlink():
        return {"exists": False, "path": str(path)}
    doc = _repoground_json(path)
    result: dict[str, Any] = {"exists": True, "path": str(path)}
    for key in keys:
        if key in doc:
            result[key] = doc[key]
    return result


def _repoground_output_health_status(path: Path) -> dict[str, Any]:
    if not path.is_file() or path.is_symlink():
        return {"exists": False, "path": str(path)}
    doc = _repoground_json(path)
    result: dict[str, Any] = {"exists": True, "path": str(path)}
    for key in ("verdict", "run_id", "created_at", "warnings", "dependencies"):
        if key in doc:
            result[key] = doc[key]
    checks = doc.get("checks")
    if isinstance(checks, dict):
        status = checks.get("range_ref_resolution_status")
        if isinstance(status, str):
            result["range_ref_resolution_status"] = status
        resolution = checks.get("range_ref_resolution")
        if isinstance(resolution, dict):
            bounded = {
                key: resolution[key]
                for key in ("status", "reason", "validation")
                if key in resolution
            }
            if bounded:
                result["range_ref_resolution"] = bounded
    return result


def _repoground_manifest_snapshot_provenance(
    doc: dict[str, Any], repo: str
) -> dict[str, Any]:
    """Return explicit source-repository provenance from a RepoGround manifest.

    ``generator.runtime.git_commit`` describes the RepoGround code that
    produced the bundle.  It is not the commit of the scanned repository.  The
    freshness check may only compare a commit to the live repository when the
    manifest exposes explicit snapshot/source provenance for that repository.
    """
    provenance = doc.get("snapshotProvenance")
    if not isinstance(provenance, dict):
        provenance = doc.get("snapshot_provenance")
    if not isinstance(provenance, dict):
        return {"available": False, "reason": "snapshot_provenance_absent"}

    repositories = provenance.get("repositories")
    if not isinstance(repositories, list):
        return {"available": False, "reason": "snapshot_repositories_absent"}

    fallback: dict[str, Any] | None = None
    for item in repositories:
        if not isinstance(item, dict):
            continue
        if fallback is None:
            fallback = item
        names = [
            item.get("repo"),
            item.get("repository"),
            item.get("repo_id"),
            item.get("name"),
        ]
        if repo in {value for value in names if isinstance(value, str)}:
            fallback = item
            break
    if fallback is None:
        return {"available": False, "reason": "snapshot_repository_entry_absent"}

    commit = (
        fallback.get("git_commit") or fallback.get("commit") or fallback.get("head")
    )
    if not isinstance(commit, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})", commit):
        return {
            "available": False,
            "reason": "snapshot_repository_commit_absent",
            "repository": {
                key: fallback.get(key)
                for key in (
                    "repo",
                    "repository",
                    "repo_id",
                    "name",
                    "ref",
                    "remote_ref",
                )
                if key in fallback
            },
        }
    result: dict[str, Any] = {
        "available": True,
        "git_commit": commit.lower(),
        "repository": {
            key: fallback.get(key)
            for key in ("repo", "repository", "repo_id", "name", "ref", "remote_ref")
            if key in fallback
        },
    }
    if isinstance(fallback.get("git_dirty"), bool):
        result["git_dirty"] = fallback.get("git_dirty")
    return result


def _repoground_manifest_summary(path: Path) -> dict[str, Any]:
    stem = _repoground_stem_from_manifest(path)
    catalog = _repoground_manifest_catalog_info(path)
    repo = str(catalog["repo"])
    record, rejection = repoground_catalog.inspect_candidate(
        path, REPOGROUND_PUBLICATION_ROOT, MERGES_ROOT
    )
    doc = record.get("document") if isinstance(record, dict) else _repoground_json(path)
    assert isinstance(doc, dict)
    artifacts = doc.get("artifacts") if isinstance(doc.get("artifacts"), list) else []
    roles = sorted(
        item.get("role")
        for item in artifacts
        if isinstance(item, dict) and isinstance(item.get("role"), str)
    )
    runtime = (doc.get("generator") or {}).get("runtime")
    if not isinstance(runtime, dict):
        runtime = {}
    snapshot = (
        record.get("source_provenance")
        if isinstance(record, dict)
        else _repoground_manifest_snapshot_provenance(doc, repo)
    )
    if not isinstance(snapshot, dict):
        snapshot = {"available": False, "reason": "snapshot_provenance_absent"}
    source_commit = snapshot.get("git_commit") if snapshot.get("available") else None
    source_dirty = snapshot.get("git_dirty") if snapshot.get("available") else None
    stat = path.stat()
    health_path = _repoground_sidecar_path(
        stem, _BUNDLE_HEALTH_SUFFIX, manifest_path=path
    )
    health = _repoground_sidecar_status(
        health_path,
        keys=("status", "evidence_level", "range_ref_resolution_status"),
    )
    manifest_sha = (
        record.get("manifest_sha256")
        if isinstance(record, dict)
        else _repoground_file_sha256(path)
    )
    created_at = doc.get("created_at") or doc.get("generatedAt")
    return {
        "repo": repo,
        "repo_id": catalog.get("repo_id"),
        "owner": catalog.get("owner"),
        "stem": stem,
        "manifest_path": str(path),
        "manifest_sha256": manifest_sha,
        "publication_authority": catalog["authority"],
        "publication_root": catalog["publication_root"],
        "publication_ref": catalog["ref"],
        "publication_run_id": catalog["publication_run_id"],
        "manifest_mtime_unix": int(stat.st_mtime),
        "run_id": doc.get("run_id"),
        "created_at": created_at,
        "artifact_count": len(artifacts),
        "artifact_roles": roles,
        "git_commit": source_commit,
        "git_dirty": source_dirty,
        "source_provenance": snapshot,
        "generator_runtime": {
            "git_commit": runtime.get("git_commit"),
            "git_dirty": runtime.get("git_dirty"),
            "module": runtime.get("module"),
            "package_root": runtime.get("package_root"),
        },
        "post_emit_health": health,
        "output_health": _repoground_output_health_status(
            _repoground_sidecar_path(
                stem, _BUNDLE_OUTPUT_HEALTH_SUFFIX, manifest_path=path
            )
        ),
        "catalog_healthy": record is not None,
        "catalog_rejection_reason": (
            rejection.get("reason") if isinstance(rejection, dict) else None
        ),
    }


def _repoground_catalog_resolution(
    repo: str | None = None, stem: str | None = None
) -> dict[str, Any]:
    return repoground_catalog.resolve_catalog(
        REPOGROUND_PUBLICATION_ROOT, MERGES_ROOT, repo=repo, stem=stem
    )


def _repoground_canonical_manifests(repo: str | None) -> list[Path]:
    resolution = _repoground_catalog_resolution(repo)
    return [
        Path(item["manifest_path"])
        for item in resolution.get("selected", [])
        if item.get("authority") == "canonical_publication"
        and isinstance(item.get("manifest_path"), str)
    ]


def _repoground_legacy_manifests(repo: str | None) -> list[Path]:
    resolution = _repoground_catalog_resolution(repo)
    return [
        Path(item["manifest_path"])
        for item in resolution.get("selected", [])
        if item.get("authority") == "legacy_merges_fallback"
        and isinstance(item.get("manifest_path"), str)
    ]


def _repoground_iter_manifests(repo: str | None = None) -> list[Path]:
    repo = _repoground_validate_repo(repo)
    resolution = _repoground_catalog_resolution(repo)
    return [
        Path(item["manifest_path"])
        for item in resolution.get("selected", [])
        if isinstance(item.get("manifest_path"), str)
    ]


def _repoground_latest_manifest_by_repo() -> dict[str, Path]:
    resolution = _repoground_catalog_resolution()
    aliases = (
        resolution.get("aliases") if isinstance(resolution.get("aliases"), dict) else {}
    )
    latest: dict[str, Path] = {}
    for item in resolution.get("selected", []):
        path = item.get("manifest_path")
        repo = item.get("repo")
        repo_id = item.get("repo_id")
        if not isinstance(path, str) or not isinstance(repo, str):
            continue
        key = (
            repo_id
            if len(aliases.get(repo, [])) > 1 and isinstance(repo_id, str)
            else repo
        )
        latest[str(key)] = Path(path)
    return latest


def _repoground_manifest_registry_row(path: Path) -> list[str]:
    summary = _repoground_manifest_summary(path)
    stem = str(summary["stem"])
    repo = str(summary["repo"])
    artifact_roles = set(summary.get("artifact_roles") or [])

    def display(candidate: Path) -> str:
        try:
            relative = candidate.resolve(strict=False).relative_to(
                (HOME / "repos").resolve(strict=False)
            )
            return "./" + relative.as_posix()
        except ValueError:
            return str(candidate)

    def sidecar(suffix: str) -> str:
        return display(path.parent / f"{stem}{suffix}")

    created_at = summary.get("created_at")
    if not isinstance(created_at, str) or not created_at:
        created_at = datetime.fromtimestamp(
            int(summary["manifest_mtime_unix"]), timezone.utc
        ).isoformat()
    return [
        repo,
        stem,
        created_at,
        "yes" if "agent_reading_pack" in artifact_roles else "no",
        sidecar("_merge.md"),
        display(path),
        sidecar(_BUNDLE_OUTPUT_HEALTH_SUFFIX),
        sidecar("_merge.agent_reading_pack.md"),
    ]


def _repoground_registry_row_status(row: list[str]) -> dict[str, Any]:
    status: dict[str, Any] = {
        "valid": False,
        "header": False,
        "is_header": False,
        "reason": None,
        "stem": None,
        "repo": row[0] if row else None,
        "manifest_exists": False,
    }
    if not row:
        status["reason"] = "empty_row"
        return status
    if len(row) == len(BUNDLE_REGISTRY_HEADER) and tuple(row) == BUNDLE_REGISTRY_HEADER:
        status.update({"valid": True, "header": True, "is_header": True})
        return status
    if len(row) != len(BUNDLE_REGISTRY_HEADER):
        status["reason"] = "invalid_row_shape"
        return status
    try:
        stem = _repoground_validate_stem(row[1])
        resolution = _repoground_catalog_resolution(row[0], stem)
    except ValueError:
        status["reason"] = "invalid_stem_or_repo"
        return status
    selected = resolution.get("selected")
    exists = bool(
        resolution.get("available")
        and isinstance(selected, list)
        and len(selected) == 1
        and Path(str(selected[0].get("manifest_path"))).is_file()
    )
    status.update(
        {
            "valid": exists,
            "stem": stem,
            "repo": row[0],
            "manifest_exists": exists,
            "reason": None
            if exists
            else str(resolution.get("reason") or "manifest_unavailable"),
            "manifest_sha256": (selected[0].get("manifest_sha256") if exists else None),
        }
    )
    return status


def _repoground_git(
    repo_path: Path, args: list[str], *, preserve_stdout: bool = False
) -> tuple[int, str, str]:
    completed = subprocess.run(
        ["git", "-C", str(repo_path), *args],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=10,
        env=_server_child_environment(
            GIT_TERMINAL_PROMPT="0",
            PYTHONDONTWRITEBYTECODE="1",
        ),
    )
    stdout = completed.stdout if preserve_stdout else completed.stdout.strip()
    return completed.returncode, stdout, completed.stderr.strip()


@mcp.tool(name="repoground_bundle_discover", annotations=READ_ANNOTATIONS)
def repoground_bundle_discover(
    repo: str | None = None, max_candidates: int = 20
) -> dict[str, Any]:
    """Discover healthy RepoGround bundles by repository identity, not a filesystem path.

    The optional 'repo' filter is a name such as 'repoground',
    'heimgewebe/repoground', or 'heimgewebe__repoground'.
    Do not pass '/tmp/repoground' or another local checkout path.
    Omit 'repo' to list the publication catalog; this tool never builds bundles.
    """
    _require_capability("bundle_registry")
    if not isinstance(max_candidates, int) or not 1 <= max_candidates <= 100:
        raise ValueError("max_candidates must be between 1 and 100")
    repo_filter = _repoground_validate_repo(repo)
    resolution = _repoground_catalog_resolution(repo_filter)
    manifests = [
        Path(item["manifest_path"])
        for item in resolution.get("selected", [])[:max_candidates]
        if isinstance(item.get("manifest_path"), str)
    ]
    candidates = [_repoground_manifest_summary(path) for path in manifests]
    canonical_count = sum(
        candidate.get("publication_authority") == "canonical_publication"
        for candidate in candidates
    )
    legacy_count = sum(
        candidate.get("publication_authority") == "legacy_merges_fallback"
        for candidate in candidates
    )
    if canonical_count:
        authority = "canonical_publication_catalog"
    elif legacy_count:
        authority = "legacy_merges_fallback"
    else:
        authority = "publication_unavailable"
    rejected = resolution.get("rejected")
    if not isinstance(rejected, list):
        rejected = []
    return {
        "kind": "grabowski.repoground_bundle_discovery",
        "schema_version": 3,
        "catalog": {
            "authority": authority,
            "canonical_root": str(REPOGROUND_PUBLICATION_ROOT),
            "canonical_root_exists": REPOGROUND_PUBLICATION_ROOT.is_dir()
            and not REPOGROUND_PUBLICATION_ROOT.is_symlink(),
            "legacy_root": str(MERGES_ROOT),
            "legacy_root_exists": MERGES_ROOT.is_dir() and not MERGES_ROOT.is_symlink(),
            "canonical_candidate_count": canonical_count,
            "legacy_fallback_candidate_count": legacy_count,
            "selection_reason": resolution.get("reason"),
            "aliases": resolution.get("aliases"),
        },
        "merges_root": str(MERGES_ROOT),
        "repo_filter": repo_filter,
        "exists": bool(candidates),
        "candidate_count": len(candidates),
        "candidates": candidates,
        "rejected_candidate_count": len(rejected),
        "rejected_candidates": rejected[:max_candidates],
        "registry_cache": {
            "path": str(BUNDLE_REGISTRY),
            "exists": BUNDLE_REGISTRY.is_file(),
            "authority": "non_authoritative_cache",
        },
        "does_not_establish": [
            "bundle_freshness_against_live_repo",
            "repo_understood",
            "claims_true",
            "runtime_correctness",
        ],
    }


@mcp.tool(name="repoground_bundle_status", annotations=READ_ANNOTATIONS)
def repoground_bundle_status(stem: str) -> dict[str, Any]:
    """Return bounded status for one uniquely identified RepoGround bundle."""
    _require_capability("bundle_registry")
    stem = _repoground_validate_stem(stem)
    inspection = repoground_catalog.inspect_stem(
        REPOGROUND_PUBLICATION_ROOT, MERGES_ROOT, stem
    )
    if not inspection.get("available"):
        return {
            "kind": "grabowski.repoground_bundle_status",
            "schema_version": 2,
            "stem": stem,
            "exists": False,
            "reason": inspection.get("reason"),
            "matches": inspection.get("matches", []),
        }
    record = inspection.get("record") if inspection.get("healthy") else None
    rejection = inspection.get("rejection") if not inspection.get("healthy") else None
    raw_path = (
        record.get("manifest_path")
        if isinstance(record, dict)
        else inspection.get("manifest_path")
    )
    manifest_path = Path(raw_path) if isinstance(raw_path, str) else None
    if (
        manifest_path is None
        or not manifest_path.is_file()
        or manifest_path.is_symlink()
    ):
        return {
            "kind": "grabowski.repoground_bundle_status",
            "schema_version": 2,
            "stem": stem,
            "exists": False,
            "reason": "bundle_manifest_missing",
        }
    try:
        summary = _repoground_manifest_summary(manifest_path)
    except (OSError, ValueError, PermissionError) as exc:
        return {
            "kind": "grabowski.repoground_bundle_status",
            "schema_version": 2,
            "stem": stem,
            "exists": True,
            "manifest_path": str(manifest_path),
            "catalog_healthy": False,
            "catalog_rejection": rejection,
            "reason": str(inspection.get("reason") or type(exc).__name__),
        }
    surface = _repoground_sidecar_status(
        _repoground_sidecar_path(
            stem, _BUNDLE_SURFACE_SUFFIX, manifest_path=manifest_path
        ),
        keys=("status", "bundle_run_id"),
    )
    output_health = _repoground_output_health_status(
        _repoground_sidecar_path(
            stem, _BUNDLE_OUTPUT_HEALTH_SUFFIX, manifest_path=manifest_path
        )
    )
    return {
        "kind": "grabowski.repoground_bundle_status",
        "schema_version": 2,
        "exists": True,
        **summary,
        "catalog_healthy": inspection.get("healthy") is True,
        "catalog_rejection": rejection,
        "bundle_surface_validation": surface,
        "output_health": output_health,
        "authority": "artifact_metadata_only",
        "does_not_establish": [
            "bundle_freshness_against_live_repo",
            "repo_understood",
            "claims_true",
            "review_complete",
            "runtime_correctness",
        ],
    }



def _repoground_bundle_status_for_manifest(
    manifest_path: Path,
    *,
    expected_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    try:
        summary = _repoground_manifest_summary(manifest_path)
    except (OSError, ValueError, PermissionError) as exc:
        return {
            "kind": "grabowski.repoground_bundle_status",
            "schema_version": 2,
            "exists": manifest_path.exists(),
            "manifest_path": str(manifest_path),
            "catalog_healthy": False,
            "catalog_rejection": None,
            "reason": type(exc).__name__,
        }
    if (
        expected_manifest_sha256 is not None
        and summary.get("manifest_sha256")
        != _validate_sha256(
            expected_manifest_sha256,
            "expected_manifest_sha256",
        )
    ):
        return {
            "kind": "grabowski.repoground_bundle_status",
            "schema_version": 2,
            "exists": True,
            "manifest_path": str(manifest_path),
            "manifest_sha256": summary.get("manifest_sha256"),
            "catalog_healthy": False,
            "catalog_rejection": None,
            "reason": "catalog_selection_changed",
        }
    stem = str(summary["stem"])
    surface = _repoground_sidecar_status(
        _repoground_sidecar_path(
            stem, _BUNDLE_SURFACE_SUFFIX, manifest_path=manifest_path
        ),
        keys=("status", "bundle_run_id"),
    )
    return {
        "kind": "grabowski.repoground_bundle_status",
        "schema_version": 2,
        "exists": True,
        **summary,
        "catalog_healthy": summary.get("catalog_healthy") is True,
        "catalog_rejection": (
            {"reason": summary.get("catalog_rejection_reason")}
            if summary.get("catalog_rejection_reason")
            else None
        ),
        "bundle_surface_validation": surface,
        "output_health": summary.get("output_health"),
        "authority": "artifact_metadata_only",
        "does_not_establish": [
            "bundle_freshness_against_live_repo",
            "repo_understood",
            "claims_true",
            "review_complete",
            "runtime_correctness",
        ],
    }


def _repoground_freshness_source(
    repo: str, status: dict[str, Any]
) -> tuple[Path, str, str | None]:
    provenance = status.get("source_provenance")
    repository = provenance.get("repository") if isinstance(provenance, dict) else None
    source_name = repository.get("name") if isinstance(repository, dict) else None
    publication_ref = status.get("publication_ref")
    if (
        status.get("publication_authority") == "canonical_publication"
        and isinstance(source_name, str)
        and re.fullmatch(r"[A-Za-z0-9._-]{1,255}", source_name)
    ):
        source_root = (HOME / "repos" / ".repoground-sources").resolve(strict=False)
        candidate = source_root / source_name
        try:
            resolved = candidate.resolve(strict=False)
        except RuntimeError:
            resolved = candidate
        if (
            resolved != source_root
            and source_root in resolved.parents
            and candidate.is_dir()
            and not candidate.is_symlink()
        ):
            ref = publication_ref if isinstance(publication_ref, str) else None
            return candidate, "publication_source_checkout", ref
    return (HOME / "repos" / repo).resolve(strict=False), "conventional_checkout", None


def _repoground_remote_branch_observation(
    repo_path: Path, source_ref: str | None
) -> dict[str, Any]:
    """Observe one remote branch head without updating local Git refs."""
    basis = "git_ls_remote_origin"
    ref = source_ref.strip() if isinstance(source_ref, str) else ""
    full_ref = f"refs/heads/{ref}" if ref else None

    def unavailable(error_code: str, *, returncode: int | None = None) -> dict[str, Any]:
        return {
            "status": "unavailable",
            "basis": basis,
            "remote": "origin",
            "ref": ref or None,
            "full_ref": full_ref,
            "head": None,
            "returncode": returncode,
            "error_code": error_code,
        }

    if full_ref is None:
        return unavailable("publication_ref_unavailable")
    try:
        remote_rc, remote_out, _remote_err = _repoground_git(
            repo_path,
            ["ls-remote", "--exit-code", "--refs", "--", "origin", full_ref],
        )
    except subprocess.TimeoutExpired:
        return unavailable("git_ls_remote_timeout")
    except OSError:
        return unavailable("git_ls_remote_unavailable")
    if remote_rc != 0:
        return unavailable("git_ls_remote_failed", returncode=remote_rc)

    lines = [line for line in remote_out.splitlines() if line.strip()]
    if len(lines) != 1:
        return unavailable("git_ls_remote_ambiguous", returncode=remote_rc)
    fields = lines[0].split()
    if (
        len(fields) != 2
        or fields[1] != full_ref
        or re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", fields[0]) is None
    ):
        return unavailable("git_ls_remote_invalid", returncode=remote_rc)
    return {
        "status": "observed",
        "basis": basis,
        "remote": "origin",
        "ref": ref,
        "full_ref": full_ref,
        "head": fields[0],
        "returncode": remote_rc,
        "error_code": None,
    }


def _repoground_freshness_from_status(
    repo: str, status: dict[str, Any]
) -> dict[str, Any]:
    selected_stem = str(status["stem"])
    bundle_commit = status.get("git_commit")
    bundle_dirty = status.get("git_dirty")
    source_repo = str(status.get("repo") or repo)
    repo_path, source_kind, source_ref = _repoground_freshness_source(
        source_repo, status
    )
    live: dict[str, Any] = {
        "repo_path": str(repo_path),
        "source_kind": source_kind,
        "exists": repo_path.is_dir(),
    }
    if not repo_path.is_dir() or repo_path.is_symlink():
        freshness = "fresh_dirty_unverified" if bundle_dirty else "unknown"
        freshness_status = "dirty_overlay" if bundle_dirty else "source_unavailable"
        reason = (
            "publication_source_dirty" if bundle_dirty else "repo_missing_or_invalid"
        )
    else:
        checkout_rc, checkout_head, checkout_err = _repoground_git(
            repo_path, ["rev-parse", "HEAD"]
        )
        dirty_rc, dirty_out, dirty_err = _repoground_git(
            repo_path, ["status", "--porcelain"]
        )
        comparison_head = checkout_head if checkout_rc == 0 else None
        comparison_ref = "HEAD"
        branch_head_observation: dict[str, Any] | None = None
        if source_kind == "publication_source_checkout":
            branch_head_observation = _repoground_remote_branch_observation(
                repo_path, source_ref
            )
            comparison_head = (
                branch_head_observation.get("head")
                if branch_head_observation.get("status") == "observed"
                else None
            )
            comparison_ref = f"origin/{source_ref}" if source_ref else None
        live.update(
            {
                "head_returncode": checkout_rc,
                "checkout_head": checkout_head if checkout_rc == 0 else None,
                "head": comparison_head,
                "comparison_ref": comparison_ref,
                "dirty_returncode": dirty_rc,
                "dirty": bool(dirty_out) if dirty_rc == 0 else None,
                "error": checkout_err or dirty_err or None,
            }
        )
        if branch_head_observation is not None:
            live["branch_head_observation"] = branch_head_observation
        if checkout_rc != 0 or dirty_rc != 0:
            freshness = "fresh_dirty_unverified" if bundle_dirty else "unknown"
            freshness_status = "dirty_overlay" if bundle_dirty else "source_unavailable"
            reason = "publication_source_dirty" if bundle_dirty else "git_unavailable"
        elif not isinstance(bundle_commit, str):
            freshness = "unknown"
            freshness_status = "provenance_missing"
            reason = "bundle_source_commit_unavailable"
        elif live["dirty"] or bundle_dirty:
            freshness = "fresh_dirty_unverified"
            freshness_status = "dirty_overlay"
            reason = "dirty_source_or_publication_overlay"
        elif (
            source_kind == "publication_source_checkout"
            and (
                branch_head_observation is None
                or branch_head_observation.get("status") != "observed"
            )
        ):
            freshness = "unknown"
            freshness_status = "source_unavailable"
            reason = "authoritative_branch_head_unavailable"
        elif not isinstance(comparison_head, str):
            freshness = "unknown"
            freshness_status = "source_unavailable"
            reason = "git_unavailable"
        elif bundle_commit != comparison_head:
            freshness = "stale_head"
            freshness_status = "stale"
            reason = "bundle_commit_differs_from_live_head"
        else:
            freshness = "fresh_exact"
            freshness_status = "fresh"
            reason = "bundle_commit_matches_clean_live_head"
    return {
        "kind": "grabowski.repoground_freshness_check",
        "schema_version": 3,
        "repo": repo,
        "stem": selected_stem,
        "bundle": {
            "exists": True,
            "manifest_path": status.get("manifest_path"),
            "manifest_sha256": status.get("manifest_sha256"),
            "publication_authority": status.get("publication_authority"),
            "repo_id": status.get("repo_id"),
            "ref": status.get("publication_ref"),
            "publication_run_id": status.get("publication_run_id"),
            "git_commit": bundle_commit,
            "git_dirty": bundle_dirty,
            "source_provenance": status.get("source_provenance"),
            "generator_runtime": status.get("generator_runtime"),
            "post_emit_health": status.get("post_emit_health"),
            "output_health": status.get("output_health"),
        },
        "live_repo": live,
        "freshness": freshness,
        "freshness_status": freshness_status,
        "reason": reason,
        "does_not_establish": [
            "dirty_worktree_identity",
            "runtime_correctness",
            "repo_understood",
            "claims_true",
            "future_branch_freshness",
        ],
    }


@mcp.tool(name="repoground_freshness_check", annotations=READ_ANNOTATIONS)
def repoground_freshness_check(repo: str, stem: str | None = None) -> dict[str, Any]:
    """Compare one healthy RepoGround publication with its local source identity."""
    _require_capability("bundle_registry")
    repo = _repoground_validate_repo(repo) or ""
    if stem is not None and stem != "":
        stem = _repoground_validate_stem(stem)
    else:
        stem = None
    resolution = _repoground_catalog_resolution(repo, stem)
    selected = resolution.get("selected")
    if (
        not resolution.get("available")
        or not isinstance(selected, list)
        or len(selected) != 1
    ):
        missing_reason = (
            "no_bundle_found"
            if stem is None and resolution.get("reason") == "publication_unavailable"
            else str(resolution.get("reason") or "no_bundle_found")
        )
        return {
            "kind": "grabowski.repoground_freshness_check",
            "schema_version": 3,
            "repo": repo,
            "stem": stem,
            "freshness": "unknown",
            "freshness_status": "publication_unavailable",
            "reason": missing_reason,
            "rejected_candidates": resolution.get("rejected", []),
            "ambiguous_candidates": resolution.get("ambiguous_candidates", []),
        }
    try:
        pinned = _repoground_pin_publication_record(selected[0])
        status = _repoground_manifest_summary(pinned.manifest_path)
    except (OSError, PermissionError, ValueError):
        return {
            "kind": "grabowski.repoground_freshness_check",
            "schema_version": 3,
            "repo": repo,
            "stem": stem,
            "freshness": "unknown",
            "freshness_status": "publication_unavailable",
            "reason": "selected_publication_unavailable",
        }
    if (
        status.get("manifest_sha256") != pinned.manifest_sha256
        or status.get("stem") != pinned.stem
        or status.get("publication_run_id") != pinned.publication_run_id
    ):
        return {
            "kind": "grabowski.repoground_freshness_check",
            "schema_version": 3,
            "repo": repo,
            "stem": pinned.stem,
            "freshness": "unknown",
            "freshness_status": "publication_unavailable",
            "reason": "selected_publication_changed",
        }
    return _repoground_freshness_from_status(repo, status)


_REPOGROUND_TASK_PROFILE_RE = re.compile(r"[A-Za-z0-9_.-]{1,80}\Z")


def _repoground_validate_task_profile(task_profile: str) -> str:
    if not isinstance(task_profile, str) or not _REPOGROUND_TASK_PROFILE_RE.fullmatch(
        task_profile
    ):
        raise ValueError("task_profile must be a simple RepoGround task profile")
    return task_profile


def _repoground_validate_context_tokens(max_context_tokens: int) -> int:
    if (
        not isinstance(max_context_tokens, int)
        or isinstance(max_context_tokens, bool)
        or not 1 <= max_context_tokens <= 8000
    ):
        raise ValueError("max_context_tokens must be an integer between 1 and 8000")
    return max_context_tokens


def _repoground_file_sha256(path: Path) -> str:
    return hashlib.sha256(_ensure_regular_text_file(path, 2_000_000)).hexdigest()


def _repoground_agent_preflight(
    task_profile: str,
    manifest_path: Path,
    *,
    expected_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    """Run RepoGround's agent-consumption preflight against one bound manifest."""
    return _repoground_core_json(
        "agent_preflight",
        manifest_path,
        {"task_profile": task_profile},
        expected_manifest_sha256=expected_manifest_sha256,
    )


def _repoground_repo() -> tuple[Path | None, dict[str, Any] | None]:
    repoground_repo = (HOME / "repos" / "repoground").resolve(strict=False)
    if not repoground_repo.is_dir() or repoground_repo.is_symlink():
        return None, {
            "available": False,
            "status": "unknown",
            "reason": "repoground_repo_missing_or_invalid",
            "repoground_repo": str(repoground_repo),
        }
    return repoground_repo, None


def _repoground_expected_manifest_sha256(freshness: dict[str, Any]) -> str:
    bundle = freshness.get("bundle")
    manifest_sha256 = (
        bundle.get("manifest_sha256") if isinstance(bundle, dict) else None
    )
    if (
        not isinstance(manifest_sha256, str)
        or _REPOGROUND_SHA256_RE.fullmatch(manifest_sha256) is None
    ):
        raise ValueError("selected RepoGround publication digest is unavailable")
    return manifest_sha256


def _repoground_core_manifest_binding(
    manifest_path: Path,
    expected_manifest_sha256: str,
) -> dict[str, str]:
    expected_manifest_sha256 = _validate_sha256(
        expected_manifest_sha256,
        "expected_manifest_sha256",
    )
    selected_path = Path(
        os.path.abspath(os.fspath(manifest_path.expanduser()))
    )
    try:
        status = _repoground_manifest_summary(selected_path)
        resolved_path = selected_path.resolve(strict=True)
    except (OSError, PermissionError, RuntimeError, ValueError) as exc:
        raise ValueError("selected RepoGround publication is unavailable") from exc
    if status.get("manifest_sha256") != expected_manifest_sha256:
        raise ValueError("selected RepoGround publication changed before core binding")
    run_id = status.get("run_id")
    if not isinstance(run_id, str) or not run_id:
        raise ValueError("selected RepoGround publication run identity is unavailable")
    return {
        "selected_path": str(selected_path),
        "resolved_path": str(resolved_path),
        "sha256": expected_manifest_sha256,
        "run_id": run_id,
    }


def _repoground_core_json(
    operation: str,
    manifest_path: Path,
    payload: dict[str, Any],
    *,
    expected_manifest_sha256: str | None = None,
    timeout: int = 30,
) -> dict[str, Any]:
    repoground_repo, unavailable_result = _repoground_repo()
    if unavailable_result is not None:
        return unavailable_result
    assert repoground_repo is not None
    binding_payload: dict[str, str] | None = None
    if expected_manifest_sha256 is not None:
        try:
            binding_payload = _repoground_core_manifest_binding(
                manifest_path,
                expected_manifest_sha256,
            )
        except (TypeError, ValueError):
            return {
                "available": False,
                "status": "blocked",
                "reason": "manifest_binding_failed",
                "error_code": "manifest_binding_failed",
            }
    script = r"""
import json
import sys
from pathlib import Path

from merger.repoground.core import bundle_access, mcp_tools
from merger.repoground.core.manifest_snapshot import (
    ManifestBinding,
    ManifestBindingError,
    manifest_path_identity,
    use_manifest_binding,
)

operation = sys.argv[1]
manifest = sys.argv[2]
binding_payload = json.loads(sys.argv[3]) if sys.argv[3] else None
payload = json.loads(sys.stdin.read() or "{}")


def execute():
    if operation == "agent_preflight":
        from merger.repoground.core.agent_consumption_validate import DOES_NOT_ESTABLISH

        task_profile = payload.get("task_profile", "basic_repo_question")
        resolution = bundle_access.resolve_required_reading_for_bundle(
            manifest,
            task_profile,
        )
        required = resolution.get("required_reading")
        if not isinstance(required, dict):
            required = {}
        available_roles = resolution.get("available_roles")
        if not isinstance(available_roles, list):
            available_roles = []
        template_artifacts = sorted(
            set(required.get("available_required") or [])
            | set(required.get("available_recommended") or [])
        )
        if not template_artifacts:
            template_artifacts = sorted(set(required.get("required") or []))
        return {
            "kind": "lenskit.agent_consumption_preflight",
            "version": "1.0",
            "task_profile": task_profile,
            "status": required.get("status", "unknown"),
            "available": True,
            "available_roles": sorted(
                role for role in available_roles if isinstance(role, str)
            ),
            "required_reading": required,
            "answer_compliance_template": {
                "task_profile": task_profile,
                "declared_artifacts": template_artifacts,
                "declared_citations": [],
                "declared_ranges": [],
                "epistemic_gaps": [],
                "unread_required_artifacts": [],
                "unread_recommended_artifacts": [],
                "does_not_establish": list(DOES_NOT_ESTABLISH),
            },
            "agent_consumption_trace": None,
            "does_not_establish": [
                "actual_reading_proven",
                "answer_correct",
                "repo_understood",
                "all_relevant_context_used",
                "claims_true",
                "test_sufficiency",
                "regression_absence",
                "runtime_behavior",
                "forensic_ready",
            ],
        }
    if operation == "agent_query":
        if hasattr(mcp_tools, "query_existing_index"):
            return mcp_tools.query_existing_index(
                bundle_manifest=manifest,
                query=payload.get("query", ""),
                task_profile=payload.get(
                    "task_profile", "basic_repo_question"
                ),
                max_context_tokens=payload.get("max_context_tokens", 2000),
                k=payload.get("k", 5),
            )
        result = bundle_access.query_existing_index(
            manifest,
            payload.get("query", ""),
            k=payload.get("k", 5),
            filters={},
            resolve_evidence=True,
            project_sources=True,
        )
        query_result = (
            result.get("query_result") if isinstance(result, dict) else None
        )
        match_count = None
        if isinstance(query_result, dict):
            if isinstance(query_result.get("count"), int):
                match_count = query_result["count"]
            elif isinstance(query_result.get("results"), list):
                match_count = len(query_result["results"])
        if isinstance(result, dict):
            result["route"] = "legacy_text_retrieval"
            result["intent"] = {"kind": "legacy_text_retrieval"}
            result["retrieval"] = {
                "raw_query": payload.get("query", ""),
                "fts_query": None,
                "strategy": "legacy_exact_and",
                "match_count": match_count,
            }
            result["budget"] = {
                "max_context_tokens": payload.get("max_context_tokens", 2000),
                "approx_context_chars_used": None,
                "truncated": None,
            }
            result["availability"] = {
                "status": result.get("status", "unknown"),
                "caveats": [
                    "repoground_agent_frontdoor_unavailable_legacy_fallback"
                ],
            }
            result["legacy_fallback_used"] = True
        return result
    if operation == "query_existing_index":
        return bundle_access.query_existing_index(
            manifest,
            payload.get("query", ""),
            k=payload.get("k", 10),
            filters=payload.get("filters") or {},
            resolve_evidence=payload.get("resolve_evidence", False),
            project_sources=payload.get("project_sources", False),
        )
    if operation == "range_get":
        return bundle_access.range_get(manifest, payload.get("range_ref"))
    if operation == "find_symbol":
        return mcp_tools.find_symbol(
            bundle_manifest=manifest,
            name=payload.get("name"),
            kind=payload.get("kind"),
            path=payload.get("path"),
            k=payload.get("k", 25),
        )
    if operation == "get_callers":
        return mcp_tools.get_callers(
            bundle_manifest=manifest,
            name=payload.get("name"),
            path=payload.get("path"),
            k=payload.get("k", 25),
        )
    if operation == "get_callees":
        return mcp_tools.get_callees(
            bundle_manifest=manifest,
            name=payload.get("name"),
            path=payload.get("path"),
            k=payload.get("k", 25),
        )
    if operation == "agent_impact_context":
        from merger.repoground.core.agent_impact_adapter import (
            RepoGroundAgentImpactAdapter,
        )
        from merger.repoground.core.readonly_adapter import (
            SnapshotRegistration,
        )

        manifest_path = Path(manifest)
        adapter = RepoGroundAgentImpactAdapter(
            config_path=manifest_path,
            allowed_roots=(manifest_path.parent,),
            snapshots=(SnapshotRegistration("selected", manifest_path),),
        )
        return adapter.agent_impact_context(
            "selected",
            target_path=payload.get("target_path"),
            target_symbol=payload.get("target_symbol"),
            changed_paths=payload.get("changed_paths"),
            mode=payload.get("mode", "impact"),
            max_items=payload.get("max_items", 25),
            include_query_context=payload.get(
                "include_query_context", True
            ),
        )
    raise SystemExit(f"unknown operation: {operation}")


if binding_payload is None:
    result = execute()
else:
    binding = ManifestBinding(
        selected_path=manifest_path_identity(
            binding_payload["selected_path"]
        ),
        resolved_path=manifest_path_identity(
            binding_payload["resolved_path"]
        ),
        sha256=binding_payload["sha256"],
        run_id=binding_payload["run_id"],
    )
    try:
        if manifest_path_identity(manifest) != binding.selected_path:
            raise ManifestBindingError(
                "manifest path does not match the selected binding"
            )
        with use_manifest_binding(binding):
            result = execute()
    except ManifestBindingError:
        result = {
            "available": False,
            "status": "blocked",
            "reason": "manifest_binding_failed",
            "error_code": "manifest_binding_failed",
        }

print(json.dumps(result, sort_keys=True))
"""
    completed = subprocess.run(
        [
            "python3",
            "-B",
            "-c",
            script,
            operation,
            str(manifest_path),
            (
                json.dumps(binding_payload, sort_keys=True)
                if binding_payload is not None
                else ""
            ),
        ],
        cwd=repoground_repo,
        check=False,
        input=json.dumps(payload, sort_keys=True),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        env=_server_child_environment(
            GIT_TERMINAL_PROMPT="0",
            PYTHONDONTWRITEBYTECODE="1",
        ),
    )
    stdout = completed.stdout[:500_000]
    stderr = completed.stderr[:20_000]
    if completed.returncode not in {0, 1} or not stdout.strip():
        return {
            "available": False,
            "status": "unknown",
            "returncode": completed.returncode,
            "stderr": _redact_sensitive_text(stderr)[0],
            "reason": "repoground_access_failed",
        }
    try:
        value = json.loads(stdout)
    except json.JSONDecodeError:
        return {
            "available": False,
            "status": "unknown",
            "returncode": completed.returncode,
            "reason": "repoground_access_invalid_json",
        }
    if not isinstance(value, dict):
        return {
            "available": False,
            "status": "unknown",
            "returncode": completed.returncode,
            "reason": "repoground_access_non_object",
        }
    value.setdefault("available", value.get("status") == "available")
    value["returncode"] = completed.returncode
    return value


def _repoground_agent_query(
    manifest_path: Path,
    query: str,
    *,
    task_profile: str,
    max_context_tokens: int,
    k: int,
    expected_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    return _repoground_core_json(
        "agent_query",
        manifest_path,
        {
            "query": query,
            "task_profile": task_profile,
            "max_context_tokens": max_context_tokens,
            "k": k,
        },
        expected_manifest_sha256=expected_manifest_sha256,
    )


def _repoground_query_existing_index(
    manifest_path: Path,
    query: str,
    *,
    k: int,
    filters: dict[str, Any] | None,
    resolve_evidence: bool,
    project_sources: bool,
    expected_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    return _repoground_core_json(
        "query_existing_index",
        manifest_path,
        {
            "query": query,
            "k": k,
            "filters": filters or {},
            "resolve_evidence": resolve_evidence,
            "project_sources": project_sources,
        },
        expected_manifest_sha256=expected_manifest_sha256,
    )


def _repoground_range_get(
    manifest_path: Path,
    range_ref: dict[str, Any],
    *,
    expected_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    return _repoground_core_json(
        "range_get",
        manifest_path,
        {"range_ref": range_ref},
        expected_manifest_sha256=expected_manifest_sha256,
    )


def _repoground_find_symbol(
    manifest_path: Path,
    *,
    name: str,
    kind: str | None,
    path: str | None,
    k: int,
    expected_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    return _repoground_core_json(
        "find_symbol",
        manifest_path,
        {"name": name, "kind": kind, "path": path, "k": k},
        expected_manifest_sha256=expected_manifest_sha256,
    )


def _repoground_get_callers(
    manifest_path: Path,
    *,
    name: str,
    path: str | None,
    k: int,
    expected_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    return _repoground_core_json(
        "get_callers",
        manifest_path,
        {"name": name, "path": path, "k": k},
        expected_manifest_sha256=expected_manifest_sha256,
    )


def _repoground_get_callees(
    manifest_path: Path,
    *,
    name: str,
    path: str | None,
    k: int,
    expected_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    return _repoground_core_json(
        "get_callees",
        manifest_path,
        {"name": name, "path": path, "k": k},
        expected_manifest_sha256=expected_manifest_sha256,
    )


def _repoground_text_excerpt(value: Any, *, max_chars: int = 1200) -> str | None:
    if not isinstance(value, str):
        return None
    return value[:max_chars]


def _repoground_list_of_dicts(value: Any) -> list[dict[str, Any]]:
    return [
        item
        for item in (value if isinstance(value, list) else [])
        if isinstance(item, dict)
    ]


def _repoground_extract_query_hits(payload: Any) -> tuple[list[dict[str, Any]], str]:
    if isinstance(payload, list):
        return _repoground_list_of_dicts(payload), "bare_results_array"
    if not isinstance(payload, dict):
        return [], "non_object"
    resolved = payload.get("resolved_evidence")
    if isinstance(resolved, dict):
        resolved_hits = resolved.get("hits")
        if isinstance(resolved_hits, list):
            return _repoground_list_of_dicts(resolved_hits), "resolved_evidence.hits"
    direct_results = payload.get("results")
    if isinstance(direct_results, list):
        return _repoground_list_of_dicts(direct_results), "top_level_results"
    query_result = payload.get("query_result")
    if isinstance(query_result, list):
        return _repoground_list_of_dicts(query_result), "query_result_array"
    if isinstance(query_result, dict):
        nested_results = query_result.get("results")
        if isinstance(nested_results, list):
            return _repoground_list_of_dicts(nested_results), "query_result.results"
    return [], "no_results_array"


def _repoground_source_projection_items(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, dict):
        return []
    projection = payload.get("source_citation_projection")
    if not isinstance(projection, dict):
        return []
    return _repoground_list_of_dicts(projection.get("items"))


def _repoground_range_identity_from_hit(hit: dict[str, Any]) -> dict[str, Any] | None:
    for key in ("range_ref", "derived_range_ref", "content_range_ref"):
        value = hit.get(key)
        if isinstance(value, dict):
            return value
    return None


def _repoground_query_snippets(
    payload: Any, *, max_snippets: int = 5
) -> dict[str, Any]:
    snippets: list[dict[str, Any]] = []
    ranges: list[dict[str, Any]] = []
    if isinstance(payload, dict):
        navigation_hits = _repoground_list_of_dicts(payload.get("navigation_hits"))
        if navigation_hits:
            for ordinal, hit in enumerate(navigation_hits[:max_snippets]):
                # Graph callers/callees carry the source-indexed symbol nested.
                # Only elevate its identity if it agrees with the hit path.
                symbol_hit = hit
                nested_key = (
                    "caller_symbol" if payload.get("route") == "callers"
                    else "callee_symbol" if payload.get("route") == "callees"
                    else None
                )
                nested = hit.get(nested_key) if nested_key is not None else None
                if isinstance(nested, dict) and (
                    not hit.get("path") or nested.get("path") == hit["path"]
                ):
                    symbol_hit = nested
                path = hit.get("path") or symbol_hit.get("path")
                first_line = symbol_hit.get("start_line")
                last_line = symbol_hit.get("end_line")
                source_range = (
                    dict(hit["source_range"])
                    if isinstance(hit.get("source_range"), dict)
                    else None
                )
                if source_range is None and isinstance(path, str) and path:
                    source_range = {
                        "file_path": path,
                        "start_line": first_line,
                        "end_line": last_line,
                    }
                elif source_range is not None and "file_path" not in source_range:
                    source_range["file_path"] = path
                snippets.append(
                    {
                        "ordinal": ordinal,
                        "path": path,
                        "chunk_id": symbol_hit.get("id"),
                        "score": None,
                        "text_excerpt": None,
                        "range_ref": None,
                        "source_range": source_range,
                        "line_range": {
                            "start_line": first_line,
                            "end_line": last_line,
                        },
                        "citation_id": None,
                        "citation_status": None,
                        "citation_verified": None,
                        "canonical_authority": {
                            "authority": "python_symbol_index_json",
                            "risk_class": "navigation",
                        },
                        "live_repo_address": None,
                        "live_repo_address_status": None,
                        "symbol": {
                            "kind": symbol_hit.get("kind"),
                            "name": symbol_hit.get("name"),
                            "qualified_name": symbol_hit.get("qualified_name"),
                            "range_ref": symbol_hit.get("range_ref"),
                        },
                    }
                )
                if source_range is not None:
                    ranges.append(source_range)
            return {
                "source_shape": "agent_frontdoor.navigation_hits",
                "hit_count": len(navigation_hits),
                "snippets": snippets,
                "ranges": ranges,
            }

        resolved_ranges = _repoground_list_of_dicts(payload.get("resolved_ranges"))
        if resolved_ranges:
            for ordinal, hit in enumerate(resolved_ranges):
                if len(snippets) >= max_snippets:
                    break
                text = _repoground_text_excerpt(hit.get("text_excerpt"))
                if not text:
                    continue
                path = hit.get("source_path") or hit.get("path")
                source_line_range = (
                    hit.get("source_line_range")
                    if isinstance(hit.get("source_line_range"), dict)
                    else None
                )
                source_range = dict(source_line_range) if source_line_range else None
                if source_range is not None and isinstance(path, str) and path:
                    source_range.setdefault("file_path", path)
                range_ref = (
                    hit.get("range_ref")
                    if isinstance(hit.get("range_ref"), dict)
                    else None
                )
                snippets.append(
                    {
                        "ordinal": ordinal,
                        "path": path,
                        "chunk_id": range_ref.get("ref")
                        if isinstance(range_ref, dict)
                        else None,
                        "score": None,
                        "text_excerpt": text,
                        "range_ref": range_ref,
                        "source_range": source_range,
                        "line_range": source_line_range,
                        "citation_id": hit.get("citation_id"),
                        "citation_status": "resolved"
                        if hit.get("citation_id")
                        else None,
                        "citation_verified": None,
                        "canonical_authority": {
                            "authority": "canonical_md",
                            "risk_class": "evidence",
                        },
                        "live_repo_address": None,
                        "live_repo_address_status": None,
                    }
                )
                if source_range is not None:
                    ranges.append(source_range)
                elif range_ref is not None:
                    ranges.append(range_ref)
            return {
                "source_shape": "agent_frontdoor.resolved_ranges",
                "hit_count": len(snippets),
                "snippets": snippets,
                "ranges": ranges,
            }

    projection_items = _repoground_source_projection_items(payload)
    if projection_items:
        for item in projection_items:
            if len(snippets) >= max_snippets:
                break
            text = _repoground_text_excerpt(item.get("text_excerpt"))
            if text == "":
                continue
            source_range = (
                item.get("source_range")
                if isinstance(item.get("source_range"), dict)
                else None
            )
            snippet = {
                "ordinal": item.get("ordinal", len(snippets)),
                "path": item.get("path"),
                "chunk_id": item.get("chunk_id"),
                "text_excerpt": text,
                "range_status": item.get("range_status"),
                "citation_status": item.get("citation_status"),
                "citation_id": item.get("citation_id"),
                "citation_range": item.get("citation_range")
                if isinstance(item.get("citation_range"), dict)
                else None,
                "canonical_authority": item.get("canonical_authority")
                if isinstance(item.get("canonical_authority"), dict)
                else None,
                "live_repo_address": item.get("live_repo_address")
                if isinstance(item.get("live_repo_address"), dict)
                else None,
                "live_repo_address_status": item.get("live_repo_address_status"),
                "source_range": source_range,
            }
            snippets.append(snippet)
            if source_range is not None:
                ranges.append(source_range)
        return {
            "source_shape": "source_citation_projection.items",
            "hit_count": len(projection_items),
            "snippets": snippets,
            "ranges": ranges,
        }

    hits, shape = _repoground_extract_query_hits(payload)
    for ordinal, hit in enumerate(hits):
        if len(snippets) >= max_snippets:
            break
        range_ref = _repoground_range_identity_from_hit(hit)
        source_range = (
            hit.get("source_range")
            if isinstance(hit.get("source_range"), dict)
            else None
        )
        canonical_authority = (
            hit.get("canonical_authority")
            if isinstance(hit.get("canonical_authority"), dict)
            else None
        )
        live_repo_address = (
            hit.get("live_repo_address")
            if isinstance(hit.get("live_repo_address"), dict)
            else None
        )
        text = _repoground_text_excerpt(
            hit.get("text_excerpt")
            if isinstance(hit.get("text_excerpt"), str)
            else hit.get("text")
            if isinstance(hit.get("text"), str)
            else hit.get("content")
            if isinstance(hit.get("content"), str)
            else hit.get("snippet")
        )
        if text == "":
            continue
        snippet = {
            "ordinal": ordinal,
            "path": hit.get("source_path") or hit.get("path"),
            "chunk_id": hit.get("chunk_id"),
            "score": hit.get("score"),
            "text_excerpt": text,
            "range_ref": range_ref,
            "source_range": source_range,
            "line_range": hit.get("line_range")
            if isinstance(hit.get("line_range"), dict)
            else None,
            "citation_id": hit.get("citation_id"),
            "citation_status": hit.get("citation_status"),
            "citation_verified": hit.get("citation_verified"),
            "canonical_authority": canonical_authority,
            "live_repo_address": live_repo_address,
            "live_repo_address_status": hit.get("live_repo_address_status"),
        }
        snippets.append(snippet)
        if source_range is not None:
            ranges.append(source_range)
        elif range_ref is not None:
            ranges.append(range_ref)
    return {
        "source_shape": shape,
        "hit_count": len(hits),
        "snippets": snippets,
        "ranges": ranges,
    }


def _repoground_apply_local_context_budget(
    snippet_view: dict[str, Any], *, max_context_tokens: int
) -> dict[str, Any]:
    char_budget = max_context_tokens * 4
    bounded_snippets: list[dict[str, Any]] = []
    bounded_ranges: list[dict[str, Any]] = []
    used = 0
    truncated = False
    source_snippets = _repoground_list_of_dicts(snippet_view.get("snippets"))
    for snippet in source_snippets:
        bounded = dict(snippet)
        text = bounded.get("text_excerpt")
        if isinstance(text, str):
            if not text:
                truncated = True
                continue
            remaining = char_budget - used
            if remaining <= 0:
                truncated = True
                break
            clipped = text[:remaining]
            if len(clipped) < len(text):
                bounded["text_truncated"] = True
                truncated = True
            bounded["text_excerpt"] = clipped
            used += len(clipped)
        bounded_snippets.append(bounded)
        range_value = (
            bounded.get("source_range")
            if isinstance(bounded.get("source_range"), dict)
            else bounded.get("range_ref")
            if isinstance(bounded.get("range_ref"), dict)
            else None
        )
        if isinstance(range_value, dict):
            bounded_ranges.append(range_value)
    if len(bounded_snippets) < len(source_snippets):
        truncated = True
    return {
        **snippet_view,
        "hit_count": len(bounded_snippets),
        "snippets": bounded_snippets,
        "ranges": bounded_ranges,
        "approx_context_chars_used": used,
        "truncated": truncated,
    }


def _repoground_emitted_evidence_budget(
    budget: dict[str, Any],
    snippet_view: dict[str, Any],
    structured_evidence: Any,
) -> dict[str, Any]:
    """Bind public query-budget telemetry to evidence emitted by this wrapper.

    RepoGround may consider or pre-budget more candidates than max_snippets
    ultimately exposes. Keep any differing upstream totals explicitly as
    pre-projection telemetry, while the public context_*_used fields describe
    only the evidence that is actually returned to the caller.
    """
    emitted_bytes = 0
    emitted_characters = 0
    for snippet in _repoground_list_of_dicts(snippet_view.get("snippets")):
        text = snippet.get("text_excerpt")
        if isinstance(text, str):
            emitted_bytes += len(text.encode("utf-8"))
            emitted_characters += len(text)

    language_structure = (
        structured_evidence.get("language_structure")
        if isinstance(structured_evidence, dict)
        else None
    )
    if isinstance(language_structure, dict) and "evidence" in language_structure:
        canonical_evidence = json.dumps(
            language_structure["evidence"],
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        emitted_bytes += len(canonical_evidence.encode("utf-8"))
        emitted_characters += len(canonical_evidence)

    bounded = dict(budget)
    previous_bytes = bounded.get("context_bytes_used")
    previous_characters = bounded.get("context_unicode_characters_used")
    previous_characters_field = "context_unicode_characters_used"
    if previous_characters is None:
        previous_characters = bounded.get("approx_context_chars_used")
        previous_characters_field = "approx_context_chars_used"
    if (
        isinstance(previous_bytes, int)
        and not isinstance(previous_bytes, bool)
        and previous_bytes != emitted_bytes
    ):
        bounded["pre_projection_context_bytes_used"] = previous_bytes
    if (
        isinstance(previous_characters, int)
        and not isinstance(previous_characters, bool)
        and previous_characters != emitted_characters
    ):
        pre_projection_key = (
            "pre_projection_context_unicode_characters_used"
            if previous_characters_field == "context_unicode_characters_used"
            else "pre_projection_approx_context_chars_used"
        )
        bounded[pre_projection_key] = previous_characters
    bounded["context_bytes_used"] = emitted_bytes
    bounded["context_unicode_characters_used"] = emitted_characters
    bounded["approx_context_chars_used"] = emitted_characters
    bounded["accounting"] = (
        "sum(UTF-8 bytes of emitted canonical_md text_excerpt values) + canonical "
        "JSON UTF-8 bytes of emitted language_structure.evidence; address and "
        "envelope metadata are outside the evidence payload budget"
    )
    return bounded


def _repoground_context_evidence_status(
    query: str | None,
    query_context: dict[str, Any],
    snippets: list[dict[str, Any]],
    ranges: list[dict[str, Any]],
) -> tuple[str, str | None]:
    if not query:
        return "skipped", "query_not_provided"
    if not query_context.get("available", False):
        reason = (
            query_context.get("reason")
            or query_context.get("status")
            or "query_unavailable"
        )
        return "unavailable", str(reason)
    structured_evidence = query_context.get("structured_evidence")
    if isinstance(structured_evidence, dict) and structured_evidence:
        return "available", None
    citation_count = sum(
        1
        for snippet in snippets
        if isinstance(snippet.get("citation_id"), str) and snippet.get("citation_id")
    )
    if snippets and (ranges or citation_count):
        return "available", None
    return "degraded", "resolved_evidence_missing_snippets_ranges_or_citations"


def _repoground_context_citation_ids(snippets: list[dict[str, Any]]) -> list[str]:
    ids = []
    for snippet in snippets:
        citation_id = snippet.get("citation_id")
        if isinstance(citation_id, str) and citation_id and citation_id not in ids:
            ids.append(citation_id)
    return ids


_REPOGROUND_EXACT_AGENT_FRESHNESS = ("fresh", "fresh_exact")


def _repoground_normalize_expected_commits(
    expected_commits: str | tuple[str, ...] | None,
) -> tuple[str, ...]:
    if expected_commits is None or expected_commits == ():
        return ()
    raw = (expected_commits,) if isinstance(expected_commits, str) else expected_commits
    if not isinstance(raw, tuple):
        raise ValueError("expected RepoGround commits must be a tuple or Git object id")
    normalized: list[str] = []
    for commit in raw:
        if (
            not isinstance(commit, str)
            or re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit) is None
        ):
            raise ValueError(
                "expected RepoGround commits must be lowercase Git object ids"
            )
        if commit not in normalized:
            normalized.append(commit)
    return tuple(normalized)


def _repoground_agent_freshness_admission_error(
    repo: str,
    stem: str | None,
    freshness: dict[str, Any],
    *,
    expected_commits: str | tuple[str, ...] | None = None,
) -> dict[str, Any] | None:
    freshness_status = str(freshness.get("freshness_status") or "unknown")
    freshness_identity = str(freshness.get("freshness") or "unknown")
    bundle = freshness.get("bundle")
    bundle_commit = bundle.get("git_commit") if isinstance(bundle, dict) else None
    bundle_dirty = bundle.get("git_dirty") if isinstance(bundle, dict) else None
    expected = _repoground_normalize_expected_commits(expected_commits)
    if expected:
        if bundle_commit in expected and bundle_dirty is False:
            return None
    elif (
        freshness_status == _REPOGROUND_EXACT_AGENT_FRESHNESS[0]
        and freshness_identity == _REPOGROUND_EXACT_AGENT_FRESHNESS[1]
        and bundle_dirty is False
    ):
        return None

    if freshness_status == "stale":
        reason = "stale_context_refused"
    elif freshness_status == "dirty_overlay":
        reason = "dirty_context_refused"
    elif freshness_status == "publication_unavailable":
        reason = "publication_unavailable"
    else:
        reason = "freshness_unverified"

    return {
        "kind": "grabowski.repoground_selection",
        "schema_version": 2,
        "repo": repo,
        "stem": stem,
        "available": False,
        "freshness": freshness,
        "reason": reason,
        "freshness_status": freshness_status,
        "freshness_identity": freshness_identity,
        "freshness_reason": freshness.get("reason"),
        "expected_commits": list(expected),
        "bundle_commit": bundle_commit,
        "route": "live_fallback",
        "targeted_build_recommended": False,
        "live_fallback_allowed": True,
        "mutation_boundary": {
            "writes": [],
            "read_paths_do_not_refresh": True,
        },
    }


def _repoground_selected_manifest_for_repo(
    repo: str,
    stem: str | None | _RepoGroundPinnedPublication,
    *,
    expected_commits: str | tuple[str, ...] | None = None,
) -> tuple[dict[str, Any], str | None, Path | None, dict[str, Any] | None]:
    expected = _repoground_normalize_expected_commits(expected_commits)
    if isinstance(stem, _RepoGroundPinnedPublication):
        pinned = stem
        pinned_expected = _repoground_normalize_expected_commits(
            pinned.expected_commits
        )
        if expected and pinned_expected and set(expected) != set(pinned_expected):
            raise ValueError("conflicting RepoGround expected commit bindings")
        expected = expected or pinned_expected
    else:
        resolution = _repoground_catalog_resolution(repo, stem)
        selected = resolution.get("selected")
        if (
            not resolution.get("available")
            or not isinstance(selected, list)
            or len(selected) != 1
        ):
            error_reason = str(resolution.get("reason") or "no_bundle_available")
            bundle_repo: str | None = None
            if stem:
                inspection = repoground_catalog.inspect_stem(
                    REPOGROUND_PUBLICATION_ROOT, MERGES_ROOT, stem
                )
                inspected = inspection.get("record")
                if isinstance(inspected, dict):
                    candidate_repo = inspected.get("repo")
                    candidate_repo_id = inspected.get("repo_id")
                    repo_identity = (
                        repo.replace("/", "__", 1) if "/" in repo else repo
                    )
                    qualified = "__" in repo_identity
                    matches = (
                        candidate_repo_id == repo_identity
                        if qualified
                        else candidate_repo == repo_identity
                    )
                    if not matches:
                        error_reason = "bundle_repo_mismatch"
                        bundle_repo = (
                            str(candidate_repo_id)
                            if qualified and isinstance(candidate_repo_id, str)
                            else str(candidate_repo)
                            if isinstance(candidate_repo, str)
                            else None
                        )
            elif error_reason == "publication_unavailable":
                error_reason = "no_bundle_available"
            freshness = {
                "kind": "grabowski.repoground_freshness_check",
                "schema_version": 3,
                "repo": repo,
                "stem": stem,
                "freshness": "unknown",
                "freshness_status": "publication_unavailable",
                "reason": error_reason,
                "rejected_candidates": resolution.get("rejected", []),
                "ambiguous_candidates": resolution.get("ambiguous_candidates", []),
            }
            return (
                freshness,
                stem,
                None,
                {
                    "kind": "grabowski.repoground_selection",
                    "schema_version": 2,
                    "repo": repo,
                    "stem": stem,
                    "available": False,
                    "freshness": freshness,
                    "reason": error_reason,
                    "bundle_repo": bundle_repo,
                    "rejected_candidates": resolution.get("rejected", []),
                    "ambiguous_candidates": resolution.get(
                        "ambiguous_candidates", []
                    ),
                },
            )
        try:
            pinned = _repoground_pin_publication_record(selected[0])
        except ValueError:
            freshness = {
                "kind": "grabowski.repoground_freshness_check",
                "schema_version": 3,
                "repo": repo,
                "stem": stem,
                "freshness": "unknown",
                "freshness_status": "publication_unavailable",
                "reason": "catalog_selection_invalid",
            }
            return (
                freshness,
                stem,
                None,
                {
                    "kind": "grabowski.repoground_selection",
                    "schema_version": 2,
                    "repo": repo,
                    "stem": stem,
                    "available": False,
                    "freshness": freshness,
                    "reason": "catalog_selection_invalid",
                },
            )

    try:
        status = _repoground_manifest_summary(pinned.manifest_path)
    except (OSError, PermissionError, ValueError):
        status = None
    observed_sha = status.get("manifest_sha256") if isinstance(status, dict) else None
    observed_stem = status.get("stem") if isinstance(status, dict) else None
    observed_run_id = (
        status.get("publication_run_id") if isinstance(status, dict) else None
    )
    if (
        not isinstance(status, dict)
        or observed_sha != pinned.manifest_sha256
        or observed_stem != pinned.stem
        or observed_run_id != pinned.publication_run_id
    ):
        freshness = {
            "kind": "grabowski.repoground_freshness_check",
            "schema_version": 3,
            "repo": repo,
            "stem": pinned.stem,
            "freshness": "unknown",
            "freshness_status": "publication_unavailable",
            "reason": "catalog_selection_changed",
        }
        return (
            freshness,
            pinned.stem,
            None,
            {
                "kind": "grabowski.repoground_selection",
                "schema_version": 2,
                "repo": repo,
                "stem": pinned.stem,
                "available": False,
                "freshness": freshness,
                "reason": "catalog_selection_changed",
                "expected_manifest_sha256": pinned.manifest_sha256,
                "observed_manifest_sha256": observed_sha,
            },
        )
    freshness = _repoground_freshness_from_status(repo, status)
    admission_error = _repoground_agent_freshness_admission_error(
        repo,
        pinned.stem,
        freshness,
        expected_commits=expected,
    )
    if admission_error is not None:
        return freshness, pinned.stem, None, admission_error
    return freshness, pinned.stem, pinned.manifest_path, None


@mcp.tool(name="repoground_preflight", annotations=READ_ANNOTATIONS)
def repoground_preflight(
    repo: str,
    task_profile: str = "basic_repo_question",
    stem: str | None = None,
) -> dict[str, Any]:
    """Return bounded RepoGround preflight for an agent task profile."""
    _require_capability("bundle_registry")
    repo = _repoground_validate_repo(repo) or ""
    task_profile = _repoground_validate_task_profile(task_profile)
    freshness, selected_stem, manifest_path, selection_error = (
        _repoground_selected_manifest_for_repo(repo, stem)
    )
    if selection_error is not None:
        return {
            "kind": "grabowski.repoground_preflight",
            "schema_version": 1,
            "repo": repo,
            "task_profile": task_profile,
            "stem": selected_stem,
            "available": False,
            "freshness": freshness,
            "reason": selection_error.get("reason"),
            "bundle_repo": selection_error.get("bundle_repo"),
            "does_not_establish": [
                "actual_agent_reading",
                "answer_correct",
                "repo_understood",
                "claims_true",
                "runtime_correctness",
            ],
        }
    assert isinstance(manifest_path, Path)
    assert isinstance(selected_stem, str)
    expected_manifest_sha256 = _repoground_expected_manifest_sha256(freshness)
    preflight = _repoground_agent_preflight(
        task_profile,
        manifest_path,
        expected_manifest_sha256=expected_manifest_sha256,
    )
    preflight_status = (
        preflight.get("status")
        if isinstance(preflight.get("status"), str)
        else "unknown"
    )
    return {
        "kind": "grabowski.repoground_preflight",
        "schema_version": 1,
        "repo": repo,
        "task_profile": task_profile,
        "stem": selected_stem,
        "available": preflight.get("available", False),
        "status": preflight_status,
        "freshness": freshness,
        "preflight": {
            "available": preflight.get("available", False),
            "status": preflight_status,
            "required_reading": preflight.get("required_reading"),
            "answer_compliance_template": preflight.get("answer_compliance_template"),
            "does_not_establish": preflight.get("does_not_establish"),
            "error_reason": preflight.get("reason"),
        },
        "does_not_establish": [
            "actual_agent_reading",
            "answer_correct",
            "repo_understood",
            "claims_true",
            "test_sufficiency",
            "review_complete",
            "runtime_correctness",
        ],
    }


@mcp.tool(name="repoground_query", annotations=READ_ANNOTATIONS)
def repoground_query(
    repo: str,
    query: str,
    task_profile: str = "basic_repo_question",
    stem: str | None = None,
    k: int = 5,
    filters: dict[str, Any] | None = None,
    max_snippets: int = 5,
    max_context_tokens: int = 2000,
) -> dict[str, Any]:
    """Run the bounded RepoGround agent frontdoor without refreshing bundles."""
    _require_capability("bundle_registry")
    repo = _repoground_validate_repo(repo) or ""
    task_profile = _repoground_validate_task_profile(task_profile)
    if not isinstance(query, str) or not query.strip() or len(query) > 500:
        raise ValueError("query must be a non-empty string up to 500 characters")
    if not isinstance(k, int) or isinstance(k, bool) or not 1 <= k <= 100:
        raise ValueError("k must be an integer between 1 and 100")
    if filters is not None and not isinstance(filters, dict):
        raise ValueError("filters must be an object when provided")
    if (
        not isinstance(max_snippets, int)
        or isinstance(max_snippets, bool)
        or not 1 <= max_snippets <= 20
    ):
        raise ValueError("max_snippets must be an integer between 1 and 20")
    max_context_tokens = _repoground_validate_context_tokens(max_context_tokens)

    freshness, selected_stem, manifest_path, selection_error = (
        _repoground_selected_manifest_for_repo(repo, stem)
    )
    if selection_error is not None:
        return {
            "kind": "grabowski.repoground_query",
            "schema_version": 2,
            "repo": repo,
            "task_profile": task_profile,
            "stem": selected_stem,
            "query": query,
            "k": k,
            "max_context_tokens": max_context_tokens,
            "available": False,
            "status": "unavailable",
            "freshness": freshness,
            "reason": selection_error.get("reason"),
            "bundle_repo": selection_error.get("bundle_repo"),
            "route": "unavailable",
            "strategy": "none",
            "intent": None,
            "retrieval": None,
            "budget": {
                "max_context_tokens": max_context_tokens,
                "approx_context_chars_used": 0,
                "truncated": False,
            },
            "query_shape": "unavailable",
            "normalized_query_shape": "unavailable",
            "hit_count": 0,
            "result_count": 0,
            "snippets": [],
            "ranges": [],
            "raw_results_included": False,
            "does_not_establish": [
                "actual_agent_reading",
                "answer_correct",
                "repo_understood",
                "claims_true",
                "runtime_correctness",
            ],
        }
    assert isinstance(manifest_path, Path)
    assert isinstance(selected_stem, str)
    expected_manifest_sha256 = _repoground_expected_manifest_sha256(freshness)

    if filters:
        repoground_result = _repoground_query_existing_index(
            manifest_path,
            query,
            k=k,
            filters=filters,
            resolve_evidence=True,
            project_sources=True,
            expected_manifest_sha256=expected_manifest_sha256,
        )
        filtered_available = repoground_result.get("status") == "available"
        route = str(repoground_result.get("route") or "filtered_text_retrieval")
        intent = (
            repoground_result.get("intent")
            if isinstance(repoground_result.get("intent"), dict)
            else {"kind": route}
        )
        observed_retrieval = repoground_result.get("retrieval")
        if isinstance(observed_retrieval, dict):
            retrieval = dict(observed_retrieval)
            retrieval.setdefault("raw_query", query)
            retrieval.setdefault("fts_query", None)
            retrieval.setdefault("match_count", None)
            retrieval.setdefault(
                "strategy", "exact_and_filtered" if filtered_available else "none"
            )
        else:
            retrieval = {
                "raw_query": query,
                "fts_query": None,
                "strategy": "exact_and_filtered" if filtered_available else "none",
                "match_count": None,
            }
        budget = (
            repoground_result.get("budget")
            if isinstance(repoground_result.get("budget"), dict)
            else {
                "max_context_tokens": max_context_tokens,
                "approx_context_chars_used": 0,
                "truncated": False,
            }
        )
    else:
        repoground_result = _repoground_agent_query(
            manifest_path,
            query,
            task_profile=task_profile,
            max_context_tokens=max_context_tokens,
            k=k,
            expected_manifest_sha256=expected_manifest_sha256,
        )
        route = str(repoground_result.get("route") or "text_retrieval")
        intent = (
            repoground_result.get("intent")
            if isinstance(repoground_result.get("intent"), dict)
            else {"kind": route}
        )
        retrieval = (
            repoground_result.get("retrieval")
            if isinstance(repoground_result.get("retrieval"), dict)
            else {
                "raw_query": query,
                "fts_query": None,
                "strategy": "none",
                "match_count": 0,
            }
        )
        budget = (
            repoground_result.get("budget")
            if isinstance(repoground_result.get("budget"), dict)
            else {
                "max_context_tokens": max_context_tokens,
                "approx_context_chars_used": None,
                "truncated": None,
            }
        )

    snippets = _repoground_query_snippets(
        repoground_result, max_snippets=max_snippets
    )
    legacy_fallback_used = repoground_result.get("legacy_fallback_used") is True
    local_budget_used = bool(filters) or legacy_fallback_used
    if local_budget_used:
        snippets = _repoground_apply_local_context_budget(
            snippets, max_context_tokens=max_context_tokens
        )
        budget = {
            "max_context_tokens": max_context_tokens,
            "approx_context_chars_used": snippets["approx_context_chars_used"],
            "truncated": snippets["truncated"],
        }
    budget = _repoground_emitted_evidence_budget(
        budget,
        snippets,
        repoground_result.get("structured_evidence"),
    )
    query_result = (
        repoground_result.get("query_result")
        if isinstance(repoground_result, dict)
        else None
    )
    result_count = retrieval.get("match_count")
    if not isinstance(result_count, int):
        result_count = None
        if isinstance(query_result, dict):
            if isinstance(query_result.get("count"), int):
                result_count = query_result.get("count")
            elif isinstance(query_result.get("results"), list):
                result_count = len(query_result["results"])
    if result_count is None:
        result_count = snippets["hit_count"]
    availability = repoground_result.get("availability")
    available = repoground_result.get("status") == "available" and (
        not isinstance(availability, dict)
        or availability.get("status") == "available"
    )
    strategy = str(retrieval.get("strategy") or "none")
    result = {
        "kind": "grabowski.repoground_query",
        "schema_version": 2,
        "repo": repo,
        "task_profile": task_profile,
        "stem": selected_stem,
        "query": query,
        "k": k,
        "max_context_tokens": max_context_tokens,
        "filters": filters or {},
        "available": available,
        "status": repoground_result.get("status", "unknown"),
        "freshness": freshness,
        "route": route,
        "strategy": strategy,
        "intent": intent,
        "retrieval": retrieval,
        "budget": budget,
        "availability": availability,
        "legacy_fallback_used": legacy_fallback_used,
        "local_budget_used": local_budget_used,
        "query_shape": snippets["source_shape"],
        "normalized_query_shape": snippets["source_shape"],
        "hit_count": snippets["hit_count"],
        "result_count": result_count,
        "snippets": snippets["snippets"],
        "ranges": snippets["ranges"],
        "repoground_status": {
            "kind": repoground_result.get("kind"),
            "status": repoground_result.get("status"),
            "error_code": repoground_result.get("error_code"),
            "reason": repoground_result.get("reason"),
            "returncode": repoground_result.get("returncode"),
        },
        "mutation_boundary": repoground_result.get("mutation_boundary")
        or {"writes": [], "read_paths_do_not_refresh": True},
        "evidence_resolution_used": repoground_result.get(
            "evidence_resolution_used"
        ),
        "raw_results_included": False,
        "does_not_establish": [
            "actual_agent_reading",
            "answer_correct",
            "repo_understood",
            "claims_true",
            "test_sufficiency",
            "review_complete",
            "runtime_correctness",
        ],
    }
    if "structured_evidence" in repoground_result:
        result["structured_evidence"] = repoground_result["structured_evidence"]
    return result


@mcp.tool(name="repoground_query_existing_index", annotations=READ_ANNOTATIONS)
def repoground_query_existing_index(
    repo: str,
    query: str,
    k: int = 5,
    stem: str | None = None,
    filters: dict[str, Any] | None = None,
    resolve_evidence: bool = True,
    project_sources: bool = True,
) -> dict[str, Any]:
    """Query a prebuilt RepoGround index without refreshing the bundle."""
    _require_capability("bundle_registry")
    repo = _repoground_validate_repo(repo) or ""
    if not isinstance(query, str) or not query.strip() or len(query) > 500:
        raise ValueError("query must be a non-empty string up to 500 characters")
    if not isinstance(k, int) or isinstance(k, bool) or not 1 <= k <= 100:
        raise ValueError("k must be an integer between 1 and 100")
    if filters is not None and not isinstance(filters, dict):
        raise ValueError("filters must be an object when provided")
    if not isinstance(resolve_evidence, bool):
        raise ValueError("resolve_evidence must be a boolean")
    if not isinstance(project_sources, bool):
        raise ValueError("project_sources must be a boolean")

    freshness, selected_stem, manifest_path, selection_error = (
        _repoground_selected_manifest_for_repo(repo, stem)
    )
    if selection_error is not None:
        return {
            "kind": "grabowski.repoground_query_existing_index",
            "schema_version": 1,
            "repo": repo,
            "stem": selected_stem,
            "query": query,
            "k": k,
            "available": False,
            "freshness": freshness,
            "reason": selection_error.get("reason"),
            "bundle_repo": selection_error.get("bundle_repo"),
            "query_shape": "unavailable",
            "normalized_query_shape": "unavailable",
            "hit_count": 0,
            "snippets": [],
            "ranges": [],
            "raw_results_included": False,
            "resolve_evidence": resolve_evidence,
            "project_sources": project_sources,
            "does_not_establish": [
                "actual_agent_reading",
                "answer_correct",
                "repo_understood",
                "claims_true",
                "runtime_correctness",
            ],
        }
    assert isinstance(manifest_path, Path)
    assert isinstance(selected_stem, str)
    expected_manifest_sha256 = _repoground_expected_manifest_sha256(freshness)
    repoground_result = _repoground_query_existing_index(
        manifest_path,
        query,
        k=k,
        filters=filters or {},
        resolve_evidence=resolve_evidence,
        project_sources=project_sources,
        expected_manifest_sha256=expected_manifest_sha256,
    )
    snippets = _repoground_query_snippets(repoground_result, max_snippets=k)
    query_result = (
        repoground_result.get("query_result")
        if isinstance(repoground_result, dict)
        else None
    )
    result_count = None
    if isinstance(query_result, dict):
        if isinstance(query_result.get("count"), int):
            result_count = query_result.get("count")
        elif isinstance(query_result.get("results"), list):
            result_count = len(query_result["results"])
    available = repoground_result.get("status") == "available"
    return {
        "kind": "grabowski.repoground_query_existing_index",
        "schema_version": 1,
        "repo": repo,
        "stem": selected_stem,
        "query": query,
        "k": k,
        "filters": filters or {},
        "available": available,
        "status": repoground_result.get("status", "unknown"),
        "freshness": freshness,
        "query_shape": snippets["source_shape"],
        "normalized_query_shape": snippets["source_shape"],
        "hit_count": snippets["hit_count"],
        "result_count": result_count,
        "snippets": snippets["snippets"],
        "ranges": snippets["ranges"],
        "repoground_status": {
            "kind": repoground_result.get("kind"),
            "status": repoground_result.get("status"),
            "error_code": repoground_result.get("error_code"),
            "reason": repoground_result.get("reason"),
            "returncode": repoground_result.get("returncode"),
        },
        "mutation_boundary": repoground_result.get("mutation_boundary")
        or {"writes": [], "read_paths_do_not_refresh": True},
        "evidence_resolution_used": repoground_result.get("evidence_resolution_used"),
        "raw_results_included": False,
        "resolve_evidence": resolve_evidence,
        "project_sources": project_sources,
        "does_not_establish": [
            "actual_agent_reading",
            "answer_correct",
            "repo_understood",
            "claims_true",
            "test_sufficiency",
            "review_complete",
            "runtime_correctness",
        ],
    }


@mcp.tool(name="repoground_range_get", annotations=READ_ANNOTATIONS)
def repoground_range_get(
    repo: str,
    range_ref: dict[str, Any],
    stem: str | None = None,
) -> dict[str, Any]:
    """Resolve one bounded RepoGround range reference without live workspace reads."""
    _require_capability("bundle_registry")
    repo = _repoground_validate_repo(repo) or ""
    if not isinstance(range_ref, dict):
        raise ValueError("range_ref must be an object")
    freshness, selected_stem, manifest_path, selection_error = (
        _repoground_selected_manifest_for_repo(repo, stem)
    )
    if selection_error is not None:
        return {
            "kind": "grabowski.repoground_range_get",
            "schema_version": 1,
            "repo": repo,
            "stem": selected_stem,
            "available": False,
            "freshness": freshness,
            "reason": selection_error.get("reason"),
            "bundle_repo": selection_error.get("bundle_repo"),
            "range_ref": range_ref,
            "range": None,
            "does_not_establish": [
                "answer_correct",
                "repo_understood",
                "claims_true",
                "runtime_correctness",
            ],
        }
    assert isinstance(manifest_path, Path)
    assert isinstance(selected_stem, str)
    expected_manifest_sha256 = _repoground_expected_manifest_sha256(freshness)
    repoground_result = _repoground_range_get(
        manifest_path,
        range_ref,
        expected_manifest_sha256=expected_manifest_sha256,
    )
    range_value = (
        repoground_result.get("range") if isinstance(repoground_result, dict) else None
    )
    if (
        isinstance(range_value, dict)
        and isinstance(range_value.get("text"), str)
        and len(range_value["text"]) > 4000
    ):
        range_value = dict(range_value)
        range_value["text"] = range_value["text"][:4000]
        range_value["text_truncated"] = True
    return {
        "kind": "grabowski.repoground_range_get",
        "schema_version": 1,
        "repo": repo,
        "stem": selected_stem,
        "available": repoground_result.get("status") == "available",
        "status": repoground_result.get("status", "unknown"),
        "freshness": freshness,
        "range_ref": range_ref,
        "range": range_value,
        "repoground_status": {
            "kind": repoground_result.get("kind"),
            "status": repoground_result.get("status"),
            "error_code": repoground_result.get("error_code"),
            "reason": repoground_result.get("reason"),
            "returncode": repoground_result.get("returncode"),
        },
        "mutation_boundary": repoground_result.get("mutation_boundary")
        or {"writes": [], "read_paths_do_not_refresh": True},
        "does_not_establish": [
            "answer_correct",
            "repo_understood",
            "claims_true",
            "test_sufficiency",
            "review_complete",
            "runtime_correctness",
        ],
    }


_OPERATIONAL_RUNBOOK_CONTRACT = "operational-runbook.v1"
_OPERATIONAL_RUNBOOK_STATUSES = {"active", "deprecated", "superseded", "draft"}
_OPERATIONAL_GUIDANCE_NON_CLAIMS = [
    "current_state",
    "root_cause",
    "mutation_permission",
    "retry_permission",
    "task_completion",
    "routing_authority",
    "policy_authority",
    "recovery_authority",
    "merge_readiness",
    "deployment_authority",
]
_OPERATIONAL_RUNBOOK_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,159}$")
_OPERATIONAL_RUNBOOK_TOKEN_RE = re.compile(r"^[a-z0-9*][a-z0-9._:*+-]{0,95}$")


def _operational_guidance_string_list(
    value: Any,
    *,
    label: str,
    max_items: int = 32,
    max_length: int = 160,
    tokenized: bool = False,
    allow_empty: bool = False,
    schema_strict: bool = False,
) -> list[str]:
    if not isinstance(value, list):
        raise ValueError(f"{label} must be a list")
    if len(value) > max_items:
        raise ValueError(f"{label} must contain at most {max_items} entries")
    result: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ValueError(f"{label} entries must be strings")
        if schema_strict and len(item) > max_length:
            raise ValueError(f"{label} entries must be non-empty and bounded")
        normalized = item.strip()
        if tokenized and not schema_strict:
            normalized = normalized.lower()
        if not normalized or (not schema_strict and len(normalized) > max_length):
            raise ValueError(f"{label} entries must be non-empty and bounded")
        if any(ord(ch) < 32 for ch in normalized):
            raise ValueError(f"{label} entries must not contain control characters")
        if tokenized and (
            (schema_strict and normalized != item)
            or _OPERATIONAL_RUNBOOK_TOKEN_RE.fullmatch(normalized) is None
        ):
            raise ValueError(f"{label} entries must use normalized operational tokens")
        if normalized in result:
            if schema_strict:
                raise ValueError(f"{label} must not contain duplicate entries")
            continue
        result.append(normalized)
    if not result and not allow_empty:
        raise ValueError(f"{label} must not be empty")
    return result


def _operational_guidance_path(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("guidance path must be a string")
    path = value.strip()
    if not path or len(path) > 300 or path.startswith("/") or "\\" in path:
        raise ValueError("guidance path must be a bounded repository-relative POSIX path")
    parts = path.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError("guidance path must not contain empty, dot, or parent segments")
    if not path.endswith(".md") or "runbooks" not in parts:
        raise ValueError("guidance path must identify a Markdown file under a runbooks directory")
    return path


_OPERATIONAL_RUNBOOK_YAML_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,96}$")
_OPERATIONAL_RUNBOOK_YAML_MAX_NODES = 512
_OPERATIONAL_RUNBOOK_YAML_MAX_DEPTH = 8
_OPERATIONAL_GUIDANCE_MAX_RESULTS_PER_REPO = 8
_OPERATIONAL_GUIDANCE_MAX_TOTAL_CANDIDATES = 24


def _operational_guidance_yaml_split(value: str, delimiter: str) -> list[str]:
    parts: list[str] = []
    start = 0
    quote: str | None = None
    escaped = False
    depth = 0
    for index, ch in enumerate(value):
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in {"'", '"'}:
            quote = ch
            continue
        if ch in "[{":
            depth += 1
            continue
        if ch in "]}":
            depth -= 1
            if depth < 0:
                raise ValueError("operational runbook frontmatter has unbalanced inline syntax")
            continue
        if ch == delimiter and depth == 0:
            parts.append(value[start:index].strip())
            start = index + 1
    if quote is not None or depth != 0:
        raise ValueError("operational runbook frontmatter has unterminated inline syntax")
    parts.append(value[start:].strip())
    return parts


def _operational_guidance_yaml_mapping_pair(value: str) -> tuple[str, str] | None:
    quote: str | None = None
    escaped = False
    depth = 0
    for index, ch in enumerate(value):
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in {"'", '"'}:
            quote = ch
            continue
        if ch in "[{":
            depth += 1
            continue
        if ch in "]}":
            depth -= 1
            continue
        if ch != ":" or depth != 0:
            continue
        if index + 1 < len(value) and not value[index + 1].isspace():
            continue
        key = value[:index].strip()
        if _OPERATIONAL_RUNBOOK_YAML_KEY_RE.fullmatch(key) is None:
            return None
        return key, value[index + 1 :].strip()
    return None


def _operational_guidance_yaml_scalar(value: str, *, depth: int) -> Any:
    if depth > _OPERATIONAL_RUNBOOK_YAML_MAX_DEPTH:
        raise ValueError("operational runbook frontmatter nesting is too deep")
    value = value.strip()
    if not value:
        raise ValueError("operational runbook frontmatter contains an empty scalar")
    if len(value) > 4_096 or any(ord(ch) < 32 for ch in value):
        raise ValueError("operational runbook frontmatter scalar is invalid or too large")
    if value[0] in {"|", ">", "!", "&"}:
        raise ValueError("operational runbook frontmatter uses unsupported YAML syntax")
    if value.startswith("["):
        if not value.endswith("]"):
            raise ValueError("operational runbook frontmatter has malformed inline list")
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [
            _operational_guidance_yaml_scalar(item, depth=depth + 1)
            for item in _operational_guidance_yaml_split(inner, ",")
        ]
    if value.startswith("{"):
        if not value.endswith("}"):
            raise ValueError("operational runbook frontmatter has malformed inline object")
        inner = value[1:-1].strip()
        if not inner:
            return {}
        result: dict[str, Any] = {}
        for item in _operational_guidance_yaml_split(inner, ","):
            pair = _operational_guidance_yaml_mapping_pair(item)
            if pair is None:
                raise ValueError("operational runbook inline object entry is invalid")
            key, raw = pair
            if key in result:
                raise ValueError("operational runbook frontmatter contains a duplicate key")
            result[key] = _operational_guidance_yaml_scalar(raw, depth=depth + 1)
        return result
    if value[0] in {"'", '"'}:
        try:
            decoded = ast.literal_eval(value)
        except (SyntaxError, ValueError) as exc:
            raise ValueError("operational runbook frontmatter quoted scalar is invalid") from exc
        if not isinstance(decoded, str):
            raise ValueError("operational runbook frontmatter quoted scalar must be a string")
        return decoded
    lowered = value.lower()
    if lowered in {"null", "~"}:
        return None
    if lowered in {"true", "false"}:
        return lowered == "true"
    if re.fullmatch(r"-?(?:0|[1-9][0-9]*)", value):
        return int(value)
    if re.fullmatch(r"-?(?:0|[1-9][0-9]*)\.[0-9]+", value):
        return float(value)
    return value


def _operational_guidance_yaml_subset(text: str) -> Any:
    raw_lines = text.splitlines()
    lines: list[tuple[int, str]] = []
    for raw in raw_lines:
        if not raw.strip():
            continue
        if "\t" in raw or len(raw) > 2_048:
            raise ValueError("operational runbook frontmatter line is invalid or too large")
        indent = len(raw) - len(raw.lstrip(" "))
        if indent % 2 != 0:
            raise ValueError("operational runbook frontmatter indentation must use two-space steps")
        lines.append((indent, raw[indent:]))
    if not lines:
        raise ValueError("operational runbook frontmatter must not be empty")
    nodes = 0

    def parse_block(index: int, indent: int, depth: int) -> tuple[Any, int]:
        nonlocal nodes
        if depth > _OPERATIONAL_RUNBOOK_YAML_MAX_DEPTH:
            raise ValueError("operational runbook frontmatter nesting is too deep")
        if index >= len(lines) or lines[index][0] != indent:
            raise ValueError("operational runbook frontmatter indentation is inconsistent")
        sequence = lines[index][1].startswith("- ") or lines[index][1] == "-"
        container: Any = [] if sequence else {}
        while index < len(lines):
            current_indent, content = lines[index]
            if current_indent < indent:
                break
            if current_indent > indent:
                raise ValueError("operational runbook frontmatter indentation skipped a parent")
            nodes += 1
            if nodes > _OPERATIONAL_RUNBOOK_YAML_MAX_NODES:
                raise ValueError("operational runbook frontmatter contains too many nodes")
            if sequence:
                if not (content.startswith("- ") or content == "-"):
                    raise ValueError("operational runbook frontmatter mixes list and object entries")
                item = content[1:].strip()
                if not item:
                    if index + 1 >= len(lines) or lines[index + 1][0] <= indent:
                        raise ValueError("operational runbook list item is empty")
                    child_indent = lines[index + 1][0]
                    parsed, index = parse_block(index + 1, child_indent, depth + 1)
                    container.append(parsed)
                    continue
                pair = _operational_guidance_yaml_mapping_pair(item)
                if pair is None:
                    container.append(_operational_guidance_yaml_scalar(item, depth=depth + 1))
                    index += 1
                    continue
                key, raw_value = pair
                row: dict[str, Any] = {}
                if raw_value:
                    row[key] = _operational_guidance_yaml_scalar(raw_value, depth=depth + 1)
                    index += 1
                else:
                    if index + 1 >= len(lines) or lines[index + 1][0] <= indent:
                        raise ValueError("operational runbook mapping value is missing")
                    child_indent = lines[index + 1][0]
                    row[key], index = parse_block(index + 1, child_indent, depth + 1)
                if index < len(lines) and lines[index][0] > indent:
                    child_indent = lines[index][0]
                    extra, index = parse_block(index, child_indent, depth + 1)
                    if not isinstance(extra, dict):
                        raise ValueError("operational runbook list object continuation must be a mapping")
                    overlap = set(row) & set(extra)
                    if overlap:
                        raise ValueError("operational runbook frontmatter contains a duplicate key")
                    row.update(extra)
                container.append(row)
                continue
            if content.startswith("-"):
                raise ValueError("operational runbook frontmatter mixes object and list entries")
            pair = _operational_guidance_yaml_mapping_pair(content)
            if pair is None:
                raise ValueError("operational runbook frontmatter mapping entry is invalid")
            key, raw_value = pair
            if key in container:
                raise ValueError("operational runbook frontmatter contains a duplicate key")
            if raw_value:
                container[key] = _operational_guidance_yaml_scalar(raw_value, depth=depth + 1)
                index += 1
                continue
            if index + 1 >= len(lines) or lines[index + 1][0] <= indent:
                raise ValueError("operational runbook mapping value is missing")
            child_indent = lines[index + 1][0]
            container[key], index = parse_block(index + 1, child_indent, depth + 1)
        return container, index

    root_indent = lines[0][0]
    if root_indent != 0:
        raise ValueError("operational runbook frontmatter must start at column zero")
    parsed, final_index = parse_block(0, 0, 0)
    if final_index != len(lines):
        raise ValueError("operational runbook frontmatter contains trailing unparsed content")
    return parsed


def _operational_guidance_frontmatter(text: Any) -> dict[str, Any]:
    if not isinstance(text, str) or not text.startswith("---\n"):
        raise ValueError("operational runbook must start with YAML frontmatter")
    end = text.find("\n---\n", 4)
    if end < 0 or end > 12_000:
        raise ValueError("operational runbook frontmatter is missing or too large")
    loaded = _operational_guidance_yaml_subset(text[4:end])
    if not isinstance(loaded, dict):
        raise ValueError("operational runbook frontmatter must be an object")
    metadata = loaded.get("operational_runbook")
    if not isinstance(metadata, dict):
        raise ValueError("frontmatter must contain operational_runbook metadata")
    return metadata


def _operational_guidance_validate_runbook(metadata: dict[str, Any]) -> dict[str, Any]:
    allowed = {
        "contract",
        "id",
        "status",
        "title",
        "applies_to",
        "symptoms",
        "evidence_refs",
        "verified_against",
        "does_not_establish",
        "known_bad_paths",
        "rollback",
        "related_runbooks",
        "version_constraints",
        "supersedes",
    }
    unknown = sorted(set(metadata) - allowed)
    if unknown:
        raise ValueError(f"unsupported operational runbook fields: {', '.join(unknown)}")
    if metadata.get("contract") != _OPERATIONAL_RUNBOOK_CONTRACT:
        raise ValueError("operational runbook contract must be operational-runbook.v1")
    runbook_id = metadata.get("id")
    if not isinstance(runbook_id, str) or _OPERATIONAL_RUNBOOK_ID_RE.fullmatch(runbook_id) is None:
        raise ValueError("operational runbook id is invalid")
    status = metadata.get("status")
    if status not in _OPERATIONAL_RUNBOOK_STATUSES:
        raise ValueError("operational runbook status is invalid")
    title = metadata.get("title")
    if not isinstance(title, str) or not title.strip() or len(title) > 160:
        raise ValueError("operational runbook title is invalid")
    applies_to = metadata.get("applies_to")
    if not isinstance(applies_to, dict) or set(applies_to) != {
        "operations",
        "platforms",
        "components",
    }:
        raise ValueError(
            "operational runbook applies_to must contain operations, platforms, and components"
        )
    normalized = {
        "contract": _OPERATIONAL_RUNBOOK_CONTRACT,
        "id": runbook_id,
        "status": status,
        "title": title.strip(),
        "applies_to": {
            "operations": _operational_guidance_string_list(
                applies_to["operations"],
                label="applies_to.operations",
                tokenized=True,
                schema_strict=True,
            ),
            "platforms": _operational_guidance_string_list(
                applies_to["platforms"],
                label="applies_to.platforms",
                tokenized=True,
                schema_strict=True,
            ),
            "components": _operational_guidance_string_list(
                applies_to["components"],
                label="applies_to.components",
                tokenized=True,
                schema_strict=True,
            ),
        },
        "symptoms": _operational_guidance_string_list(
            metadata.get("symptoms"),
            label="symptoms",
            tokenized=True,
            schema_strict=True,
        ),
        "evidence_refs": _operational_guidance_string_list(
            metadata.get("evidence_refs"),
            label="evidence_refs",
            max_items=16,
            max_length=400,
            schema_strict=True,
        ),
        "does_not_establish": _operational_guidance_string_list(
            metadata.get("does_not_establish"),
            label="does_not_establish",
            max_items=32,
            max_length=200,
            schema_strict=True,
        ),
    }
    verified_against = metadata.get("verified_against")
    if not isinstance(verified_against, list) or not verified_against or len(verified_against) > 16:
        raise ValueError("verified_against must be a non-empty list with at most 16 entries")
    verified_rows: list[Any] = []
    for row in verified_against:
        if not isinstance(row, (str, dict)):
            raise ValueError("verified_against entries must be strings or objects")
        encoded = json.dumps(row, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        if len(encoded.encode("utf-8")) > 2_048:
            raise ValueError("verified_against entry is too large")
        verified_rows.append(row)
    normalized["verified_against"] = verified_rows
    for field in (
        "known_bad_paths",
        "rollback",
        "related_runbooks",
        "version_constraints",
        "supersedes",
    ):
        if field in metadata:
            encoded = json.dumps(
                metadata[field], sort_keys=True, ensure_ascii=False, separators=(",", ":")
            )
            if len(encoded.encode("utf-8")) > 8_192:
                raise ValueError(f"{field} is too large")
            normalized[field] = metadata[field]
    return normalized


def _operational_guidance_freshness(freshness: Any) -> tuple[str, dict[str, Any]]:
    if not isinstance(freshness, dict):
        return "unverifiable", {}
    status = freshness.get("freshness_status")
    if not isinstance(status, str):
        raw = freshness.get("freshness")
        status = raw if isinstance(raw, str) else "unknown"
    normalized = "current" if status in {"fresh", "fresh_exact"} else "stale"
    bundle = freshness.get("bundle") if isinstance(freshness.get("bundle"), dict) else {}
    return normalized, {
        "status": status,
        "bundle_commit": bundle.get("git_commit"),
        "manifest_sha256": bundle.get("manifest_sha256"),
    }


def _operational_guidance_runbook_from_result(
    *,
    repo: str,
    path: str,
    raw_result: dict[str, Any],
    freshness: dict[str, Any],
    stem: str,
    manifest_path: Path,
) -> tuple[dict[str, Any] | None, str | None]:
    try:
        path = _operational_guidance_path(path)
    except (TypeError, ValueError) as exc:
        return None, str(exc)
    range_ref = raw_result.get("range_ref")
    if not isinstance(range_ref, dict):
        return None, "runbook result has no RepoGround range_ref"
    resolved = _repoground_range_get(
        manifest_path,
        range_ref,
        expected_manifest_sha256=_repoground_expected_manifest_sha256(
            freshness
        ),
    )
    range_value = resolved.get("range") if isinstance(resolved, dict) else None
    text = range_value.get("text") if isinstance(range_value, dict) else None
    if not isinstance(text, str) or _OPERATIONAL_RUNBOOK_CONTRACT not in text:
        return None, None
    try:
        metadata = _operational_guidance_validate_runbook(
            _operational_guidance_frontmatter(text)
        )
    except (TypeError, ValueError) as exc:
        return None, str(exc)
    freshness_state, source = _operational_guidance_freshness(freshness)
    source.update(
        {
            "repo": repo,
            "path": path,
            "stem": stem,
            "range_ref": range_ref,
            "content_sha256": range_ref.get("content_sha256"),
        }
    )
    semantic_score = raw_result.get("final_score")
    if not isinstance(semantic_score, (int, float)) or isinstance(semantic_score, bool):
        semantic_score = None
    return {
        "repo": repo,
        "path": path,
        "metadata": metadata,
        "freshness_state": freshness_state,
        "semantic_score": float(semantic_score) if semantic_score is not None else None,
        "source": source,
    }, None


def _operational_guidance_hit_start_line(row: dict[str, Any]) -> int | None:
    candidates: list[Any] = [
        row,
        _repoground_range_identity_from_hit(row),
        row.get("source_range"),
        row.get("resolved_range"),
        row.get("range"),
    ]
    for candidate in candidates:
        if not isinstance(candidate, dict):
            continue
        value = candidate.get("start_line")
        if isinstance(value, int) and not isinstance(value, bool) and value >= 1:
            return value
    return None


def _operational_guidance_discover_repo(
    repo: str,
    *,
    exact_path: str | None = None,
    max_candidates: int = _OPERATIONAL_GUIDANCE_MAX_RESULTS_PER_REPO,
) -> dict[str, Any]:
    repo = _repoground_validate_repo(repo) or ""
    if not isinstance(max_candidates, int) or isinstance(max_candidates, bool):
        raise ValueError("max_candidates must be an integer")
    if not 1 <= max_candidates <= _OPERATIONAL_GUIDANCE_MAX_RESULTS_PER_REPO:
        raise ValueError(
            f"max_candidates must be between 1 and {_OPERATIONAL_GUIDANCE_MAX_RESULTS_PER_REPO}"
        )
    freshness, stem, manifest_path, selection_error = _repoground_selected_manifest_for_repo(
        repo, None
    )
    if selection_error is not None or manifest_path is None or stem is None:
        return {
            "repo": repo,
            "status": "unverifiable",
            "runbooks": [],
            "errors": [str((selection_error or {}).get("reason") or "RepoGround unavailable")],
            "examined_count": 0,
        }
    filters = {"path": exact_path} if exact_path else None
    expected_manifest_sha256 = _repoground_expected_manifest_sha256(freshness)
    raw = _repoground_query_existing_index(
        manifest_path,
        _OPERATIONAL_RUNBOOK_CONTRACT,
        k=1 if exact_path else max_candidates,
        filters=filters,
        resolve_evidence=True,
        project_sources=True,
        expected_manifest_sha256=expected_manifest_sha256,
    )
    if raw.get("status") != "available":
        return {
            "repo": repo,
            "status": "unverifiable",
            "runbooks": [],
            "errors": [str(raw.get("reason") or raw.get("error_code") or "RepoGround query unavailable")],
            "examined_count": 0,
        }
    results, _result_shape = _repoground_extract_query_hits(raw)
    results = results[: (1 if exact_path else max_candidates)]
    examined_count = len(results)
    runbooks: list[dict[str, Any]] = []
    errors: list[str] = []
    seen: set[str] = set()
    for row in results:
        if not isinstance(row, dict):
            continue
        path = row.get("source_path") or row.get("path")
        if not isinstance(path, str) or path in seen:
            continue
        if exact_path is not None and path != exact_path:
            continue
        if _operational_guidance_hit_start_line(row) != 1:
            continue
        try:
            path = _operational_guidance_path(path)
        except (TypeError, ValueError) as exc:
            if exact_path is not None:
                errors.append(str(exc))
            continue
        seen.add(path)
        runbook, error = _operational_guidance_runbook_from_result(
            repo=repo,
            path=path,
            raw_result=row,
            freshness=freshness,
            stem=stem,
            manifest_path=manifest_path,
        )
        if runbook is not None:
            runbooks.append(runbook)
        elif error:
            errors.append(f"{path}: {error}")
    if exact_path is not None and not runbooks and not errors:
        errors.append(f"{exact_path}: operational-runbook.v1 metadata not present")
    return {
        "repo": repo,
        "status": "available",
        "runbooks": runbooks,
        "errors": errors[:20],
        "freshness": freshness,
        "stem": stem,
        "examined_count": examined_count,
    }


def _operational_guidance_match_score(
    metadata: dict[str, Any],
    *,
    operation: str,
    platforms: list[str],
    components: list[str],
    symptoms: list[str],
) -> int | None:
    applies_to = metadata["applies_to"]
    operations = set(applies_to["operations"])
    if operation in operations:
        score = 16
    elif "*" in operations:
        score = 2
    else:
        return None
    for values, candidates, weight in (
        (platforms, set(applies_to["platforms"]), 4),
        (components, set(applies_to["components"]), 3),
        (symptoms, set(metadata["symptoms"]), 5),
    ):
        if not values:
            continue
        overlap = set(values) & candidates
        if overlap:
            score += weight * (1 + len(overlap))
        elif "*" not in candidates:
            return None
    return score


def _operational_guidance_semantic_score(
    candidate: dict[str, Any],
    *,
    query: str,
) -> float | None:
    del query
    score = candidate.get("semantic_score")
    if isinstance(score, (int, float)) and not isinstance(score, bool):
        return float(score)
    return None


def _operational_guidance_system_scope(system_refs: list[str]) -> dict[str, Any]:
    from grabowski_systemkatalog import query_systemkatalog

    repositories: list[str] = []
    bindings: list[dict[str, Any]] = []
    errors: list[str] = []
    for ref in system_refs:
        result = query_systemkatalog(operation="system", value=ref)
        payload = result.get("systemkatalog") if isinstance(result, dict) else None
        inner = payload.get("result") if isinstance(payload, dict) else None
        system = inner.get("system") if isinstance(inner, dict) else None
        system_id = system.get("id") if isinstance(system, dict) else None
        if result.get("status") != "ok" or not isinstance(system_id, str) or not system_id.startswith("repo:"):
            errors.append(f"{ref}: Systemkatalog did not resolve one repository system")
            continue
        repo = system_id.removeprefix("repo:")
        if repo not in repositories:
            repositories.append(repo)
        bindings.append(
            {
                "system_ref": ref,
                "system_id": system_id,
                "repo": repo,
                "catalog_commit": payload.get("catalogCommit") if isinstance(payload, dict) else None,
            }
        )
    return {"repositories": repositories, "bindings": bindings, "errors": errors}


def _operational_guidance_rank(
    candidates: list[dict[str, Any]],
    *,
    semantic_query: str,
) -> tuple[list[dict[str, Any]], bool]:
    for candidate in candidates:
        candidate["semantic_score"] = _operational_guidance_semantic_score(
            candidate, query=semantic_query
        )
    candidates.sort(
        key=lambda item: (
            -int(item["match_score"]),
            item["repo"],
            -float(item["semantic_score"])
            if isinstance(item.get("semantic_score"), (int, float))
            else float("inf"),
            item["path"],
        )
    )
    if len(candidates) < 2:
        return candidates, False
    top_score = candidates[0]["match_score"]
    tied = [item for item in candidates if item["match_score"] == top_score]
    if len(tied) < 2:
        return candidates, False
    repos = {item["repo"] for item in tied}
    if len(repos) > 1:
        return candidates, True
    tied.sort(
        key=lambda item: (
            -float(item["semantic_score"])
            if isinstance(item.get("semantic_score"), (int, float))
            else float("inf"),
            item["path"],
        )
    )
    remaining = [item for item in candidates if item["match_score"] != top_score]
    candidates[:] = tied + remaining
    first = tied[0].get("semantic_score")
    second = tied[1].get("semantic_score")
    ambiguous = first is None or second is None or float(first) == float(second)
    return candidates, ambiguous


@mcp.tool(name="grabowski_operational_guidance", annotations=READ_ANNOTATIONS)
def grabowski_operational_guidance(
    operation: str,
    platforms: list[str] | None = None,
    components: list[str] | None = None,
    symptoms: list[str] | None = None,
    system_refs: list[str] | None = None,
    guidance_refs: list[dict[str, str]] | None = None,
    max_results: int = 3,
) -> dict[str, Any]:
    """Return bounded, cited operational runbook guidance without execution authority."""
    _require_capability("bundle_registry")
    if not isinstance(operation, str):
        raise ValueError("operation must be a string")
    normalized_operation = operation.strip().lower()
    if _OPERATIONAL_RUNBOOK_TOKEN_RE.fullmatch(normalized_operation) is None:
        raise ValueError("operation must be one normalized operational token")
    normalized_platforms = _operational_guidance_string_list(
        platforms or [], label="platforms", tokenized=True, allow_empty=True
    )
    normalized_components = _operational_guidance_string_list(
        components or [], label="components", tokenized=True, allow_empty=True
    )
    normalized_symptoms = _operational_guidance_string_list(
        symptoms or [], label="symptoms", tokenized=True, allow_empty=True
    )
    if not isinstance(max_results, int) or isinstance(max_results, bool) or not 1 <= max_results <= 5:
        raise ValueError("max_results must be an integer between 1 and 5")
    if guidance_refs is not None and not isinstance(guidance_refs, list):
        raise ValueError("guidance_refs must be a list when supplied")
    if system_refs is not None and not isinstance(system_refs, list):
        raise ValueError("system_refs must be a list when supplied")
    if guidance_refs and len(guidance_refs) > 8:
        raise ValueError("guidance_refs must contain at most 8 entries")
    if system_refs and len(system_refs) > 8:
        raise ValueError("system_refs must contain at most 8 entries")

    diagnostics: list[str] = []
    scope: dict[str, Any] = {"systems": [], "repositories": []}
    discovered: list[dict[str, Any]] = []
    mode = "explicit" if guidance_refs else "automatic"

    if guidance_refs:
        seen_explicit_refs: set[tuple[str, str]] = set()
        for ref in guidance_refs:
            if not isinstance(ref, dict) or set(ref) != {"repo", "path"}:
                diagnostics.append("guidance_ref must contain exactly repo and path")
                continue
            try:
                repo = _repoground_validate_repo(ref["repo"]) or ""
                path = _operational_guidance_path(ref["path"])
            except (TypeError, ValueError) as exc:
                diagnostics.append(str(exc))
                continue
            ref_identity = (repo, path)
            if ref_identity in seen_explicit_refs:
                continue
            seen_explicit_refs.add(ref_identity)
            result = _operational_guidance_discover_repo(repo, exact_path=path)
            candidates = result.get("runbooks") if isinstance(result.get("runbooks"), list) else []
            if len(candidates) != 1:
                diagnostics.append(f"{repo}:{path}: exact operational runbook metadata unavailable")
                diagnostics.extend(str(item) for item in result.get("errors", [])[:3])
                continue
            discovered.extend(candidates)
            if repo not in scope["repositories"]:
                scope["repositories"].append(repo)
    else:
        refs = _operational_guidance_string_list(
            system_refs or [],
            label="system_refs",
            max_items=8,
            max_length=120,
            allow_empty=True,
        )
        if not refs:
            return {
                "kind": "grabowski.operational_guidance",
                "schema_version": 1,
                "status": "no_match",
                "mode": mode,
                "reason": "automatic guidance requires at least one Systemkatalog system_ref",
                "input": {
                    "operation": normalized_operation,
                    "platforms": normalized_platforms,
                    "components": normalized_components,
                    "symptoms": normalized_symptoms,
                },
                "scope": scope,
                "guidance": [],
                "diagnostics": [],
                "shadow_mode": True,
                "does_not_establish": list(_OPERATIONAL_GUIDANCE_NON_CLAIMS),
            }
        resolved_scope = _operational_guidance_system_scope(refs)
        scope = {
            "systems": resolved_scope["bindings"],
            "repositories": resolved_scope["repositories"],
        }
        diagnostics.extend(resolved_scope["errors"])
        remaining_candidates = _OPERATIONAL_GUIDANCE_MAX_TOTAL_CANDIDATES
        for repo in scope["repositories"]:
            if remaining_candidates <= 0:
                diagnostics.append(
                    f"automatic discovery stopped at the global {_OPERATIONAL_GUIDANCE_MAX_TOTAL_CANDIDATES}-candidate budget"
                )
                break
            result = _operational_guidance_discover_repo(
                repo,
                max_candidates=min(
                    _OPERATIONAL_GUIDANCE_MAX_RESULTS_PER_REPO,
                    remaining_candidates,
                ),
            )
            examined = result.get("examined_count")
            if isinstance(examined, int) and not isinstance(examined, bool):
                remaining_candidates = max(0, remaining_candidates - examined)
            discovered.extend(result.get("runbooks", []))
            diagnostics.extend(str(item) for item in result.get("errors", [])[:5])

    if not discovered:
        status = "unverifiable" if diagnostics or guidance_refs else "no_match"
        return {
            "kind": "grabowski.operational_guidance",
            "schema_version": 1,
            "status": status,
            "mode": mode,
            "reason": "no valid operational-runbook.v1 metadata was resolved",
            "input": {
                "operation": normalized_operation,
                "platforms": normalized_platforms,
                "components": normalized_components,
                "symptoms": normalized_symptoms,
            },
            "scope": scope,
            "guidance": [],
            "diagnostics": diagnostics[:20],
            "shadow_mode": True,
            "does_not_establish": list(_OPERATIONAL_GUIDANCE_NON_CLAIMS),
        }

    candidates: list[dict[str, Any]] = []
    stale_candidates: list[dict[str, Any]] = []
    for item in discovered:
        metadata = item["metadata"]
        match_score = _operational_guidance_match_score(
            metadata,
            operation=normalized_operation,
            platforms=normalized_platforms,
            components=normalized_components,
            symptoms=normalized_symptoms,
        )
        if match_score is None:
            continue
        item = dict(item)
        item["match_score"] = match_score
        if metadata["status"] != "active" or item["freshness_state"] != "current":
            stale_candidates.append(item)
        else:
            candidates.append(item)

    if not candidates:
        status = "stale" if stale_candidates else "no_match"
        return {
            "kind": "grabowski.operational_guidance",
            "schema_version": 1,
            "status": status,
            "mode": mode,
            "reason": "matching runbooks are stale/inactive" if stale_candidates else "metadata filter found no applicable runbook",
            "input": {
                "operation": normalized_operation,
                "platforms": normalized_platforms,
                "components": normalized_components,
                "symptoms": normalized_symptoms,
            },
            "scope": scope,
            "guidance": [],
            "stale_candidates": [
                {
                    "id": item["metadata"]["id"],
                    "repo": item["repo"],
                    "path": item["path"],
                    "runbook_status": item["metadata"]["status"],
                    "source": item["source"],
                }
                for item in stale_candidates[:max_results]
            ],
            "diagnostics": diagnostics[:20],
            "shadow_mode": True,
            "does_not_establish": list(_OPERATIONAL_GUIDANCE_NON_CLAIMS),
        }

    semantic_query = " ".join(
        [normalized_operation, *normalized_platforms, *normalized_components, *normalized_symptoms]
    )
    ranked, ambiguous = _operational_guidance_rank(
        candidates, semantic_query=semantic_query
    )
    status = "ambiguous" if ambiguous else "matched"
    selected = ranked[:max_results] if ambiguous else ranked[:1]
    guidance = []
    for item in selected:
        metadata = item["metadata"]
        guidance.append(
            {
                "id": metadata["id"],
                "title": metadata["title"],
                "repo": item["repo"],
                "path": item["path"],
                "runbook_status": metadata["status"],
                "match_score": item["match_score"],
                "semantic_score": item.get("semantic_score"),
                "applies_to": metadata["applies_to"],
                "symptoms": metadata["symptoms"],
                "evidence_refs": metadata["evidence_refs"],
                "verified_against": metadata["verified_against"],
                "runbook_does_not_establish": metadata["does_not_establish"],
                "source": item["source"],
            }
        )
    return {
        "kind": "grabowski.operational_guidance",
        "schema_version": 1,
        "status": status,
        "mode": mode,
        "reason": "multiple equally applicable runbooks remain across bounded scope" if ambiguous else "one current runbook is the strongest bounded match",
        "input": {
            "operation": normalized_operation,
            "platforms": normalized_platforms,
            "components": normalized_components,
            "symptoms": normalized_symptoms,
        },
        "scope": scope,
        "guidance": guidance,
        "diagnostics": diagnostics[:20],
        "shadow_mode": True,
        "does_not_establish": list(_OPERATIONAL_GUIDANCE_NON_CLAIMS),
    }


@mcp.tool(name="repoground_context_pack", annotations=READ_ANNOTATIONS)
def repoground_context_pack(
    repo: str,
    task_profile: str = "basic_repo_question",
    stem: str | None = None,
    query: str | None = None,
    k: int = 5,
    max_snippets: int = 5,
    max_context_tokens: int = 2000,
) -> dict[str, Any]:
    """Build a bounded RepoGround context pack for agent handoff and Bureau receipts."""
    _require_capability("bundle_registry")
    repo = _repoground_validate_repo(repo) or ""
    task_profile = _repoground_validate_task_profile(task_profile)
    max_context_tokens = _repoground_validate_context_tokens(max_context_tokens)
    if query is not None and not isinstance(query, str):
        raise ValueError("query must be a string when supplied")
    if not isinstance(k, int) or isinstance(k, bool) or not 1 <= k <= 100:
        raise ValueError("k must be an integer between 1 and 100")
    freshness, selected_stem, manifest_path, selection_error = (
        _repoground_selected_manifest_for_repo(repo, stem)
    )
    if selection_error is not None:
        return {
            "kind": "grabowski.repoground_context_pack",
            "schema_version": 1,
            "repo": repo,
            "task_profile": task_profile,
            "stem": selected_stem,
            "available": False,
            "freshness": freshness,
            "reason": selection_error.get("reason"),
            "bundle_repo": selection_error.get("bundle_repo"),
            "bounded_evidence": {
                "query": query,
                "normalized_query_shape": "unavailable",
                "hit_count": 0,
                "snippets": [],
                "ranges": [],
            },
            "does_not_establish": [
                "actual_agent_reading",
                "repo_understood",
                "claims_true",
                "runtime_correctness",
            ],
        }
    assert isinstance(manifest_path, Path)
    assert isinstance(selected_stem, str)
    pinned_publication = (
        stem
        if isinstance(stem, _RepoGroundPinnedPublication)
        else _repoground_pin_publication_from_selection(
            manifest_path, selected_stem, freshness
        )
    )
    manifest_sha = pinned_publication.manifest_sha256
    status = _repoground_bundle_status_for_manifest(
        manifest_path,
        expected_manifest_sha256=manifest_sha,
    )
    preflight = _repoground_agent_preflight(
        task_profile,
        manifest_path,
        expected_manifest_sha256=manifest_sha,
    )
    preflight_status = (
        preflight.get("status")
        if isinstance(preflight.get("status"), str)
        else "unknown"
    )
    generated_at = (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    live = (
        freshness.get("live_repo")
        if isinstance(freshness.get("live_repo"), dict)
        else {}
    )
    bundle = (
        freshness.get("bundle") if isinstance(freshness.get("bundle"), dict) else {}
    )

    if query:
        query_context = repoground_query(
            repo,
            query,
            task_profile=task_profile,
            stem=pinned_publication,
            k=k,
            max_snippets=max_snippets,
            max_context_tokens=max_context_tokens,
        )
    else:
        query_context = {
            "available": False,
            "status": "skipped",
            "reason": "query_not_provided",
            "query_shape": "query_not_requested",
            "normalized_query_shape": "query_not_requested",
            "hit_count": 0,
            "result_count": None,
            "snippets": [],
            "ranges": [],
            "route": "skipped",
            "strategy": "none",
            "intent": None,
            "budget": {
                "max_context_tokens": max_context_tokens,
                "approx_context_chars_used": 0,
                "truncated": False,
            },
            "raw_results_included": False,
        }
    snippets = _repoground_list_of_dicts(query_context.get("snippets"))
    ranges = _repoground_list_of_dicts(query_context.get("ranges"))
    structured_evidence = (
        query_context.get("structured_evidence")
        if isinstance(query_context.get("structured_evidence"), dict)
        else None
    )
    evidence_status, evidence_reason = _repoground_context_evidence_status(
        query, query_context, snippets, ranges
    )
    citation_ids = _repoground_context_citation_ids(snippets)
    bounded_evidence = {
        "query": query,
        "k": k if query else None,
        "max_snippets": max_snippets if query else None,
        "max_context_tokens": max_context_tokens if query else None,
        "route": query_context.get("route"),
        "strategy": query_context.get("strategy"),
        "intent": query_context.get("intent"),
        "budget": query_context.get("budget"),
        "normalized_query_shape": query_context.get("normalized_query_shape")
        or query_context.get("query_shape"),
        "resolved_evidence_status": evidence_status,
        "degradation_reason": evidence_reason,
        "hit_count": query_context.get("hit_count", 0),
        "result_count": query_context.get("result_count"),
        "snippet_count": len(snippets),
        "range_count": len(ranges),
        "citation_count": len(citation_ids),
        "citation_ids": citation_ids,
        "snippets": snippets,
        "ranges": ranges,
        "query_status": query_context.get("status"),
        "query_available": query_context.get("available", False),
    }
    if structured_evidence is not None:
        bounded_evidence["structured_evidence"] = structured_evidence
    context_ref = {
        "schema_version": 1,
        "repo": repo,
        "stem": selected_stem,
        "manifest_sha256": manifest_sha,
        "bundle_commit": bundle.get("git_commit"),
        "live_commit_at_claim": live.get("head"),
        "freshness_status": freshness.get(
            "freshness_status", freshness.get("freshness", "unknown")
        ),
        "task_profile": task_profile,
        "preflight_status": preflight_status,
        "query_shape": bounded_evidence["normalized_query_shape"],
        "snippet_count": len(snippets),
        "range_count": len(ranges),
        "citation_count": len(citation_ids),
        "resolved_evidence_status": evidence_status,
        "source": "grabowski.repoground_context_pack",
        "generated_at": generated_at,
        "does_not_establish": [
            "actual_agent_reading",
            "answer_correct",
            "repo_understood",
            "claims_true",
            "review_complete",
            "runtime_correctness",
        ],
    }
    payload = {
        "kind": "grabowski.repoground_context_pack",
        "schema_version": 1,
        "repo": repo,
        "task_profile": task_profile,
        "stem": selected_stem,
        "available": True,
        "context_ref": context_ref,
        "freshness": freshness,
        "bundle_status": {
            "exists": status.get("exists"),
            "artifact_count": status.get("artifact_count"),
            "artifact_roles": status.get("artifact_roles"),
            "post_emit_health": status.get("post_emit_health"),
            "bundle_surface_validation": status.get("bundle_surface_validation"),
            "output_health": status.get("output_health"),
        },
        "preflight": {
            "available": preflight.get("available", False),
            "status": preflight_status,
            "required_reading": preflight.get("required_reading"),
            "answer_compliance_template": preflight.get("answer_compliance_template"),
            "does_not_establish": preflight.get("does_not_establish"),
            "error_reason": preflight.get("reason"),
        },
        "query_context": {
            "available": query_context.get("available", False),
            "status": query_context.get("status"),
            "reason": query_context.get("reason"),
            "query": query,
            "route": query_context.get("route"),
            "strategy": query_context.get("strategy"),
            "intent": query_context.get("intent"),
            "budget": query_context.get("budget"),
            "query_shape": query_context.get("query_shape"),
            "hit_count": query_context.get("hit_count", 0),
            "result_count": query_context.get("result_count"),
            "repoground_status": query_context.get("repoground_status"),
            "raw_results_included": False,
        },
        "bounded_evidence": bounded_evidence,
        "snippets": snippets,
        "ranges": ranges,
        "access_wrappers": {
            "preflight": "repoground_preflight",
            "query": "repoground_query",
            "query_existing_index": "repoground_query_existing_index",
            "range": "repoground_range_get",
            "context_pack": "repoground_context_pack",
            "raw_canonical_dump_included": False,
        },
        "agent_handoff": {
            "default_surface": "bounded_context_pack",
            "raw_canonical_dump_included": False,
            "requires_answer_compliance": preflight_status in {"pass", "warn"},
            "recommended_next_step": "Use required_reading, snippets/ranges, and answer_compliance_template; cite returned ranges instead of raw dumps.",
        },
        "does_not_establish": [
            "actual_agent_reading",
            "answer_correct",
            "repo_understood",
            "claims_true",
            "test_sufficiency",
            "review_complete",
            "runtime_correctness",
        ],
    }
    if structured_evidence is not None:
        payload["query_context"]["structured_evidence"] = structured_evidence
    hashed_view = dict(payload)
    hashed_view["context_ref"] = {
        key: value for key, value in context_ref.items() if key != "generated_at"
    }
    payload["determinism"] = {
        "schema_version": 1,
        "contract": "stable_except_declared_volatile_fields",
        "volatile_fields": ["context_ref.generated_at"],
        "hash_algorithm": "sha256",
        "hash_input": "json_sort_keys_compact_utf8",
        "hash_excluded_fields": ["context_ref.generated_at", "determinism"],
        "comparability_scope": "same_host_same_publication_paths",
        "retrieval_contract": {
            "schema_version": 1,
            "requested": bool(query),
            "comparison_requires_equal": [
                "determinism.retrieval_contract.schema_version",
                "repo",
                "task_profile",
                "context_ref.manifest_sha256",
                "context_ref.bundle_commit",
                "bounded_evidence.query",
                "bounded_evidence.k",
                "bounded_evidence.max_snippets",
                "bounded_evidence.max_context_tokens",
            ],
            "semantic_fields": [
                "bounded_evidence.route",
                "bounded_evidence.strategy",
                "bounded_evidence.intent",
                "bounded_evidence.budget",
                "bounded_evidence.normalized_query_shape",
                "bounded_evidence.hit_count",
                "bounded_evidence.result_count",
                "bounded_evidence.structured_evidence",
                "bounded_evidence.snippets",
                "bounded_evidence.ranges",
            ],
            "ordering": "upstream_order_preserved",
            "score_handling": "exact_json_value_no_normalization",
            "runtime_scope": (
                "same_tested_grabowski_revision_and_dependency_environment"
            ),
            "runtime_identity_binding": "proof_only_not_payload_self_attested",
            "process_state_handling": "cold_and_warm_must_match",
            "runtime_metadata_fields": ["context_ref.generated_at"],
            "cache_metadata_fields": [],
            "cache_state_handling": (
                "not_exposed_and_must_not_change_semantic_fields"
            ),
            "volatile_fields": [],
            "does_not_establish": [
                "retrieval_quality",
                "ranking_correctness",
                "query_completeness",
                "semantic_equivalence_from_score_similarity",
                "cross_grabowski_revision_determinism",
                "cross_dependency_set_determinism",
            ],
        },
        "content_sha256": hashlib.sha256(
            json.dumps(
                hashed_view,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
        ).hexdigest(),
        "does_not_establish": [
            "semantic_equivalence_from_hash_equality",
            "semantic_completeness",
            "truth",
            "default_routing_authority",
            "byte_equality_across_hosts_or_paths",
            "retrieval_quality",
            "ranking_correctness",
            "query_completeness",
        ],
    }
    try:
        final_status = _repoground_manifest_summary(pinned_publication.manifest_path)
    except (OSError, PermissionError, ValueError):
        final_status = None
    if (
        not isinstance(final_status, dict)
        or final_status.get("manifest_sha256") != pinned_publication.manifest_sha256
        or final_status.get("stem") != pinned_publication.stem
        or final_status.get("publication_run_id")
        != pinned_publication.publication_run_id
    ):
        final_freshness = {
            "kind": "grabowski.repoground_freshness_check",
            "schema_version": 3,
            "repo": repo,
            "stem": pinned_publication.stem,
            "freshness": "unknown",
            "freshness_status": "publication_unavailable",
            "reason": "catalog_selection_changed",
        }
        return {
            "kind": "grabowski.repoground_context_pack",
            "schema_version": 1,
            "repo": repo,
            "task_profile": task_profile,
            "stem": pinned_publication.stem,
            "available": False,
            "freshness": final_freshness,
            "reason": "catalog_selection_changed",
            "bundle_repo": None,
            "bounded_evidence": {
                "query": query,
                "normalized_query_shape": "unavailable",
                "hit_count": 0,
                "snippets": [],
                "ranges": [],
            },
            "does_not_establish": [
                "actual_agent_reading",
                "repo_understood",
                "claims_true",
                "runtime_correctness",
            ],
        }
    return payload


_REPOGROUND_REVISION_RE = re.compile(r"[A-Za-z0-9_./@{}^~:+-]{1,200}\Z")
_REPOGROUND_SHA256_RE = re.compile(r"[a-f0-9]{64}\Z")


def _repoground_validate_revision(value: str, *, label: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value.startswith("-")
        or not _REPOGROUND_REVISION_RE.fullmatch(value)
    ):
        raise ValueError(f"{label} must be a bounded Git revision")
    return value


def _repoground_working_repo(
    repo: str, stem: str | None = None
) -> tuple[Path, _RepoGroundPinnedPublication | None]:
    root = (HOME / "repos").resolve(strict=False)
    if "/" in repo or "__" in repo:
        resolution = _repoground_catalog_resolution(repo, stem)
        selected = [
            item
            for item in resolution.get("selected", [])
            if item.get("authority") == "canonical_publication"
            and isinstance(item.get("manifest_path"), str)
        ]
        if len(selected) != 1:
            raise ValueError("repository checkout is missing or invalid")
        try:
            pinned = _repoground_pin_publication_record(selected[0])
            status = _repoground_manifest_summary(pinned.manifest_path)
            if (
                status.get("manifest_sha256") != pinned.manifest_sha256
                or status.get("stem") != pinned.stem
                or status.get("publication_run_id") != pinned.publication_run_id
            ):
                raise ValueError("selected RepoGround publication changed")
            candidate, source_kind, _source_ref = _repoground_freshness_source(
                repo, status
            )
        except (OSError, PermissionError, ValueError) as exc:
            raise ValueError("repository checkout is missing or invalid") from exc
        if source_kind != "publication_source_checkout":
            raise ValueError("repository checkout is missing or invalid")
        return candidate, pinned

    candidate = root / repo
    resolved = candidate.resolve(strict=False)
    if (
        resolved == root
        or root not in resolved.parents
        or not candidate.is_dir()
        or candidate.is_symlink()
    ):
        raise ValueError("repository checkout is missing or invalid")
    return candidate, None


def _repoground_resolve_commit(repo_path: Path, revision: str) -> str:
    rc, out, _err = _repoground_git(repo_path, ["rev-parse", "--verify", f"{revision}^{{commit}}"])
    if rc != 0 or re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", out) is None:
        raise ValueError(f"Git revision could not be resolved: {revision}")
    return out


def _repoground_revision_changes(
    repo_path: Path, base_commit: str, target_commit: str
) -> tuple[list[dict[str, Any]], str]:
    rc, names, err = _repoground_git(
        repo_path,
        ["diff", "--name-status", "--find-renames", "--no-ext-diff", base_commit, target_commit, "--"],
    )
    if rc != 0:
        raise ValueError(f"Git diff name-status failed: {err or rc}")
    changes: list[dict[str, Any]] = []
    for raw in names.splitlines():
        parts = raw.split("\t")
        if len(parts) < 2:
            continue
        status = parts[0]
        if status.startswith(("R", "C")) and len(parts) >= 3:
            changes.append({"status": status, "previous_path": parts[1], "path": parts[2]})
        else:
            changes.append({"status": status, "path": parts[1]})
    changes.sort(key=lambda item: (str(item.get("path")), str(item.get("previous_path", ""))))
    rc, raw_delta, err = _repoground_git(
        repo_path,
        ["diff", "--raw", "--full-index", "--no-abbrev", "--no-ext-diff", base_commit, target_commit, "--"],
    )
    if rc != 0:
        raise ValueError(f"Git diff identity failed: {err or rc}")
    identity = json.dumps(
        {
            "schema_version": 1,
            "base_commit": base_commit,
            "target_commit": target_commit,
            "name_status": names,
            "raw_tree_delta": raw_delta,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return changes, hashlib.sha256(identity.encode("utf-8")).hexdigest()


_REPOGROUND_DIFF_HUNK_RE = re.compile(
    r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@"
)
_REPOGROUND_DIFF_LOCALITY_MAX_PYTHON_PATHS = 32
_REPOGROUND_DIFF_LOCALITY_MAX_SYMBOLS = 32


def _repoground_path_looks_like_test(path: str) -> bool:
    parts = [part.casefold() for part in path.split("/") if part]
    if not parts:
        return False
    name = parts[-1]
    return (
        any(part in {"test", "tests", "__tests__"} for part in parts[:-1])
        or name.startswith("test_")
        or name.endswith("_test.py")
        or any(marker in name for marker in (".test.", ".spec.", "_test."))
    )


def _repoground_target_hunk_ranges(
    repo_path: Path,
    base_commit: str,
    target_commit: str,
    changes: list[dict[str, Any]],
) -> tuple[dict[str, list[tuple[int, int]]], dict[str, Any]]:
    all_python_changes = [
        item
        for item in changes
        if isinstance(item.get("path"), str)
        and str(item["path"]).endswith(".py")
        and not _repoground_path_looks_like_test(str(item["path"]))
    ]
    python_changes = [
        item
        for item in all_python_changes
        if not str(item.get("status", "")).startswith("D")
    ]
    deleted_python_path_count = len(all_python_changes) - len(python_changes)
    considered = python_changes[:_REPOGROUND_DIFF_LOCALITY_MAX_PYTHON_PATHS]
    ranges_by_path: dict[str, list[tuple[int, int]]] = {}
    errors: list[dict[str, str]] = []
    targetless_hunk_count = 0
    for item in considered:
        path = str(item["path"])
        diff_paths = [path]
        previous_path = item.get("previous_path")
        if (
            str(item.get("status", "")).startswith("R")
            and isinstance(previous_path, str)
        ):
            diff_paths = [previous_path, path]
        rc, patch, err = _repoground_git(
            repo_path,
            [
                "diff",
                "--unified=0",
                "--find-renames",
                "--no-color",
                "--no-ext-diff",
                base_commit,
                target_commit,
                "--",
                *diff_paths,
            ],
        )
        if rc != 0:
            errors.append({"path": path, "reason": err or f"git_diff_rc_{rc}"})
            continue
        ranges: list[tuple[int, int]] = []
        for line in patch.splitlines():
            match = _REPOGROUND_DIFF_HUNK_RE.match(line)
            if match is None:
                continue
            start = int(match.group(1))
            count = int(match.group(2) or "1")
            if count:
                ranges.append((start, start + count - 1))
            else:
                targetless_hunk_count += 1
        if ranges:
            ranges_by_path[path] = ranges
    return ranges_by_path, {
        "python_changed_path_count": len(all_python_changes),
        "python_considered_path_count": len(considered),
        "python_omitted_path_count": max(0, len(python_changes) - len(considered)),
        "deleted_python_path_count": deleted_python_path_count,
        "hunk_path_count": len(ranges_by_path),
        "targetless_hunk_count": targetless_hunk_count,
        "errors": errors,
    }


def _repoground_diff_local_symbols(
    repo_path: Path,
    base_commit: str,
    target_commit: str,
    changes: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    ranges_by_path, metadata = _repoground_target_hunk_ranges(
        repo_path, base_commit, target_commit, changes
    )
    candidates_by_path: dict[str, list[dict[str, Any]]] = {}
    errors = list(metadata["errors"])
    for path, ranges in sorted(ranges_by_path.items()):
        rc, source_text, err = _repoground_git(
            repo_path,
            ["show", f"{target_commit}:{path}"],
            preserve_stdout=True,
        )
        if rc != 0:
            errors.append({"path": path, "reason": err or f"git_show_rc_{rc}"})
            continue
        try:
            tree = ast.parse(source_text, filename=path)
        except (SyntaxError, ValueError, TypeError) as exc:
            errors.append({"path": path, "reason": type(exc).__name__})
            continue

        parents: dict[ast.AST, ast.AST] = {}
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                parents[child] = parent

        matches: list[tuple[int, int, int, str, dict[str, Any]]] = []
        for node in ast.walk(tree):
            if not isinstance(
                node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
            ):
                continue
            definition_start = int(node.lineno)
            syntax_start = definition_start
            if node.decorator_list:
                syntax_start = min(
                    syntax_start,
                    *(
                        int(decorator.lineno)
                        for decorator in node.decorator_list
                        if hasattr(decorator, "lineno")
                    ),
                )
            end = int(getattr(node, "end_lineno", node.lineno))
            overlaps = [
                range_start
                for range_start, range_end in ranges
                if syntax_start <= range_end and end >= range_start
            ]
            if not overlaps:
                continue

            scope: list[str] = []
            parent = parents.get(node)
            while parent is not None:
                if isinstance(
                    parent, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
                ):
                    scope.append(parent.name)
                parent = parents.get(parent)
            qualified_name = ".".join([*reversed(scope), node.name])
            kind = (
                "class"
                if isinstance(node, ast.ClassDef)
                else "async_function"
                if isinstance(node, ast.AsyncFunctionDef)
                else "function"
            )
            item = {
                "kind": kind,
                "name": node.name,
                "qualified_name": qualified_name,
                "path": path,
                "start_line": definition_start,
                "end_line": end,
                "range_ref": f"file:{path}#L{definition_start}-L{end}",
                "evidence_type": "git_diff_target_overlap",
                "authority": "target_git_tree_ast",
            }
            matches.append(
                (
                    min(overlaps),
                    end - definition_start,
                    definition_start,
                    qualified_name,
                    item,
                )
            )
        if matches:
            matches.sort(key=lambda value: value[:4])
            candidates_by_path[path] = [value[4] for value in matches]

    selected: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int, int]] = set()

    def add(item: dict[str, Any]) -> None:
        key = (
            str(item["path"]),
            str(item["qualified_name"]),
            int(item["start_line"]),
            int(item["end_line"]),
        )
        if (
            key not in seen
            and len(selected) < _REPOGROUND_DIFF_LOCALITY_MAX_SYMBOLS
        ):
            seen.add(key)
            selected.append(item)

    for path in sorted(candidates_by_path):
        add(candidates_by_path[path][0])
    for path in sorted(candidates_by_path):
        for item in candidates_by_path[path][1:]:
            add(item)

    omitted = int(metadata["python_omitted_path_count"])
    deleted_paths = int(metadata["deleted_python_path_count"])
    targetless_hunks = int(metadata["targetless_hunk_count"])
    metadata.update(
        {
            "schema_version": 1,
            "status": (
                "partial"
                if errors or omitted or deleted_paths or targetless_hunks
                else "available"
            ),
            "authority": "target_git_tree_ast_and_name_status",
            "language_scope": ["python"],
            "target_commit": target_commit,
            "target_symbol_count": len(selected),
            "changed_test_path_count": len(
                _repoground_changed_test_candidates(changes)
            ),
            "errors": errors[:8],
            "does_not_establish": [
                "non_python_symbol_locality",
                "deleted_python_symbol_locality",
                "pure_deletion_symbol_locality",
                "runtime_reachability",
                "test_sufficiency",
                "complete_change_impact",
            ],
        }
    )
    return selected, metadata


def _repoground_changed_test_candidates(
    changes: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    return [
        {
            "path": str(item["path"]),
            "evidence_type": "changed_test_path",
            "change_status": str(item.get("status", "")),
        }
        for item in changes
        if isinstance(item.get("path"), str)
        and _repoground_path_looks_like_test(str(item["path"]))
    ]


def _repoground_prioritize_related_tests(
    changes: list[dict[str, Any]], impact_tests: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    ordered = _repoground_changed_test_candidates(changes)
    changed_paths = {
        str(item["path"]) for item in ordered if isinstance(item.get("path"), str)
    }
    return [
        *ordered,
        *[
            item
            for item in impact_tests
            if not isinstance(item.get("path"), str)
            or str(item["path"]) not in changed_paths
        ],
    ]


def _repoground_merge_target_symbols(
    diff_symbols: list[dict[str, Any]],
    impact_symbols: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    ordered: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int, int]] = set()
    for item in [*diff_symbols, *impact_symbols]:
        key = (
            str(item.get("path", "")),
            str(item.get("qualified_name") or item.get("name") or ""),
            int(item.get("start_line", 0) or 0),
            int(item.get("end_line", 0) or 0),
        )
        if key not in seen:
            seen.add(key)
            ordered.append(item)
    return ordered


def _repoground_dirty_overlay(repo_path: Path) -> dict[str, Any]:
    rc, status, err = _repoground_git(repo_path, ["status", "--porcelain=v1", "--untracked-files=normal"])
    entries = [line for line in status.splitlines() if line]
    return {
        "available": rc == 0,
        "dirty": bool(entries) if rc == 0 else None,
        "entry_count": len(entries) if rc == 0 else None,
        "status_sha256": hashlib.sha256(status.encode("utf-8")).hexdigest() if rc == 0 else None,
        "included_in_revision_diff": False,
        "error": err or None if rc != 0 else None,
    }


def _repoground_agent_impact_context(
    manifest_path: Path,
    *,
    changed_paths: list[str],
    max_items: int,
    expected_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    return _repoground_core_json(
        "agent_impact_context",
        manifest_path,
        {
            "changed_paths": changed_paths,
            "mode": "impact",
            "max_items": max_items,
            "include_query_context": True,
        },
        expected_manifest_sha256=expected_manifest_sha256,
    )


def _repoground_manifest_surface_metadata(
    manifest_path: Path,
    *,
    expected_manifest_sha256: str | None = None,
) -> dict[str, dict[str, Any]]:
    data = _ensure_regular_text_file(manifest_path, 2_000_000)
    observed_sha256 = hashlib.sha256(data).hexdigest()
    if (
        expected_manifest_sha256 is not None
        and observed_sha256
        != _validate_sha256(
            expected_manifest_sha256,
            "expected_manifest_sha256",
        )
    ):
        raise ValueError("selected RepoGround publication changed before surface read")
    try:
        manifest = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(
            f"Invalid RepoGround JSON artifact: {manifest_path.name}"
        ) from exc
    if not isinstance(manifest, dict):
        raise ValueError(
            f"RepoGround artifact must be a JSON object: {manifest_path.name}"
        )
    roles = {
        "agent_entry_manifest",
        "pr_delta_cards_jsonl",
        "citation_map_jsonl",
        "python_symbol_index_json",
        "python_call_graph_json",
        "architecture_graph_json",
        "relation_cards_jsonl",
    }
    result: dict[str, dict[str, Any]] = {}
    for artifact in manifest.get("artifacts", []):
        if not isinstance(artifact, dict) or artifact.get("role") not in roles:
            continue
        role = str(artifact["role"])
        result[role] = {
            key: artifact.get(key)
            for key in (
                "role",
                "path",
                "bytes",
                "sha256",
                "contract",
                "authority",
                "risk_class",
            )
            if artifact.get(key) is not None
        }
    return dict(sorted(result.items()))


def _repoground_authority_rules(preflight: dict[str, Any]) -> list[dict[str, Any]]:
    required_reading = preflight.get("required_reading")
    if isinstance(required_reading, list):
        return [item for item in required_reading if isinstance(item, dict)]
    if not isinstance(required_reading, dict):
        return []
    rules: list[dict[str, Any]] = []
    for group, priority in (
        ("missing_required", 400),
        ("required", 300),
        ("missing_recommended", 200),
        ("recommended", 100),
    ):
        roles = required_reading.get(group)
        if not isinstance(roles, list):
            continue
        for role in roles:
            if isinstance(role, str) and role:
                rules.append(
                    {
                        "artifact_role": role,
                        "requirement": group,
                        "authority": "required_reading_protocol",
                        "priority": priority,
                    }
                )
    rules.sort(key=lambda item: (-int(item["priority"]), str(item["artifact_role"])))
    return rules


def _repoground_gate_evidence(
    preflight: dict[str, Any], bundle_status: dict[str, Any]
) -> list[dict[str, Any]]:
    gates = [
        {
            "gate": "agent_consumption_preflight",
            "status": preflight.get("status", "unknown"),
            "authority": "repoground_preflight",
        }
    ]
    for key in ("post_emit_health", "bundle_surface_validation", "output_health"):
        value = bundle_status.get(key)
        if isinstance(value, dict):
            gates.append(
                {
                    "gate": key,
                    "status": value.get("status", value.get("verdict", "unknown")),
                    "authority": "bundle_status",
                }
            )
    return gates


def _repoground_json_bytes(value: Any) -> int:
    return len(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


_REPOGROUND_CONTEXT_LANE_CONFIG: dict[str, dict[str, int]] = {
    "direct_changes": {"priority": 100, "max_items": 16, "min_items": 1},
    "related_tests": {"priority": 95, "max_items": 8, "min_items": 1},
    "gate_evidence": {"priority": 90, "max_items": 6, "min_items": 1},
    "authority_ordered_rules": {"priority": 85, "max_items": 8, "min_items": 1},
    "target_symbols": {"priority": 80, "max_items": 8, "min_items": 1},
    "causal_relations": {"priority": 75, "max_items": 8, "min_items": 1},
    "recommended_first_reads": {"priority": 70, "max_items": 5, "min_items": 1},
    "supporting_context": {"priority": 65, "max_items": 5, "min_items": 1},
    "entrypoints": {"priority": 60, "max_items": 5, "min_items": 0},
    "live_ranges": {"priority": 55, "max_items": 5, "min_items": 1},
    "source_ranges": {"priority": 50, "max_items": 5, "min_items": 0},
    "citations": {"priority": 45, "max_items": 5, "min_items": 0},
    "entry_manifest": {"priority": 40, "max_items": 1, "min_items": 0},
    "pr_delta_cards": {"priority": 35, "max_items": 1, "min_items": 0},
    "gaps": {"priority": 30, "max_items": 8, "min_items": 1},
    "query_snippets": {"priority": 20, "max_items": 5, "min_items": 0},
}


def _repoground_dict_items(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def _repoground_context_lane_policy(
    lane_values: dict[str, list[Any]],
) -> tuple[
    list[tuple[str, list[Any]]],
    dict[str, int],
    dict[str, int],
    dict[str, int],
]:
    configured = set(_REPOGROUND_CONTEXT_LANE_CONFIG)
    supplied = set(lane_values)
    if supplied != configured:
        missing = sorted(configured - supplied)
        unknown = sorted(supplied - configured)
        raise RuntimeError(
            "RepoGround context lane configuration mismatch: "
            f"missing={missing}, unknown={unknown}"
        )
    lane_order = sorted(
        _REPOGROUND_CONTEXT_LANE_CONFIG,
        key=lambda name: (-_REPOGROUND_CONTEXT_LANE_CONFIG[name]["priority"], name),
    )
    lanes = [(name, lane_values[name]) for name in lane_order]
    limits = {
        name: _REPOGROUND_CONTEXT_LANE_CONFIG[name]["max_items"] for name in lane_order
    }
    minimums = {
        name: _REPOGROUND_CONTEXT_LANE_CONFIG[name]["min_items"] for name in lane_order
    }
    priorities = {
        name: _REPOGROUND_CONTEXT_LANE_CONFIG[name]["priority"] for name in lane_order
    }
    return lanes, limits, minimums, priorities


def _repoground_budget_context(
    lanes: list[tuple[str, list[Any]]],
    limit: int,
    *,
    lane_item_limits: dict[str, int] | None = None,
    lane_min_items: dict[str, int] | None = None,
) -> tuple[dict[str, list[Any]], dict[str, dict[str, int]], int]:
    context: dict[str, list[Any]] = {}
    counts: dict[str, dict[str, int]] = {}
    limits = lane_item_limits or {}
    minimums = lane_min_items or {}
    considered_by_lane: dict[str, list[Any]] = {}
    for name, items in lanes:
        item_limit = limits.get(name)
        minimum = minimums.get(name, 0)
        if isinstance(item_limit, bool) or (
            isinstance(item_limit, int) and item_limit < 0
        ):
            raise ValueError(
                f"lane item limit for {name!r} must be a non-negative integer"
            )
        if isinstance(minimum, bool) or not isinstance(minimum, int) or minimum < 0:
            raise ValueError(
                f"lane minimum for {name!r} must be a non-negative integer"
            )
        considered = items[:item_limit] if isinstance(item_limit, int) else items
        considered_by_lane[name] = considered
        counts[name] = {
            "available": len(items),
            "considered": len(considered),
            "included": 0,
            "policy_omitted": len(items) - len(considered),
            "budget_omitted": len(considered),
        }

    used_bytes = _repoground_json_bytes(context)

    def append_if_fits(name: str, item: Any) -> bool:
        nonlocal used_bytes
        item_bytes = _repoground_json_bytes(item)
        if name in context:
            delta = item_bytes + (1 if context[name] else 0)
        else:
            delta = (
                (1 if context else 0)
                + _repoground_json_bytes(name)
                + 3
                + item_bytes
            )
        if used_bytes + delta > limit:
            return False
        context.setdefault(name, []).append(item)
        used_bytes += delta
        counts[name]["included"] += 1
        counts[name]["budget_omitted"] -= 1
        return True

    # Only lanes with an explicit minimum receive guaranteed coverage attempts. This
    # protects semantic essentials without letting low-priority metadata invert the
    # priority order merely because it happens to be non-empty.
    for name, _items in lanes:
        considered = considered_by_lane[name]
        minimum = min(minimums.get(name, 0), len(considered))
        for item in considered[:minimum]:
            if not append_if_fits(name, item):
                break

    # Spend the remaining budget in deterministic priority order. Within each lane we
    # retain prefix semantics: once the next item does not fit, later items are skipped.
    for name, _items in lanes:
        considered = considered_by_lane[name]
        included = counts[name]["included"]
        for item in considered[included:]:
            if not append_if_fits(name, item):
                break

    # Preserve the previous best-effort output shape for empty or excluded lanes, but
    # only after useful evidence has had a chance to consume the budget.
    for name, _items in lanes:
        if name in context:
            continue
        delta = (1 if context else 0) + _repoground_json_bytes(name) + 3
        if used_bytes + delta <= limit:
            context[name] = []
            used_bytes += delta

    exact_used_bytes = _repoground_json_bytes(context)
    if exact_used_bytes != used_bytes:
        raise RuntimeError(
            "RepoGround context byte accounting mismatch: "
            f"incremental={used_bytes}, exact={exact_used_bytes}"
        )
    return context, counts, exact_used_bytes


_REPOGROUND_PYTHON_CALL_GRAPH_SOURCE = "python_call_graph_json"


def _repoground_relation_uses_coherent_source(value: Any, source: str) -> bool:
    if not isinstance(value, dict):
        return False
    provenance = value.get("provenance")
    candidates = [value.get("freshness")]
    if isinstance(provenance, dict):
        candidates.append(provenance.get("relation"))
    return any(
        isinstance(candidate, dict)
        and candidate.get("source") == source
        and candidate.get("status") == "coherent"
        for candidate in candidates
    )


@mcp.tool(name="repoground_context_compose", annotations=READ_ANNOTATIONS)
def repoground_context_compose(
    repo: str,
    base_revision: str,
    target_revision: str,
    task_profile: str = "change_impact",
    context_budget_bytes: int = 12000,
    expected_diff_sha256: str | None = None,
    stem: str | None = None,
    query: str | None = None,
) -> dict[str, Any]:
    """Compose deterministic, diff-bound RepoGround change context under a hard payload budget."""
    _require_capability("bundle_registry")
    repo = _repoground_validate_repo(repo) or ""
    task_profile = _repoground_validate_task_profile(task_profile)
    base_revision = _repoground_validate_revision(base_revision, label="base_revision")
    target_revision = _repoground_validate_revision(target_revision, label="target_revision")
    if not isinstance(context_budget_bytes, int) or isinstance(context_budget_bytes, bool) or not 512 <= context_budget_bytes <= 100_000:
        raise ValueError("context_budget_bytes must be an integer between 512 and 100000")
    if expected_diff_sha256 is not None and (
        not isinstance(expected_diff_sha256, str)
        or not _REPOGROUND_SHA256_RE.fullmatch(expected_diff_sha256)
    ):
        raise ValueError("expected_diff_sha256 must be a lowercase SHA-256 hex digest")
    if query is not None and (not isinstance(query, str) or not query.strip() or len(query) > 500):
        raise ValueError("query must be a non-empty string up to 500 characters when provided")

    repo_path, pinned_publication = _repoground_working_repo(repo, stem)
    base_commit = _repoground_resolve_commit(repo_path, base_revision)
    target_commit = _repoground_resolve_commit(repo_path, target_revision)
    changes, diff_sha256 = _repoground_revision_changes(repo_path, base_commit, target_commit)
    dirty_overlay = _repoground_dirty_overlay(repo_path)
    change_identity = {
        "repo": repo,
        "base_revision": base_revision,
        "target_revision": target_revision,
        "base_commit": base_commit,
        "target_commit": target_commit,
        "diff_sha256": diff_sha256,
        "diff_binding_kind": "git_tree_delta_v1",
        "expected_diff_sha256": expected_diff_sha256,
        "diff_binding_verified": expected_diff_sha256 is None or expected_diff_sha256 == diff_sha256,
        "changed_path_count": len(changes),
    }
    blocked_context, blocked_lane_counts, blocked_used_bytes = _repoground_budget_context(
        [("direct_changes", changes)], context_budget_bytes
    )
    if expected_diff_sha256 is not None and expected_diff_sha256 != diff_sha256:
        return {
            "kind": "grabowski.repoground_context_compose",
            "schema_version": 1,
            "available": False,
            "status": "blocked",
            "reason": "diff_sha256_mismatch",
            "change_identity": change_identity,
            "dirty_overlay": dirty_overlay,
            "context": blocked_context,
            "context_budget": {
                "requested_bytes": context_budget_bytes,
                "effective_limit_bytes": context_budget_bytes,
                "used_bytes": blocked_used_bytes,
                "remaining_bytes": max(0, context_budget_bytes - blocked_used_bytes),
                "hard_limit_applies_to": "context",
                "lane_counts": blocked_lane_counts,
            },
            "retrieval_lanes": {"used": ["direct_changes"], "skipped": ["agent_impact", "query_context", "entry_manifest", "pr_delta_cards", "diff_locality", "symbol_navigation", "call_graph", "citation", "live_evidence"]},
            "stop_criteria": {"triggered": ["diff_sha256_mismatch"], "available": ["publication_unavailable", "impact_context_blocked", "budget_exhausted"]},
            "does_not_establish": ["truth", "completeness", "patch_correctness", "test_sufficiency", "merge_readiness", "runtime_behavior"],
        }

    if dirty_overlay.get("dirty") is not False:
        dirty_reason = (
            "dirty_worktree_unbound"
            if dirty_overlay.get("dirty") is True
            else "dirty_worktree_status_unavailable"
        )
        return {
            "kind": "grabowski.repoground_context_compose",
            "schema_version": 1,
            "available": False,
            "status": "unavailable",
            "reason": dirty_reason,
            "change_identity": change_identity,
            "dirty_overlay": dirty_overlay,
            "context": blocked_context,
            "context_budget": {
                "requested_bytes": context_budget_bytes,
                "effective_limit_bytes": context_budget_bytes,
                "used_bytes": blocked_used_bytes,
                "remaining_bytes": max(
                    0, context_budget_bytes - blocked_used_bytes
                ),
                "hard_limit_applies_to": "context",
                "lane_counts": blocked_lane_counts,
            },
            "retrieval_lanes": {
                "used": ["direct_changes"],
                "skipped": [
                    "agent_impact",
                    "query_context",
                    "entry_manifest",
                    "pr_delta_cards",
                    "diff_locality",
                    "symbol_navigation",
                    "call_graph",
                    "citation",
                    "live_evidence",
                ],
            },
            "fallback": {
                "mode": "live_fallback",
                "targeted_build_recommended": False,
                "live_fallback_allowed": True,
                "live_fallback_required": True,
            },
            "stop_criteria": {
                "triggered": [dirty_reason],
                "available": [
                    "diff_sha256_mismatch",
                    "publication_unavailable",
                    "impact_context_blocked",
                    "budget_exhausted",
                ],
            },
            "does_not_establish": [
                "dirty_worktree_identity",
                "truth",
                "completeness",
                "patch_correctness",
                "test_sufficiency",
                "merge_readiness",
                "runtime_behavior",
            ],
        }

    selection_token = (
        pinned_publication if pinned_publication is not None else stem
    )
    freshness, selected_stem, manifest_path, selection_error = (
        _repoground_selected_manifest_for_repo(
            repo,
            selection_token,
            expected_commits=(base_commit, target_commit),
        )
    )
    if selection_error is not None or manifest_path is None:
        return {
            "kind": "grabowski.repoground_context_compose",
            "schema_version": 1,
            "available": False,
            "status": "unavailable",
            "reason": (selection_error or {}).get("reason", "publication_unavailable"),
            "change_identity": change_identity,
            "dirty_overlay": dirty_overlay,
            "context": blocked_context,
            "context_budget": {
                "requested_bytes": context_budget_bytes,
                "effective_limit_bytes": context_budget_bytes,
                "used_bytes": blocked_used_bytes,
                "remaining_bytes": max(0, context_budget_bytes - blocked_used_bytes),
                "hard_limit_applies_to": "context",
                "lane_counts": blocked_lane_counts,
            },
            "retrieval_lanes": {"used": ["direct_changes"], "skipped": ["agent_impact", "query_context", "entry_manifest", "pr_delta_cards", "diff_locality", "symbol_navigation", "call_graph", "citation", "live_evidence"]},
            "stop_criteria": {"triggered": ["publication_unavailable"], "available": ["diff_sha256_mismatch", "impact_context_blocked", "budget_exhausted"]},
            "does_not_establish": ["truth", "completeness", "patch_correctness", "test_sufficiency", "merge_readiness", "runtime_behavior"],
        }

    selected_publication = (
        pinned_publication
        if pinned_publication is not None
        else _repoground_pin_publication_from_selection(
            manifest_path, selected_stem, freshness
        )
    )
    selected_publication = _RepoGroundPinnedPublication(
        manifest_path=selected_publication.manifest_path,
        manifest_sha256=selected_publication.manifest_sha256,
        stem=selected_publication.stem,
        publication_run_id=selected_publication.publication_run_id,
        expected_commits=(base_commit, target_commit),
    )
    changed_paths = [str(item["path"]) for item in changes]
    diff_local_symbols, diff_locality = _repoground_diff_local_symbols(
        repo_path, base_commit, target_commit, changes
    )
    effective_query = query.strip() if isinstance(query, str) else " ".join(changed_paths[:8]) or None
    baseline = repoground_context_pack(
        repo,
        task_profile=task_profile,
        stem=selected_publication,
        query=effective_query,
        k=min(max(len(changed_paths), 1), 10),
        max_snippets=_REPOGROUND_CONTEXT_LANE_CONFIG["query_snippets"]["max_items"],
    )
    if not baseline.get("available", False):
        baseline_reason = str(baseline.get("reason") or "publication_unavailable")
        return {
            "kind": "grabowski.repoground_context_compose",
            "schema_version": 1,
            "available": False,
            "status": "unavailable",
            "reason": baseline_reason,
            "change_identity": change_identity,
            "dirty_overlay": dirty_overlay,
            "freshness": baseline.get("freshness"),
            "context": blocked_context,
            "context_budget": {
                "requested_bytes": context_budget_bytes,
                "effective_limit_bytes": context_budget_bytes,
                "used_bytes": blocked_used_bytes,
                "remaining_bytes": max(
                    0, context_budget_bytes - blocked_used_bytes
                ),
                "hard_limit_applies_to": "context",
                "lane_counts": blocked_lane_counts,
            },
            "retrieval_lanes": {
                "used": ["direct_changes"],
                "skipped": [
                    "agent_impact",
                    "query_context",
                    "entry_manifest",
                    "pr_delta_cards",
                    "diff_locality",
                    "symbol_navigation",
                    "call_graph",
                    "citation",
                    "live_evidence",
                ],
            },
            "stop_criteria": {
                "triggered": ["publication_unavailable"],
                "available": [
                    "diff_sha256_mismatch",
                    "impact_context_blocked",
                    "budget_exhausted",
                ],
            },
            "does_not_establish": [
                "truth",
                "completeness",
                "patch_correctness",
                "test_sufficiency",
                "merge_readiness",
                "runtime_behavior",
            ],
        }
    baseline_bytes = _repoground_json_bytes(baseline)
    compact_target_bytes = max(1, (baseline_bytes * 2) // 3)
    effective_limit = min(context_budget_bytes, compact_target_bytes)
    impact = _repoground_agent_impact_context(
        manifest_path,
        changed_paths=changed_paths,
        max_items=min(max(len(changed_paths) * 4, 8), 50),
        expected_manifest_sha256=selected_publication.manifest_sha256,
    ) if changed_paths else {"status": "skipped", "gaps": []}
    surfaces = _repoground_manifest_surface_metadata(
        manifest_path,
        expected_manifest_sha256=selected_publication.manifest_sha256,
    )
    preflight = baseline.get("preflight") if isinstance(baseline.get("preflight"), dict) else {}
    bundle_status = baseline.get("bundle_status") if isinstance(baseline.get("bundle_status"), dict) else {}
    evidence = baseline.get("bounded_evidence") if isinstance(baseline.get("bounded_evidence"), dict) else {}
    authority_rules = _repoground_authority_rules(preflight)
    gate_evidence = _repoground_gate_evidence(preflight, bundle_status)
    impact_status = str(impact.get("status", "unknown"))
    causal_relations = _repoground_dict_items(impact.get("relations")) if isinstance(impact, dict) else []

    edit_context = impact.get("edit_context") if isinstance(impact, dict) and isinstance(impact.get("edit_context"), dict) else {}
    impact_related_tests = (
        _repoground_dict_items(impact.get("related_tests"))
        if isinstance(impact, dict)
        else []
    )
    impact_target_symbols = (
        _repoground_dict_items(impact.get("target_symbols"))
        if isinstance(impact, dict)
        else []
    )
    related_tests = _repoground_prioritize_related_tests(changes, impact_related_tests)
    target_symbols = _repoground_merge_target_symbols(
        diff_local_symbols, impact_target_symbols
    )
    lane_values: dict[str, list[Any]] = {
        "direct_changes": changes,
        "related_tests": related_tests,
        "gate_evidence": gate_evidence,
        "authority_ordered_rules": authority_rules,
        "entry_manifest": [surfaces["agent_entry_manifest"]] if "agent_entry_manifest" in surfaces else [],
        "pr_delta_cards": [surfaces["pr_delta_cards_jsonl"]] if "pr_delta_cards_jsonl" in surfaces else [],
        "target_symbols": target_symbols,
        "causal_relations": causal_relations,
        "live_ranges": _repoground_dict_items(evidence.get("ranges")),
        "citations": [{"citation_id": item} for item in evidence.get("citation_ids", []) if isinstance(item, str)] if isinstance(evidence.get("citation_ids"), list) else [],
        "gaps": _repoground_dict_items(impact.get("gaps")) if isinstance(impact, dict) else [],
        "entrypoints": _repoground_dict_items(impact.get("entrypoints")) if isinstance(impact, dict) else [],
        "recommended_first_reads": _repoground_dict_items(edit_context.get("recommended_first_reads")),
        "supporting_context": _repoground_dict_items(impact.get("supporting_context")) if isinstance(impact, dict) else [],
        "source_ranges": _repoground_dict_items(impact.get("source_ranges")) if isinstance(impact, dict) else [],
        "query_snippets": _repoground_dict_items(evidence.get("snippets")),
    }
    lanes, lane_item_limits, lane_min_items, lane_priorities = _repoground_context_lane_policy(lane_values)
    context, lane_counts, used_bytes = _repoground_budget_context(
        lanes,
        effective_limit,
        lane_item_limits=lane_item_limits,
        lane_min_items=lane_min_items,
    )
    used = ["direct_changes"]
    if impact_status not in {"skipped", "unavailable", "unknown"}:
        used.append("agent_impact")
    if effective_query and baseline.get("available"):
        used.append("query_context")
    context_target_symbols = _repoground_dict_items(context.get("target_symbols"))
    if any(
        item.get("evidence_type") == "git_diff_target_overlap"
        for item in context_target_symbols
    ):
        used.append("diff_locality")
    if any(
        item.get("evidence_type") != "git_diff_target_overlap"
        for item in context_target_symbols
    ):
        used.append("symbol_navigation")
    call_graph_used = any(
        _repoground_relation_uses_coherent_source(
            relation, _REPOGROUND_PYTHON_CALL_GRAPH_SOURCE
        )
        for relation in _repoground_dict_items(context.get("causal_relations"))
    )
    if call_graph_used:
        used.append("call_graph")
    if context.get("citations"):
        used.append("citation")
    if context.get("live_ranges"):
        used.append("live_evidence")
    if context.get("entry_manifest"):
        used.append("entry_manifest")
    if context.get("pr_delta_cards"):
        used.append("pr_delta_cards")
    all_lanes = [
        "direct_changes",
        "agent_impact",
        "query_context",
        "entry_manifest",
        "pr_delta_cards",
        "diff_locality",
        "symbol_navigation",
        "call_graph",
        "citation",
        "live_evidence",
    ]
    skipped = [name for name in all_lanes if name not in used]
    triggered: list[str] = []
    if impact_status == "blocked":
        triggered.append("impact_context_blocked")
    budget_exhausted_lanes = [
        name for name, value in lane_counts.items() if value["budget_omitted"] > 0
    ]
    policy_limited_lanes = [
        name for name, value in lane_counts.items() if value["policy_omitted"] > 0
    ]
    if budget_exhausted_lanes:
        triggered.append("budget_exhausted")
    return {
        "kind": "grabowski.repoground_context_compose",
        "schema_version": 1,
        "available": True,
        "status": "available" if not triggered else "degraded",
        "repo": repo,
        "task_profile": task_profile,
        "stem": selected_stem,
        "change_identity": change_identity,
        "dirty_overlay": dirty_overlay,
        "freshness": freshness,
        "diff_locality": diff_locality,
        "context_budget": {
            "requested_bytes": context_budget_bytes,
            "effective_limit_bytes": effective_limit,
            "used_bytes": used_bytes,
            "remaining_bytes": max(0, effective_limit - used_bytes),
            "hard_limit_applies_to": "context",
            "lane_counts": lane_counts,
        },
        "compactness": {
            "general_context_pack_bytes": baseline_bytes,
            "target_max_ratio": 0.666667,
            "target_max_bytes": compact_target_bytes,
            "composed_context_bytes": used_bytes,
            "smaller_than_general_context_pack": used_bytes < baseline_bytes,
            "ratio": round(used_bytes / baseline_bytes, 6) if baseline_bytes else None,
        },
        "sampling_policy": {
            "kind": "deterministic_priority_lane_caps_v2",
            "allocation_strategy": "minimum_coverage_then_priority_fill_v1",
            "lane_item_limits": lane_item_limits,
            "lane_min_items": lane_min_items,
            "lane_order_used": [name for name, _items in lanes],
            "effective_priorities": lane_priorities,
            "policy_limited_lanes": policy_limited_lanes,
            "budget_exhausted_lanes": budget_exhausted_lanes,
            "does_not_establish": ["complete_lane_coverage", "all_relevant_context_used"],
        },
        "context": context,
        "retrieval_lanes": {"used": used, "skipped": skipped},
        "source_surfaces": surfaces,
        "stop_criteria": {
            "triggered": triggered,
            "available": ["diff_sha256_mismatch", "publication_unavailable", "impact_context_blocked", "budget_exhausted"],
        },
        "does_not_establish": [
            "truth",
            "completeness",
            "patch_correctness",
            "test_sufficiency",
            "test_coverage",
            "review_completeness",
            "merge_readiness",
            "runtime_behavior",
            "regression_absence",
        ],
    }


_REPOGROUND_AGENT_HANDOFF_OPERATIONS = frozenset(
    {"change_impact", "find_relevant_tests", "ground_claim"}
)
_REPOGROUND_AGENT_HANDOFF_RETRIEVAL_MODES = frozenset(
    {"native_live_tools", "repoground_context", "combined", "no_additional_retrieval"}
)
_REPOGROUND_AGENT_HANDOFF_NATIVE_TOOLS: dict[str, tuple[str, ...]] = {
    "change_impact": ("grabowski_git_status", "grabowski_git_show", "grabowski_git_diff"),
    "find_relevant_tests": ("grabowski_git_diff", "grabowski_read_text", "grabowski_list_directory"),
    "ground_claim": ("grabowski_read_text", "grabowski_git_show", "grabowski_git_status"),
}


@mcp.tool(name="repoground_agent_handoff", annotations=READ_ANNOTATIONS)
def repoground_agent_handoff(
    repo: str,
    operation: str,
    retrieval_mode: str,
    base_revision: str | None = None,
    target_revision: str | None = None,
    claim: str | None = None,
    context_budget_bytes: int = 12000,
    expected_diff_sha256: str | None = None,
    stem: str | None = None,
    query: str | None = None,
) -> dict[str, Any]:
    """Build one explicit read-only agent handoff without choosing a retrieval mode implicitly."""
    _require_capability("bundle_registry")
    repo = _repoground_validate_repo(repo) or ""
    if operation not in _REPOGROUND_AGENT_HANDOFF_OPERATIONS:
        raise ValueError(
            "operation must be one of: change_impact, find_relevant_tests, ground_claim"
        )
    if retrieval_mode not in _REPOGROUND_AGENT_HANDOFF_RETRIEVAL_MODES:
        raise ValueError(
            "retrieval_mode must be one of: native_live_tools, repoground_context, "
            "combined, no_additional_retrieval"
        )

    normalized_base: str | None = None
    normalized_target: str | None = None
    normalized_claim: str | None = None
    if operation in {"change_impact", "find_relevant_tests"}:
        if claim is not None:
            raise ValueError("claim is only valid for ground_claim")
        if not isinstance(base_revision, str) or not base_revision.strip():
            raise ValueError(f"base_revision is required for {operation}")
        if not isinstance(target_revision, str) or not target_revision.strip():
            raise ValueError(f"target_revision is required for {operation}")
        normalized_base = base_revision.strip()
        normalized_target = target_revision.strip()
    elif operation == "ground_claim":
        if base_revision is not None or target_revision is not None:
            raise ValueError("base_revision and target_revision are not valid for ground_claim")
        if expected_diff_sha256 is not None:
            raise ValueError("expected_diff_sha256 is not valid for ground_claim")
        if query is not None:
            raise ValueError("query is not valid for ground_claim; use claim")
        if not isinstance(claim, str) or not claim.strip() or len(claim.strip()) > 500:
            raise ValueError(
                "claim must be a non-empty string up to 500 characters for ground_claim"
            )
        normalized_claim = claim.strip()

    routes: list[dict[str, Any]] = []
    use_repoground = retrieval_mode in {"repoground_context", "combined"}
    use_native = retrieval_mode in {"native_live_tools", "combined"}

    if use_repoground:
        if operation in {"change_impact", "find_relevant_tests"}:
            assert normalized_base is not None and normalized_target is not None
            evidence = repoground_context_compose(
                repo,
                normalized_base,
                normalized_target,
                task_profile="change_impact",
                context_budget_bytes=context_budget_bytes,
                expected_diff_sha256=expected_diff_sha256,
                stem=stem,
                query=query,
            )
            tool_name = "repoground_context_compose"
        else:
            assert normalized_claim is not None
            evidence = repoground_context_pack(
                repo,
                task_profile="basic_repo_question",
                stem=stem,
                query=normalized_claim,
            )
            tool_name = "repoground_context_pack"
        routes.append(
            {
                "kind": "repoground_context",
                "tool": tool_name,
                "executed": True,
                "authority": "bounded_published_repository_evidence",
                "repoground_evidence": evidence,
            }
        )

    if use_native:
        routes.append(
            {
                "kind": "native_live_tools",
                "tools": list(_REPOGROUND_AGENT_HANDOFF_NATIVE_TOOLS[operation]),
                "executed": False,
                "authority": "live_repository_readback",
            }
        )

    return {
        "kind": "grabowski.repoground_agent_handoff",
        "schema_version": 1,
        "repo": repo,
        "operation": operation,
        "retrieval_mode": retrieval_mode,
        "routes": routes,
        "routing_contract": {
            "selection": "caller_explicit",
            "automatic_selection": False,
            "default_route": None,
            "global_repoground_promotion": False,
        },
        "mutation_boundary": {
            "writes": [],
            "read_paths_do_not_refresh": True,
        },
        "does_not_establish": [
            "truth",
            "completeness",
            "patch_correctness",
            "test_sufficiency",
            "test_coverage",
            "review_completeness",
            "merge_readiness",
            "runtime_behavior",
            "regression_absence",
            "global_repoground_routing_authority",
        ],
    }


def _repoground_validate_navigation_input(
    *,
    name: str,
    path: str | None,
    k: int,
) -> tuple[str, str | None, int]:
    if (
        not isinstance(name, str)
        or not name.strip()
        or len(name) > 500
        or "\x00" in name
    ):
        raise ValueError("name must be a bounded non-empty string")
    if path is not None:
        parts = path.split("/") if isinstance(path, str) else []
        if (
            not isinstance(path, str)
            or not path
            or len(path) > 2048
            or "\x00" in path
            or "\\" in path
            or path.startswith("/")
            or any(part in {"", ".", ".."} for part in parts)
        ):
            raise ValueError("path must be a normalized repository-relative POSIX path")
    if not isinstance(k, int) or isinstance(k, bool) or not 1 <= k <= 200:
        raise ValueError("k must be an integer between 1 and 200")
    return name.strip(), path, k


def _repoground_navigation_unavailable(
    *,
    tool: str,
    repo: str,
    stem: str | None,
    freshness: dict[str, Any],
    selection_error: dict[str, Any],
) -> dict[str, Any]:
    return {
        "kind": f"grabowski.{tool}",
        "schema_version": 1,
        "repo": repo,
        "stem": stem,
        "available": False,
        "status": "unavailable",
        "freshness": freshness,
        "reason": selection_error.get("reason"),
        "bundle_repo": selection_error.get("bundle_repo"),
        "result": None,
        "mutation_boundary": {"writes": [], "read_paths_do_not_refresh": True},
        "does_not_establish": [
            "complete_call_graph",
            "runtime_reachability",
            "repo_understood",
            "claims_true",
            "runtime_correctness",
        ],
    }


def _repoground_navigation_response(
    *,
    tool: str,
    repo: str,
    stem: str,
    freshness: dict[str, Any],
    result: dict[str, Any],
) -> dict[str, Any]:
    status = result.get("status", "unknown")
    return {
        "kind": f"grabowski.{tool}",
        "schema_version": 1,
        "repo": repo,
        "stem": stem,
        "available": status == "available",
        "status": status,
        "freshness": freshness,
        "result": result,
        "mutation_boundary": result.get("mutation_boundary")
        or {"writes": [], "read_paths_do_not_refresh": True},
        "does_not_establish": result.get("does_not_establish")
        or [
            "complete_call_graph",
            "runtime_reachability",
            "repo_understood",
            "claims_true",
            "runtime_correctness",
        ],
    }


@mcp.tool(name="repoground_find_symbol", annotations=READ_ANNOTATIONS)
def repoground_find_symbol(
    repo: str,
    name: str,
    stem: str | None = None,
    kind: str | None = None,
    path: str | None = None,
    k: int = 25,
) -> dict[str, Any]:
    """Find bounded Python symbol definitions in an existing RepoGround bundle."""
    _require_capability("bundle_registry")
    repo = _repoground_validate_repo(repo) or ""
    name, path, k = _repoground_validate_navigation_input(name=name, path=path, k=k)
    if kind is not None and kind not in {"class", "function", "async_function"}:
        raise ValueError("kind must be class, function, async_function, or null")
    freshness, selected_stem, manifest_path, selection_error = (
        _repoground_selected_manifest_for_repo(repo, stem)
    )
    if selection_error is not None:
        return _repoground_navigation_unavailable(
            tool="repoground_find_symbol",
            repo=repo,
            stem=selected_stem,
            freshness=freshness,
            selection_error=selection_error,
        )
    assert isinstance(manifest_path, Path)
    assert isinstance(selected_stem, str)
    expected_manifest_sha256 = _repoground_expected_manifest_sha256(freshness)
    result = _repoground_find_symbol(
        manifest_path,
        name=name,
        kind=kind,
        path=path,
        k=k,
        expected_manifest_sha256=expected_manifest_sha256,
    )
    return _repoground_navigation_response(
        tool="repoground_find_symbol",
        repo=repo,
        stem=selected_stem,
        freshness=freshness,
        result=result,
    )


@mcp.tool(name="repoground_get_callers", annotations=READ_ANNOTATIONS)
def repoground_get_callers(
    repo: str,
    name: str,
    stem: str | None = None,
    path: str | None = None,
    k: int = 25,
) -> dict[str, Any]:
    """Return S1 callers and separately visible unresolved references."""
    _require_capability("bundle_registry")
    repo = _repoground_validate_repo(repo) or ""
    name, path, k = _repoground_validate_navigation_input(name=name, path=path, k=k)
    freshness, selected_stem, manifest_path, selection_error = (
        _repoground_selected_manifest_for_repo(repo, stem)
    )
    if selection_error is not None:
        return _repoground_navigation_unavailable(
            tool="repoground_get_callers",
            repo=repo,
            stem=selected_stem,
            freshness=freshness,
            selection_error=selection_error,
        )
    assert isinstance(manifest_path, Path)
    assert isinstance(selected_stem, str)
    expected_manifest_sha256 = _repoground_expected_manifest_sha256(freshness)
    result = _repoground_get_callers(
        manifest_path,
        name=name,
        path=path,
        k=k,
        expected_manifest_sha256=expected_manifest_sha256,
    )
    return _repoground_navigation_response(
        tool="repoground_get_callers",
        repo=repo,
        stem=selected_stem,
        freshness=freshness,
        result=result,
    )


@mcp.tool(name="repoground_get_callees", annotations=READ_ANNOTATIONS)
def repoground_get_callees(
    repo: str,
    name: str,
    stem: str | None = None,
    path: str | None = None,
    k: int = 25,
) -> dict[str, Any]:
    """Return S1 callees while retaining S0 call sites separately."""
    _require_capability("bundle_registry")
    repo = _repoground_validate_repo(repo) or ""
    name, path, k = _repoground_validate_navigation_input(name=name, path=path, k=k)
    freshness, selected_stem, manifest_path, selection_error = (
        _repoground_selected_manifest_for_repo(repo, stem)
    )
    if selection_error is not None:
        return _repoground_navigation_unavailable(
            tool="repoground_get_callees",
            repo=repo,
            stem=selected_stem,
            freshness=freshness,
            selection_error=selection_error,
        )
    assert isinstance(manifest_path, Path)
    assert isinstance(selected_stem, str)
    expected_manifest_sha256 = _repoground_expected_manifest_sha256(freshness)
    result = _repoground_get_callees(
        manifest_path,
        name=name,
        path=path,
        k=k,
        expected_manifest_sha256=expected_manifest_sha256,
    )
    return _repoground_navigation_response(
        tool="repoground_get_callees",
        repo=repo,
        stem=selected_stem,
        freshness=freshness,
        result=result,
    )


@mcp.tool(name="grip_list", annotations=READ_ANNOTATIONS)
def grip_list(profile: str = "operator") -> dict[str, Any]:
    """Return the first-class allowed Grabowski grip surface."""
    _require_capability("file_read")
    result = grabowski_grips.grip_list(profile)
    result["session_profile"] = _session_profile_contract()
    return result


def _captain_audit_action_material(parameters: dict[str, Any]) -> dict[str, Any]:
    actions = parameters.get("actions")
    action = actions[0] if isinstance(actions, list) and len(actions) == 1 and isinstance(actions[0], dict) else {}
    target = action.get("target") if isinstance(action.get("target"), dict) else {}
    context = parameters.get("execution_intent", {}).get("context") if isinstance(parameters.get("execution_intent"), dict) else None
    return {
        "action": action.get("action"),
        "target_sha256": grabowski_grips.sha256_json(target),
        "target_repo": target.get("repo") or target.get("repository"),
        "target_pr": target.get("pr") or target.get("pull_request"),
        "expected_head": parameters.get("expected_head") or target.get("expected_head") or target.get("head_sha"),
        "expected_base": parameters.get("expected_base") or target.get("base"),
        "expected_base_sha": parameters.get("expected_base_sha") or target.get("expected_base_sha"),
        "context_sha256": grabowski_grips.sha256_json(context if isinstance(context, dict) else {}),
        "request_sha256": grabowski_merge_guard.captain_request_sha256(parameters),
    }


def _captain_audit_execution_result_material(
    result: dict[str, Any], *, action: str | None
) -> dict[str, Any]:
    material: dict[str, Any] = {
        "status": result.get("status") or result.get("receipt", {}).get("status"),
        "receipt_sha256": result.get("receipt_sha256")
        or result.get("receipt", {}).get("receipt_sha256"),
        "output_sha256": result.get("receipt", {}).get("output_sha256"),
    }
    if action != "pr-merge":
        return material

    output = result.get("output")
    executions = output.get("executions") if isinstance(output, dict) else None
    execution = (
        executions[0]
        if isinstance(executions, list)
        and len(executions) == 1
        and isinstance(executions[0], dict)
        else None
    )
    if execution is None or execution.get("action") != "pr-merge":
        raise RuntimeError(
            "Captain pr-merge audit completion lacks canonical execution evidence"
        )

    execution_invoked = execution.get("execution_invoked") is True
    dispatch_succeeded = (
        execution_invoked
        and execution.get("execution_attempted") is True
        and execution.get("command_returned") is True
        and execution.get("merge_returncode") == 0
    )
    verification_passed = execution.get("verification_passed") is True
    remote_mutation_observed = execution.get("remote_mutation_observed") is True
    merge_completion_verified = execution.get("merge_completion_verified") is True
    merge_queued = execution.get("merge_queued") is True
    viewed = execution.get("verified_pr")
    observed_merge_sha = (
        grabowski_grips._captain_merge_commit_oid(viewed)
        if merge_completion_verified and isinstance(viewed, dict)
        else None
    )
    post_merge_reconciliation = execution.get("post_merge_reconciliation")
    if (
        observed_merge_sha is None
        and merge_completion_verified
        and isinstance(post_merge_reconciliation, dict)
        and post_merge_reconciliation.get("status")
        == "verified_base_mutation_pr_metadata_unsettled"
        and post_merge_reconciliation.get("errors") in (None, [])
    ):
        reconciled_merge_sha = post_merge_reconciliation.get("merge_sha")
        if (
            isinstance(reconciled_merge_sha, str)
            and re.fullmatch(r"[0-9a-f]{40}", reconciled_merge_sha.lower())
            is not None
        ):
            observed_merge_sha = reconciled_merge_sha.lower()
    external = execution.get("external_merge_reconciliation")
    external_merge_observed = (
        isinstance(external, dict)
        and external.get("external_merge_observed") is True
        and external.get("dispatch_called") is False
    ) or (not execution_invoked and merge_completion_verified)

    if (
        dispatch_succeeded
        and verification_passed
        and remote_mutation_observed
        and merge_completion_verified
        and observed_merge_sha is not None
        and not external_merge_observed
    ):
        provenance_mode = "captain_dispatch_verified"
    elif (
        not execution_invoked
        and verification_passed
        and remote_mutation_observed
        and merge_completion_verified
        and observed_merge_sha is not None
        and external_merge_observed
    ):
        provenance_mode = "external_merge_reconciled"
    elif (
        verification_passed
        and merge_queued
        and not merge_completion_verified
        and observed_merge_sha is None
        and not external_merge_observed
        and (
            execution_invoked
            or (
                execution.get("preflight_passed") is True
                and execution.get("duplicate_dispatch_prevented") is True
                and isinstance(execution.get("merge_queue_entry"), dict)
                and isinstance(execution["merge_queue_entry"].get("id"), str)
                and 1 <= len(execution["merge_queue_entry"]["id"]) <= 256
                and execution.get("execution_attempted") is False
                and not remote_mutation_observed
                and execution.get("merge_queue_reconciliation")
                in {"already_queued_before_dispatch", "queued_during_dispatch_guard"}
            )
        )
    ):
        # A verified queue that Captain deliberately did not dispatch again
        # still needs the same durable completion watcher. Do not permit an
        # unverified queue, an external merge, or an ambiguous guard outcome.
        provenance_mode = "captain_queue_dispatch_pending"
    else:
        provenance_mode = "unverified"

    material.update(
        {
            "provenance_schema_version": 2,
            "execution_invoked": execution_invoked,
            "dispatch_succeeded": dispatch_succeeded,
            "verification_passed": verification_passed,
            "remote_mutation_observed": remote_mutation_observed,
            "merge_completion_verified": merge_completion_verified,
            "merge_queued": merge_queued,
            "external_merge_observed": external_merge_observed,
            "observed_merge_sha": observed_merge_sha,
            "provenance_mode": provenance_mode,
        }
    )
    if provenance_mode == "captain_queue_dispatch_pending" and not execution_invoked:
        # Preserve the concrete verified duplicate-prevention evidence in
        # the immutable digest-bound completion audit. The Saga validator
        # must not infer it from a queue flag alone.
        material["verified_duplicate_queue"] = {
            "preflight_passed": True,
            "duplicate_dispatch_prevented": True,
            "queue_entry_id": execution["merge_queue_entry"]["id"],
            "merge_queue_reconciliation": execution["merge_queue_reconciliation"],
        }
    return material


def _append_verified_captain_audit(record: dict[str, Any]) -> dict[str, Any]:
    record_sha256 = _append_audit_with_digest(record)
    if not isinstance(record_sha256, str) or not re.fullmatch(
        r"[0-9a-f]{64}", record_sha256
    ):
        raise RuntimeError("captain audit append digest unavailable")
    return {
        "audit_chain_valid": True,
        "audit_record_sha256": record_sha256,
    }


def _append_verified_captain_completion_audit(
    record: dict[str, Any],
) -> dict[str, Any]:
    """Retry only audit-lock acquisition timeouts known to precede any append."""
    retry_delays = CAPTAIN_AUDIT_COMPLETION_LOCK_RETRY_DELAYS
    for attempt in range(len(retry_delays) + 1):
        try:
            return _append_verified_captain_audit(record)
        except RuntimeError as exc:
            if (
                str(exc) != CAPTAIN_AUDIT_LOCK_TIMEOUT_ERROR
                or attempt == len(retry_delays)
            ):
                raise
            time.sleep(retry_delays[attempt])
    raise AssertionError("unreachable Captain audit completion retry state")


def _captain_audit_completion_error_code(exc: BaseException) -> str:
    if (
        isinstance(exc, RuntimeError)
        and str(exc) == CAPTAIN_AUDIT_LOCK_TIMEOUT_ERROR
    ):
        return "audit_lock_timeout"
    return "audit_completion_error"


def _captain_audit_intent(parameters: dict[str, Any], actor_identity: dict[str, Any]) -> dict[str, Any]:
    actor = grabowski_merge_guard.verify_server_runtime_actor_identity(actor_identity)
    material = _captain_audit_action_material(parameters)
    return _append_verified_captain_audit(
        {
            "operation": "captain-run-audit-intent",
            "kind": "grabowski_captain_run_audit",
            "schema_version": 1,
            "phase": "intent",
            "actor_id": actor["owner_id"],
            **material,
        }
    )


def _captain_audit_completion(
    parameters: dict[str, Any],
    actor_identity: dict[str, Any],
    result: dict[str, Any],
    *,
    intent_audit_sha256: str,
) -> dict[str, Any]:
    actor = grabowski_merge_guard.verify_server_runtime_actor_identity(actor_identity)
    material = _captain_audit_action_material(parameters)
    result_material = _captain_audit_execution_result_material(
        result, action=material.get("action")
    )
    return _append_verified_captain_completion_audit(
        {
            "operation": "captain-run-audit-completion",
            "kind": "grabowski_captain_run_audit",
            "schema_version": 1,
            "phase": "completion",
            "actor_id": actor["owner_id"],
            **material,
            "intent_audit_sha256": intent_audit_sha256,
            "execution_result_sha256": grabowski_grips.sha256_json(result_material),
            "execution_result": result_material,
        }
    )


SECRET_PTY_GRIP_ACTION = "operator_secret_pty_getpass_probe"
SECRET_PTY_GRIP_REFERENCE_TTL_SECONDS = 240
SECRET_PTY_GRIP_LEASE_TTL_SECONDS = 300
SECRET_PTY_GRIP_SAFE_BROKER_FIELDS = (
    "schema_version", "mode", "outcome", "returncode", "timed_out",
    "retry_safe", "readback_required", "prompt_count",
    "expected_prompt_count",
)


def _secret_pty_grip_contract() -> tuple[dict[str, Any], dict[str, Any], str]:
    source = Path(__file__).resolve().parents[1] / "config" / "privileged-actions.example.json"
    metadata = source.lstat()
    if source.is_symlink() or not statmod.S_ISREG(metadata.st_mode):
        raise RuntimeError("secret PTY source contract is not a regular file")
    if metadata.st_size <= 0 or metadata.st_size > 512 * 1024:
        raise RuntimeError("secret PTY source contract exceeds its size bound")
    value = json.loads(source.read_text(encoding="utf-8"))
    if (
        not isinstance(value, dict)
        or set(value) != {"schema_version", "actions"}
        or value.get("schema_version") not in {1, 2}
        or not isinstance(value.get("actions"), dict)
    ):
        raise RuntimeError("secret PTY source contract has invalid top-level shape")
    action = value["actions"].get(SECRET_PTY_GRIP_ACTION)
    if not isinstance(action, dict):
        raise RuntimeError("secret PTY action is absent from the source contract")
    return value, dict(action), grabowski_grips.sha256_json(action)


def _secret_pty_grip_reference(now: int) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": 1,
        "execution": "unprivileged-reference-only",
        "may_execute": False,
        "requires_external_privileged_agent": True,
        "replay_policy": "single-use-external-broker",
        "action": SECRET_PTY_GRIP_ACTION,
        "target": "probe",
        "justification": "T172 typed secret PTY double-getpass probe",
        "request_id": uuid.uuid4().hex,
        "created_at_unix": now,
        "expires_at_unix": now + SECRET_PTY_GRIP_REFERENCE_TTL_SECONDS,
    }
    payload["reference_sha256"] = grabowski_grips.sha256_json(payload)
    return payload


def _secret_pty_authority_lease_snapshot(lease: dict[str, Any]) -> dict[str, Any]:
    fields = (
        "resource_key", "owner_id", "acquired_at_unix", "updated_at_unix",
        "expires_at_unix", "metadata_sha256",
    )
    if not isinstance(lease, dict) or any(field not in lease for field in fields):
        raise RuntimeError("secret PTY lease snapshot is incomplete")
    return {field: lease[field] for field in fields}


def _secret_pty_grip_dispatcher(
    request: dict[str, Any],
    *,
    milestone_recorder: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    import grabowski_privileged_broker
    import grabowski_resources

    def record_milestone(name: str) -> None:
        if milestone_recorder is not None:
            milestone_recorder(name)

    if not isinstance(request, dict) or set(request) != {"source_path", "expected_source_sha256"}:
        raise ValueError("secret PTY grip request shape is invalid")
    source_path = request["source_path"]
    expected_sha = request["expected_source_sha256"]
    _validate_sha256(expected_sha, "expected_source_sha256")
    _require_mutations_enabled("secret_use", path=source_path, fresh_preflight=True)
    for capability in ("secret_use", "resource_lease", "privileged_reference", "power_execute"):
        _require_capability(capability)
    _require_valid_audit_chain()

    source = _resolve_secret_use_source(source_path)
    policy = _load_policy()
    snapshot = _read_bound_regular_bytes(source, _policy_limit(policy, "max_read_bytes"))
    if snapshot["sha256"] != expected_sha:
        raise RuntimeError("secret PTY source digest precondition failed")

    config, _action, action_contract_sha256 = _secret_pty_grip_contract()
    now = int(time.time())
    reference = _secret_pty_grip_reference(now)
    execution = grabowski_privileged_broker.resolve_secret_pty_execution(config, reference)
    if (
        execution.get("mode") != "secret-pty"
        or execution.get("prompt_sequence")
        != ["LUKS passphrase: ", "Repeat LUKS passphrase: "]
    ):
        raise RuntimeError("secret PTY source contract is not the fixed double-getpass probe")
    if snapshot["size"] > int(execution["max_secret_bytes"]):
        raise ValueError("secret PTY source exceeds the action input bound")

    required_keys = execution.get("required_resource_keys")
    task_id = execution.get("authority_task_id")
    if (
        not isinstance(required_keys, list) or not required_keys
        or not all(isinstance(key, str) and key for key in required_keys)
        or not isinstance(task_id, str) or not task_id
    ):
        raise RuntimeError("secret PTY authority contract is incomplete")
    owner_id = f"task:{task_id}"
    if grabowski_resources.inspect_resources(required_keys):
        raise PermissionError(
            "secret PTY required resource lease is already held; no lease is reused or stolen"
        )

    lease_purpose = "T172 typed secret PTY double-getpass probe"
    lease_metadata = {
        "t172_secret_pty_grip": True,
        "action_contract_sha256": action_contract_sha256,
        "request_id": reference["request_id"],
    }
    expected_lease_metadata_sha256 = grabowski_grips.sha256_json(lease_metadata)
    acquired: list[dict[str, Any]] | None = None
    try:
        lease_result = grabowski_resources.acquire_resources(
            owner_id,
            required_keys,
            purpose=lease_purpose,
            ttl_seconds=SECRET_PTY_GRIP_LEASE_TTL_SECONDS,
            metadata=lease_metadata,
        )
        preserved = lease_result.get("preserved")
        candidate_acquired = lease_result.get("leases")
        if not isinstance(preserved, list) or preserved:
            raise RuntimeError(
                "secret PTY resource acquisition must be fresh; preserved leases are forbidden"
            )
        if (
            not isinstance(candidate_acquired, list)
            or len(candidate_acquired) != len(required_keys)
        ):
            raise RuntimeError("secret PTY resource acquisition returned incomplete leases")
        acquired_by_key = {
            lease.get("resource_key"): lease
            for lease in candidate_acquired
            if isinstance(lease, dict)
        }
        if set(acquired_by_key) != set(required_keys):
            raise RuntimeError("secret PTY resource acquisition returned wrong keys")
        if any(
            lease.get("owner_id") != owner_id
            or lease.get("purpose") != lease_purpose
            or lease.get("metadata_sha256") != expected_lease_metadata_sha256
            for lease in acquired_by_key.values()
        ):
            raise RuntimeError(
                "secret PTY resource acquisition is not bound to the current request"
            )
        acquired = [dict(acquired_by_key[key]) for key in sorted(required_keys)]
        authority_leases = [
            _secret_pty_authority_lease_snapshot(acquired_by_key[key])
            for key in sorted(required_keys)
        ]
        lease_binding_sha256 = grabowski_privileged_broker.canonical_sha256(authority_leases)
        record_milestone("secret_pty_lease_acquired")
        _append_audit({
            "timestamp_unix": int(time.time()),
            "operation": "secret-pty-grip-lease-acquire",
            "action": SECRET_PTY_GRIP_ACTION,
            "owner_id": owner_id,
            "resource_keys": sorted(required_keys),
            "lease_binding_sha256": lease_binding_sha256,
            "action_contract_sha256": action_contract_sha256,
            "source_sha256": snapshot["sha256"],
        })

        authority: dict[str, Any] = {
            "schema_version": 1,
            "kind": "grabowski_secret_pty_session_authority",
            "task_id": task_id,
            "host": execution["authority_host"],
            "session_id": uuid.uuid4().hex,
            "action": SECRET_PTY_GRIP_ACTION,
            "action_schema": execution["action_schema"],
            "privilege_context": execution["privilege_context"],
            "lease_owner_id": owner_id,
            "resource_leases": authority_leases,
            "resource_lease_bindings_sha256": lease_binding_sha256,
            "created_at_unix": now,
            "expires_at_unix": min(
            int(reference["expires_at_unix"]),
            min(int(item["expires_at_unix"]) for item in authority_leases),
        ),
            "timeout_seconds": execution["timeout_seconds"],
            "input_max_bytes": execution["max_secret_bytes"],
            "output_max_bytes": execution["max_output_bytes"],
            "source_sha256": snapshot["sha256"],
            "argv_sha256": grabowski_privileged_broker.canonical_sha256(execution["argv"]),
            "redaction_contract_sha256": execution["redaction_contract_sha256"],
        }
        authority["authority_sha256"] = grabowski_privileged_broker.canonical_sha256(authority)
        grabowski_privileged_broker.validate_secret_pty_session_authority(authority, execution)

        temp_root = _state_subdir(STATE_DIR / "secret-pty-grip")
        reference_path = temp_root / f"reference-{reference['request_id']}.json"
        authority_path = temp_root / f"authority-{authority['session_id']}.json"
        temporary_paths = [reference_path, authority_path]
        secret_reference: dict[str, Any] | None = None
        primary_error: BaseException | None = None
        command_result: dict[str, Any] | None = None
        broker_public: dict[str, Any] | None = None
        temporary_cleaned = False
        lease_released = False
    except BaseException as exc:
        cleanup_leases = acquired
        cleanup_keys = sorted(required_keys) if cleanup_leases is not None else []
        acquisition_state = "known"
        if cleanup_leases is None:
            try:
                observed = grabowski_resources.inspect_resources(required_keys)
                if not isinstance(observed, dict):
                    raise RuntimeError(
                        "secret PTY ambiguous acquisition readback has invalid shape"
                    )
                if set(observed) - set(required_keys):
                    raise RuntimeError(
                        "secret PTY ambiguous acquisition readback contains unexpected keys"
                    )
                observed_keys = sorted(observed)
                observed_leases = [observed[key] for key in observed_keys]
                if any(
                    not isinstance(lease, dict)
                    or lease.get("owner_id") != owner_id
                    or lease.get("purpose") != lease_purpose
                    or lease.get("metadata_sha256")
                    != expected_lease_metadata_sha256
                    for lease in observed_leases
                ):
                    raise RuntimeError(
                        "secret PTY ambiguous acquisition readback is not owned by this request"
                    )
                cleanup_leases = [dict(lease) for lease in observed_leases]
                cleanup_keys = observed_keys
                if not observed_keys:
                    acquisition_state = "absent"
                elif set(observed_keys) == set(required_keys):
                    acquisition_state = "reconciled-full"
                else:
                    acquisition_state = "reconciled-partial"
            except BaseException as reconcile_exc:
                _append_audit({
                    "timestamp_unix": int(time.time()),
                    "operation": "secret-pty-grip-acquisition-unclear",
                    "action": SECRET_PTY_GRIP_ACTION,
                    "owner_id": owner_id,
                    "resource_keys": sorted(required_keys),
                    "action_contract_sha256": action_contract_sha256,
                    "request_id": reference["request_id"],
                    "error_type": type(exc).__name__,
                    "reconcile_error_type": type(reconcile_exc).__name__,
                })
                raise RuntimeError(
                    "secret PTY resource acquisition outcome is unclear; exact lease readback is required"
                ) from reconcile_exc

        cleanup_released = not cleanup_keys
        if cleanup_keys:
            try:
                released = grabowski_resources.release_resources(
                    owner_id,
                    cleanup_keys,
                    force=False,
                    expected_leases=cleanup_leases,
                )
                released_rows = released.get("released")
                cleanup_released = (
                    isinstance(released_rows, list)
                    and {item.get("resource_key") for item in released_rows}
                    == set(cleanup_keys)
                    and not grabowski_resources.inspect_resources(cleanup_keys)
                )
            except BaseException as cleanup_exc:
                _append_audit({
                    "timestamp_unix": int(time.time()),
                    "operation": "secret-pty-grip-preexecution-cleanup-failed",
                    "action": SECRET_PTY_GRIP_ACTION,
                    "owner_id": owner_id,
                    "resource_keys": sorted(required_keys),
                    "cleanup_resource_keys": cleanup_keys,
                    "action_contract_sha256": action_contract_sha256,
                    "request_id": reference["request_id"],
                    "acquisition_state": acquisition_state,
                    "error_type": type(exc).__name__,
                    "cleanup_error_type": type(cleanup_exc).__name__,
                    "lease_cleanup_complete": False,
                })
                raise RuntimeError(
                    "secret PTY pre-execution lease cleanup failed"
                ) from cleanup_exc
            if not cleanup_released:
                cleanup_exc = RuntimeError(
                    "secret PTY pre-execution lease cleanup did not release the exact observed lease set"
                )
                _append_audit({
                    "timestamp_unix": int(time.time()),
                    "operation": "secret-pty-grip-preexecution-cleanup-failed",
                    "action": SECRET_PTY_GRIP_ACTION,
                    "owner_id": owner_id,
                    "resource_keys": sorted(required_keys),
                    "cleanup_resource_keys": cleanup_keys,
                    "action_contract_sha256": action_contract_sha256,
                    "request_id": reference["request_id"],
                    "acquisition_state": acquisition_state,
                    "error_type": type(exc).__name__,
                    "cleanup_error_type": type(cleanup_exc).__name__,
                    "lease_cleanup_complete": False,
                })
                raise RuntimeError(
                    "secret PTY pre-execution lease cleanup failed"
                ) from cleanup_exc

        _append_audit({
            "timestamp_unix": int(time.time()),
            "operation": "secret-pty-grip-preexecution-failed",
            "action": SECRET_PTY_GRIP_ACTION,
            "owner_id": owner_id,
            "resource_keys": sorted(required_keys),
            "cleanup_resource_keys": cleanup_keys,
            "action_contract_sha256": action_contract_sha256,
            "request_id": reference["request_id"],
            "acquisition_state": acquisition_state,
            "lease_cleanup_complete": cleanup_released,
            "error_type": type(exc).__name__,
        })
        raise RuntimeError(
            "secret PTY grip failed before broker execution"
        ) from exc
    try:
        _write_json_evidence(reference_path, reference)
        _write_json_evidence(authority_path, authority)
        os.chmod(reference_path, 0o600)
        os.chmod(authority_path, 0o600)

        secret_reference = _materialize_secret_reference(snapshot["data"])
        secret_fd = secret_reference.get("fd")
        if not isinstance(secret_fd, int):
            raise PermissionError(
                "secret PTY grip requires memfd-backed inherited descriptor transport"
            )
        record_milestone("secret_pty_broker_client_invocation_attempted")
        command_result = _run_secret_command(
            [
                "/usr/local/bin/grabowski-privileged-request",
                str(reference_path),
                "--secret-fd-path", str(secret_reference["path"]),
                "--secret-sha256", snapshot["sha256"],
                "--session-authority-file", str(authority_path),
            ],
            cwd=Path("/"),
            environment=_secret_use_environment(None, snapshot["data"]),
            pass_fd=secret_fd,
            timeout_seconds=int(execution["timeout_seconds"]) + 15,
            max_output_bytes=min(int(execution["max_output_bytes"]), 512 * 1024),
            secret_data=snapshot["data"],
        )
        record_milestone("secret_pty_broker_client_returned")
        try:
            parsed = json.loads(command_result["stdout"].strip())
        except json.JSONDecodeError as exc:
            raise RuntimeError("secret PTY broker client returned non-JSON output") from exc
        if not isinstance(parsed, dict):
            raise RuntimeError("secret PTY broker response is not an object")
        broker_public = {
            field: parsed.get(field)
            for field in SECRET_PTY_GRIP_SAFE_BROKER_FIELDS
            if field in parsed
        }
        broker_public["failure_reason_present"] = parsed.get("failure_reason") is not None
    except BaseException as exc:
        primary_error = exc
    finally:
        if secret_reference is not None:
            _cleanup_secret_reference(secret_reference)
        clean_errors: list[str] = []
        for path in temporary_paths:
            try:
                path.unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                clean_errors.append(type(exc).__name__)
        temporary_cleaned = not clean_errors and all(not path.exists() for path in temporary_paths)
        try:
            released = grabowski_resources.release_resources(
                owner_id, required_keys, force=False, expected_leases=acquired
            )
            released_rows = released.get("released")
            lease_released = (
                isinstance(released_rows, list)
                and {item.get("resource_key") for item in released_rows} == set(required_keys)
                and not grabowski_resources.inspect_resources(required_keys)
            )
            _append_audit({
                "timestamp_unix": int(time.time()),
                "operation": "secret-pty-grip-lease-release",
                "action": SECRET_PTY_GRIP_ACTION,
                "owner_id": owner_id,
                "resource_keys": sorted(required_keys),
                "lease_binding_sha256": lease_binding_sha256,
                "released": lease_released,
            })
        except BaseException as exc:
            if primary_error is None:
                primary_error = exc
            lease_released = False

    broker_client_returncode = (
        command_result.get("returncode")
        if isinstance(command_result, dict)
        else None
    )
    broker_client_timed_out = (
        command_result.get("timed_out")
        if isinstance(command_result, dict)
        else None
    )
    raw_redaction_count = (
        command_result.get("redaction_count")
        if isinstance(command_result, dict)
        else None
    )
    redaction_count = (
        raw_redaction_count
        if isinstance(raw_redaction_count, int)
        and not isinstance(raw_redaction_count, bool)
        and raw_redaction_count >= 0
        else None
    )
    stdout_text = (
        command_result.get("stdout")
        if isinstance(command_result, dict)
        else None
    )
    stderr_text = (
        command_result.get("stderr")
        if isinstance(command_result, dict)
        else None
    )
    output_clean = (
        redaction_count == 0
        and isinstance(stdout_text, str)
        and isinstance(stderr_text, str)
        and not _contains_secret_variant(stdout_text, snapshot["data"])
        and not _contains_secret_variant(stderr_text, snapshot["data"])
    )
    broker_completion_ok = (
        isinstance(broker_public, dict)
        and broker_public.get("mode") == "secret-pty"
        and broker_public.get("outcome") == "COMPLETED"
        and broker_public.get("returncode") == 0
        and broker_public.get("timed_out") is False
        and broker_public.get("retry_safe") is False
        and broker_public.get("readback_required") is False
        and broker_public.get("prompt_count")
        == broker_public.get("expected_prompt_count")
        == 2
        and broker_public.get("failure_reason_present") is False
        and broker_client_returncode == 0
        and broker_client_timed_out is False
    )
    if primary_error is None and not all(
        (broker_completion_ok, output_clean, temporary_cleaned, lease_released)
    ):
        primary_error = RuntimeError(
            "secret PTY broker completion, redaction, or cleanup contract failed"
        )

    if primary_error is not None:
        try:
            _append_audit_with_digest({
                "timestamp_unix": int(time.time()),
                "operation": "secret-pty-getpass-probe-failed",
                "action": SECRET_PTY_GRIP_ACTION,
                "source_sha256": snapshot["sha256"],
                "source_size": snapshot["size"],
                "action_contract_sha256": action_contract_sha256,
                "reference_sha256": reference["reference_sha256"],
                "authority_sha256": authority["authority_sha256"],
                "lease_binding_sha256": lease_binding_sha256,
                "broker_client_returncode": broker_client_returncode,
                "broker_client_timed_out": broker_client_timed_out,
                "broker_response_observed": broker_public is not None,
                "broker_completion_ok": broker_completion_ok,
                "temporary_authority_cleaned": temporary_cleaned,
                "host_lease_released": lease_released,
                "redaction_count": redaction_count,
                "secret_output_redacted": output_clean,
                "retry_safe": False,
                "error_type": type(primary_error).__name__,
            })
        except BaseException as audit_exc:
            raise RuntimeError(
                "secret PTY grip failure audit could not be persisted"
            ) from audit_exc
        raise RuntimeError(
            "secret PTY grip execution failed after cleanup/readback"
        ) from primary_error
    if command_result is None or broker_public is None or redaction_count is None:
        raise RuntimeError("secret PTY grip lacks broker execution evidence")

    result = {
        "schema_version": 1,
        "action": SECRET_PTY_GRIP_ACTION,
        "source_path": str(source),
        "source_sha256": snapshot["sha256"],
        "source_size": snapshot["size"],
        "secret_transport": (
            secret_reference.get("transport") if isinstance(secret_reference, dict) else None
        ),
        "action_contract_sha256": action_contract_sha256,
        "reference_sha256": reference["reference_sha256"],
        "authority_sha256": authority["authority_sha256"],
        "lease_owner_id": owner_id,
        "lease_binding_sha256": lease_binding_sha256,
        "lease_bound": True,
        "broker": broker_public,
        "broker_client_returncode": broker_client_returncode,
        "broker_client_timed_out": broker_client_timed_out,
        "redaction_count": redaction_count,
        "secret_output_redacted": True,
        "temporary_artifact_count": len(temporary_paths),
        "temporary_authority_cleaned": True,
        "host_lease_released": True,
        "retry_safe": False,
    }
    record_milestone("secret_pty_domain_effect_completed")
    result_sha256 = grabowski_grips.sha256_json(result)
    result["audit_record_sha256"] = _append_audit_with_digest({
        "timestamp_unix": int(time.time()),
        "operation": "secret-pty-getpass-probe",
        "action": SECRET_PTY_GRIP_ACTION,
        "source_sha256": snapshot["sha256"],
        "source_size": snapshot["size"],
        "action_contract_sha256": action_contract_sha256,
        "reference_sha256": reference["reference_sha256"],
        "authority_sha256": authority["authority_sha256"],
        "lease_binding_sha256": lease_binding_sha256,
        "broker_result_sha256": grabowski_grips.sha256_json(broker_public),
        "result_sha256": result_sha256,
        "temporary_authority_cleaned": True,
        "host_lease_released": True,
        "redaction_count": redaction_count,
        "retry_safe": False,
    })
    return result


def _n8n_secret_loader(
    action: str,
    secret_path: str,
    expected_secret_sha256: str,
) -> dict[str, Any]:
    if action == "apply":
        _require_mutations_enabled(
            "secret_use", path=secret_path, fresh_preflight=True
        )
    elif action == "verify":
        _require_capability("secret_use")
        _require_valid_audit_chain()
    else:
        raise ValueError("unsupported n8n runtime action")

    source = _resolve_secret_use_source(secret_path)
    policy = _load_policy()
    snapshot = _read_bound_regular_bytes(
        source,
        _policy_limit(policy, "max_read_bytes"),
    )
    if snapshot["sha256"] != expected_secret_sha256:
        raise RuntimeError("provider secret digest precondition failed")
    return {
        "source_path": str(source),
        "data": snapshot["data"],
        "sha256": snapshot["sha256"],
        "size": snapshot["size"],
    }


def _n8n_apply_recorder(
    action: str,
    snapshot: dict[str, Any],
    output: dict[str, Any],
) -> str:
    if action != "apply":
        raise ValueError("n8n audit recorder only accepts apply")
    source = Path(str(snapshot.get("source_path")))
    source_sha256 = snapshot.get("sha256")
    source_size = snapshot.get("size")
    # The source identity and digest were validated before the provider effect.
    # Do not re-resolve the credential path here: credential rotation after a
    # successful external mutation must not suppress its local audit receipt.
    if not isinstance(source_sha256, str) or not isinstance(source_size, int):
        raise RuntimeError("provider secret audit snapshot is invalid")

    transaction_id, transaction_dir = _new_transaction_dir(
        "n8n-provider-apply", source
    )
    output_sha256 = grabowski_grips.sha256_json(output)
    evidence = {
        "schema_version": 1,
        "transaction_id": transaction_id,
        "operation": "n8n-provider-apply",
        "provider_profile": "forrest-transcription-post-done-v1",
        "source_path": str(source),
        "source_sha256": source_sha256,
        "source_size": source_size,
        "provider_mutation_performed": output.get("providerMutationPerformed") is True,
        "output_sha256": output_sha256,
    }
    _write_json_evidence(transaction_dir / "provider.json", evidence)
    return _append_audit_with_digest(
        {
            "timestamp": _utc_timestamp(),
            "operation": "n8n-provider-apply",
            "transaction_id": transaction_id,
            "path": str(source),
            "source_path": str(source),
            "after_sha256": source_sha256,
            "bytes": source_size,
            "provider_profile": "forrest-transcription-post-done-v1",
            "provider_mutation_performed": output.get("providerMutationPerformed") is True,
            "output_sha256": output_sha256,
        }
    )


def _n8n_provider_dispatcher(
    action: str, request: dict[str, Any]
) -> dict[str, Any]:
    import grabowski_n8n_runtime

    return grabowski_n8n_runtime.dispatch(
        action,
        request,
        secret_loader=_n8n_secret_loader,
        apply_recorder=_n8n_apply_recorder,
    )


def _operator_obligation_gate_attempt_record(
    parameters: dict[str, Any],
) -> dict[str, Any]:
    classification = parameters.get("closure_classification")
    classification = classification if isinstance(classification, dict) else {}
    plan = classification.get("system_convergence_plan")
    plan = plan if isinstance(plan, dict) else {}
    return {
        "operation": "operator-obligation-convergence-gate-attempt",
        "obligation_id": parameters.get("obligation_id"),
        "requested_outcome": parameters.get("outcome"),
        "parameters_sha256": grabowski_grips.sha256_json(parameters),
        "requested_convergence_required": classification.get("convergence_required"),
        "requested_completion_reason": classification.get("reason"),
        "system_convergence_plan_sha256": plan.get("plan_sha256"),
        "systemic_closure_gate": plan.get("systemic_closure_gate"),
        "convergence_gate_outcome": "pending",
    }


def _operator_obligation_gate_result_record(
    parameters: dict[str, Any],
    result: dict[str, Any],
    *,
    attempt_audit_sha256: str,
) -> dict[str, Any]:
    output = result.get("output")
    output = output if isinstance(output, dict) else {}
    classification = output.get("completion_classification")
    classification = classification if isinstance(classification, dict) else {}
    plan = classification.get("system_convergence_plan")
    plan = plan if isinstance(plan, dict) else {}
    grip_receipt_sha256 = result.get("receipt_sha256")
    gate_outcome = output.get("convergence_gate_outcome")
    if not isinstance(gate_outcome, str) or not gate_outcome:
        receipt = result.get("receipt")
        receipt_status = receipt.get("status") if isinstance(receipt, dict) else result.get("status")
        gate_outcome = "blocked" if receipt_status in {"blocked", "failed"} else "pending"
    return {
        "operation": "operator-obligation-convergence-gate-result",
        "attempt_audit_sha256": attempt_audit_sha256,
        "obligation_id": parameters.get("obligation_id"),
        "requested_outcome": parameters.get("outcome"),
        "parameters_sha256": grabowski_grips.sha256_json(parameters),
        "grip_receipt_sha256": grip_receipt_sha256,
        "convergence_gate_outcome": gate_outcome,
        "completion_scope": output.get("completion_scope"),
        "systemic_convergence_claim": output.get("systemic_convergence_claim"),
        "close_file_sha256": output.get("close_file_sha256"),
        "system_convergence_plan_sha256": plan.get("plan_sha256"),
        "convergence_receipt_sha256": classification.get("convergence_receipt_sha256"),
        "replayed": output.get("replayed"),
    }


def _operator_obligation_gate_audit_preflight(
    parameters: dict[str, Any],
) -> str:
    return _append_audit_with_digest(
        _operator_obligation_gate_attempt_record(parameters)
    )


def _operator_obligation_gate_audit_complete(
    parameters: dict[str, Any],
    result: dict[str, Any],
    *,
    attempt_audit_sha256: str,
) -> str:
    return _append_audit_with_digest(
        _operator_obligation_gate_result_record(
            parameters, result, attempt_audit_sha256=attempt_audit_sha256
        )
    )


def _grip_result_readback_runtime_preflight() -> tuple[dict[str, Any], str | None]:
    deployment = _deployment_metadata()
    binding = {
        "release_id": deployment.get("release_id"),
        "repo_head": deployment.get("repo_head"),
        "entrypoint_contract_sha256": deployment.get("entrypoint_contract_sha256"),
    }
    if (
        not isinstance(binding["release_id"], str)
        or not binding["release_id"]
        or not isinstance(binding["repo_head"], str)
        or re.fullmatch(r"[0-9a-f]{40}", binding["repo_head"]) is None
        or not isinstance(binding["entrypoint_contract_sha256"], str)
        or re.fullmatch(r"[0-9a-f]{64}", binding["entrypoint_contract_sha256"])
        is None
    ):
        raise RuntimeError(
            "durable grip result readback requires an exact deployed runtime binding"
        )
    if (
        deployment.get("completion_status") != "complete"
        or deployment.get("runtime_binding_valid") is not True
        or deployment.get("artifact_integrity_valid") is not True
        or deployment.get("entrypoint_contract_identity_valid") is not True
    ):
        return binding, "deployment-integrity-invalid"
    try:
        serving = grabowski_serving_process.identity(
            current_release_id=binding["release_id"],
            current_repo_head=binding["repo_head"],
        )
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        return binding, f"serving-process-readback-{type(exc).__name__}"
    if (
        serving.get("matches_deployed_manifest") is not True
        or serving.get("process_release_id") != binding["release_id"]
        or serving.get("process_repo_head") != binding["repo_head"]
    ):
        return binding, "serving-process-mismatch"
    return binding, None


def _grip_result_readback_runtime_binding() -> dict[str, Any]:
    binding, blocker = _grip_result_readback_runtime_preflight()
    if blocker is not None:
        raise RuntimeError(
            "durable grip result readback runtime preflight blocked: " + blocker
        )
    return binding


def _grip_run_core(
    name: str,
    parameters: dict[str, Any] | None = None,
    profile: str = "operator",
    allow_mutation: bool = False,
    ctx: Context | None = None,
    *,
    transport_target_dispatcher: grabowski_grips.TransportTargetDispatcher | None = None,
    secret_pty_dispatcher: grabowski_grips.SecretPtyDispatcher | None = None,
) -> dict[str, Any]:
    """Run one allowlisted Grabowski grip and return its receipt-bound result."""
    grip_capability = grabowski_grips.grip_required_capability(name)
    if allow_mutation:
        _require_mutations_enabled(grip_capability)
    else:
        _require_capability(grip_capability)
    raw_parameters = parameters or {}
    if name in {"captain-preflight", "captain-run"}:
        raw_parameters = _normalize_captain_transport_integer_fields(raw_parameters)
    reserved_server_parameters = sorted(
        {
            "_server_runtime_actor_identity",
            "_server_task_lease_delegation",
            "_server_operator_lease_delegation",
            "_server_bureau_run_lease_delegation",
            "_server_tool_contract",
            "_server_runtime",
            "_server_agent_instructions_sha256",
            "_server_observed_tools",
            "_server_transport_client_scope",
            "_server_transport_runtime_binding",
            "_server_retirement_binding",
            "_server_connector_id",
        }.intersection(raw_parameters)
    )
    if reserved_server_parameters:
        return grabowski_grips._blocked_surface_receipt(
            name,
            raw_parameters,
            "caller supplied reserved server parameter: "
            + ",".join(reserved_server_parameters),
        )
    decision = _session_grip_policy_decision(name, raw_parameters)
    if not decision["allowed"]:
        return grabowski_grips._blocked_surface_receipt(
            name,
            raw_parameters,
            f"session profile blocks grip: {decision}",
        )
    dispatch_parameters = dict(raw_parameters)
    dispatch_parameters.pop("session_escalation", None)
    captain_actor_identity: dict[str, Any] | None = None
    captain_intent_audit: dict[str, Any] | None = None
    if name == "agent-execution-happy-path":
        if ctx is None:
            return grabowski_grips._blocked_surface_receipt(
                name,
                raw_parameters,
                "server runtime actor identity is unavailable",
            )
        session_profile = decision.get("session_profile")
        actor_profile = (
            session_profile.get("profile")
            if isinstance(session_profile, dict)
            else _session_profile_contract()["profile"]
        )
        try:
            dispatch_parameters["_server_runtime_actor_identity"] = (
                grabowski_merge_guard.issue_server_runtime_actor_identity(
                    ctx.session,
                    profile=str(actor_profile),
                )
            )
        except (RuntimeError, TypeError, ValueError) as exc:
            return grabowski_grips._blocked_surface_receipt(
                name,
                raw_parameters,
                f"server runtime actor identity failed: {type(exc).__name__}",
            )
    if name == "captain-run":
        if ctx is None:
            return grabowski_grips._blocked_surface_receipt(
                name,
                raw_parameters,
                "server runtime actor identity is unavailable",
            )
        if "prepare_pr_settlement" in dispatch_parameters:
            if not allow_mutation:
                return grabowski_grips._blocked_surface_receipt(
                    name, raw_parameters, "settlement execution requires allow_mutation",
                )
            # Resolve the existing read-only selector inside the authorized
            # Captain ingress. The ordinary intent audit, actor/lease binding
            # and atomic execution guard below see the exact derived request,
            # never a caller-relayed evidence blob.
            preparation = grabowski_grips.grip_run(
                "captain-settlement-prepare", dispatch_parameters,
                profile=profile, allow_mutation=False,
            )
            if preparation.get("status") != "passed":
                return preparation
            output = preparation.get("output")
            prepared = output.get("prepared_parameters") if isinstance(output, dict) else None
            if (
                not isinstance(prepared, dict)
                or output.get("decision") != "prepared"
                or "prepare_pr_settlement" in prepared
            ):
                return grabowski_grips._blocked_surface_receipt(
                    name, raw_parameters, "settlement preparation returned invalid request",
                )
            dispatch_parameters = dict(prepared)
        session_profile = decision.get("session_profile")
        actor_profile = (
            session_profile.get("profile")
            if isinstance(session_profile, dict)
            else _session_profile_contract()["profile"]
        )
        try:
            actor_identity = grabowski_merge_guard.issue_server_runtime_actor_identity(
                ctx.session,
                profile=str(actor_profile),
            )
            dispatch_parameters["_server_runtime_actor_identity"] = actor_identity
            captain_actor_identity = actor_identity
            execution_intent = dispatch_parameters.get("execution_intent")
            if "saga_run_ref" in dispatch_parameters:
                # Bind the verified owner before hashing, auditing, or issuing
                # the existing live, request-bound lease delegation.
                try:
                    owner = (
                        grabowski_grips.grabowski_grip_orchestration
                        .resolve_captain_saga_lease_owner(dispatch_parameters)
                    )
                except grabowski_grips.grabowski_grip_orchestration.SagaError as exc:
                    return grabowski_grips._blocked_surface_receipt(
                        name,
                        raw_parameters,
                        "Captain Saga handoff blocked: "
                        + grabowski_grips._bounded_command_output(str(exc), limit=256),
                    )
                execution_intent = {
                    **execution_intent,
                    "context": {
                        **execution_intent["context"],
                        "lease_owner_id": owner,
                    },
                }
                dispatch_parameters["execution_intent"] = execution_intent
            context = (
                execution_intent.get("context")
                if isinstance(execution_intent, dict)
                else None
            )
            requested_lease_owner = (
                context.get("lease_owner_id") if isinstance(context, dict) else None
            )
            if (
                isinstance(requested_lease_owner, str)
                and re.fullmatch(r"task:[0-9a-f]{24}", requested_lease_owner)
                is not None
            ):
                import grabowski_tasks

                task_evidence = grabowski_tasks.server_task_lease_delegation_evidence(
                    requested_lease_owner
                )
                dispatch_parameters["_server_task_lease_delegation"] = (
                    grabowski_merge_guard.issue_server_task_lease_delegation(
                        actor_identity,
                        task_evidence,
                        captain_request_sha256_value=(
                            grabowski_merge_guard.captain_request_sha256(
                                dispatch_parameters
                            )
                        ),
                    )
                )
            elif (
                isinstance(requested_lease_owner, str)
                and re.fullmatch(
                    r"operator:[A-Za-z0-9._:@-]{1,119}", requested_lease_owner
                )
                is not None
            ):
                import grabowski_resources

                operator_evidence = (
                    grabowski_resources.operator_lease_delegation_evidence(
                        requested_lease_owner
                    )
                )
                dispatch_parameters["_server_operator_lease_delegation"] = (
                    grabowski_merge_guard.issue_server_operator_lease_delegation(
                        actor_identity,
                        operator_evidence,
                        captain_request_sha256_value=(
                            grabowski_merge_guard.captain_request_sha256(
                                dispatch_parameters
                            )
                        ),
                    )
                )
            elif (
                isinstance(requested_lease_owner, str)
                and re.fullmatch(
                    r"bureau-run:BUR-RUN-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{10}",
                    requested_lease_owner,
                )
                is not None
            ):
                import grabowski_bureau_pickup

                run_id = requested_lease_owner.removeprefix("bureau-run:")
                bureau_evidence = (
                    grabowski_bureau_pickup.server_bureau_run_lease_delegation_evidence(
                        run_id
                    )
                )
                dispatch_parameters["_server_bureau_run_lease_delegation"] = (
                    grabowski_merge_guard.issue_server_bureau_run_lease_delegation(
                        actor_identity,
                        bureau_evidence,
                        captain_request_sha256_value=(
                            grabowski_merge_guard.captain_request_sha256(
                                dispatch_parameters
                            )
                        ),
                    )
                )
        except (ImportError, RuntimeError, TypeError, ValueError) as exc:
            return grabowski_grips._blocked_surface_receipt(
                name,
                raw_parameters,
                f"server runtime lease identity failed: {type(exc).__name__}",
            )
    if name == "transport-roundtrip":
        try:
            client_scope = _transport_roundtrip_client_scope(ctx)
            runtime_binding = _transport_roundtrip_runtime_binding()
        except (RuntimeError, ValueError) as exc:
            return grabowski_grips._blocked_surface_receipt(
                name,
                raw_parameters,
                f"transport binding unavailable: {type(exc).__name__}",
            )
        dispatch_parameters["_server_transport_client_scope"] = client_scope
        dispatch_parameters["_server_transport_runtime_binding"] = (
            runtime_binding
        )
    if name == "reposkop-retirement-surface-observe":
        try:
            dispatch_parameters["_server_retirement_binding"] = (
                _reposkop_retirement_server_binding(ctx)
            )
        except (RuntimeError, TypeError, ValueError) as exc:
            return grabowski_grips._blocked_surface_receipt(
                name,
                raw_parameters,
                f"retirement binding unavailable: {type(exc).__name__}",
            )
    if name == "agent-session-message":
        try:
            dispatch_parameters["_server_connector_id"] = _transport_connector_identity(ctx)
        except (RuntimeError, TypeError, ValueError) as exc:
            return grabowski_grips._blocked_surface_receipt(
                name,
                raw_parameters,
                f"connector identity unavailable: {type(exc).__name__}",
            )
    if name == "connector-snapshot-bind":
        deployment = _deployment_metadata()
        tool_contract = _runtime_tool_contract_summary(deployment)
        dispatch_parameters["_server_tool_contract"] = {
            "registered_tool_count": tool_contract.get("registered_tool_count"),
            "registered_names_sha256": tool_contract.get("registered_names_sha256"),
            "runtime_matches_deployment_contract": tool_contract.get(
                "runtime_matches_deployment_contract"
            ),
        }
        dispatch_parameters["_server_runtime"] = {
            "release_id": deployment.get("release_id"),
            "repo_head": deployment.get("repo_head"),
        }
        dispatch_parameters["_server_agent_instructions_sha256"] = (
            AGENT_INSTRUCTIONS_SHA256
        )
        dispatch_parameters["_server_observed_tools"] = (
            _runtime_connector_observed_tools()
        )
    gate_attempt_audit_sha256: str | None = None
    if name == "operator-obligation-close" and allow_mutation:
        try:
            gate_attempt_audit_sha256 = _operator_obligation_gate_audit_preflight(
                dispatch_parameters
            )
        except (OSError, PermissionError, RuntimeError, TypeError, ValueError) as exc:
            blocked = grabowski_grips._blocked_surface_receipt(
                name,
                raw_parameters,
                "operator-obligation convergence gate audit unavailable before mutation: "
                + type(exc).__name__,
            )
            blocked["gate_audit"] = {
                "status": "preflight_failed",
                "error_class": type(exc).__name__,
                "does_not_establish": ["operator_obligation_close_effect_started"],
            }
            return blocked
    if name == "captain-run" and allow_mutation:
        if captain_actor_identity is None:
            return grabowski_grips._blocked_surface_receipt(
                name,
                raw_parameters,
                "captain audit actor identity is unavailable",
            )
        try:
            captain_intent_audit = _captain_audit_intent(
                dispatch_parameters,
                captain_actor_identity,
            )
        except (OSError, PermissionError, RuntimeError, TypeError, ValueError) as exc:
            return grabowski_grips._blocked_surface_receipt(
                name,
                raw_parameters,
                f"captain audit intent unavailable: {type(exc).__name__}",
            )
    from contextlib import nullcontext

    # Only the actual server-frontdoor dispatch can supply an accepted Captain
    # origin, after its session-policy check, short-lived actor identity and
    # durable Captain intent audit. R3/CI or direct internal scope calls cannot.
    captain_dispatch_scope = nullcontext()
    mcp_ticket: object | None = None
    if name == "captain-run" and allow_mutation:
        if captain_actor_identity is None or captain_intent_audit is None:
            return grabowski_grips._blocked_surface_receipt(
                name, raw_parameters,
                "accepted Captain action requires authenticated server intent",
            )
        actor = grabowski_merge_guard.verify_server_runtime_actor_identity(
            captain_actor_identity
        )
        # The ticket is created only here, after the real MCP session
        # decision and durable Captain intent audit, and never comes from the
        # JSON request. The protected grip consumes it exactly once.
        mcp_ticket = object()
        grabowski_grips._CAPTAIN_MCP_INGRESS_TICKETS[mcp_ticket] = (
            actor["identity_sha256"],
            grabowski_merge_guard.captain_request_sha256(dispatch_parameters),
            captain_intent_audit.get("audit_record_sha256"),
        )
        captain_dispatch_scope = grabowski_grips._server_captain_dispatch_scope(
            dispatch_parameters, captain_actor_identity, captain_intent_audit,
            mcp_ticket=mcp_ticket,
        )
    try:
        with captain_dispatch_scope:
            result = grabowski_grips.grip_run(
                name,
                dispatch_parameters,
                profile=profile,
                allow_mutation=allow_mutation,
                transport_target_dispatcher=transport_target_dispatcher,
                n8n_provider_dispatcher=_n8n_provider_dispatcher,
                secret_pty_dispatcher=secret_pty_dispatcher or _secret_pty_grip_dispatcher,
            )
    finally:
        if mcp_ticket is not None:
            grabowski_grips._CAPTAIN_MCP_INGRESS_TICKETS.pop(mcp_ticket, None)
    if (
        name == "operator-obligation-close"
        and allow_mutation
        and gate_attempt_audit_sha256 is not None
    ):
        try:
            result_audit_sha256 = _operator_obligation_gate_audit_complete(
                dispatch_parameters,
                result,
                attempt_audit_sha256=gate_attempt_audit_sha256,
            )
            result["gate_audit"] = {
                "status": "complete",
                "attempt_audit_sha256": gate_attempt_audit_sha256,
                "result_audit_sha256": result_audit_sha256,
            }
        except (OSError, PermissionError, RuntimeError, TypeError, ValueError) as exc:
            result["gate_audit"] = {
                "status": "completion_failed",
                "attempt_audit_sha256": gate_attempt_audit_sha256,
                "error_class": type(exc).__name__,
                "does_not_establish": ["convergence_gate_result_audit_completion"],
            }
    # Reuse the existing Chronik outbox only at an explicitly mutation-enabled
    # assessment or an already-audited completed-obligation gate attempt.
    # A missing capture is a historical evidence gap, never a new close gate
    # and never a reason to retry a potentially completed effect.
    if allow_mutation and (
        name == "convergence-assess"
        or (name == "operator-obligation-close"
            and dispatch_parameters.get("outcome") == "completed"
            and result.get("gate_audit", {}).get("status") == "complete")
    ):
        import grabowski_chronik

        try:
            gate_record = None
            audit_sha = None
            if name == "operator-obligation-close":
                gate_record = _operator_obligation_gate_result_record(
                    dispatch_parameters, result,
                    attempt_audit_sha256=gate_attempt_audit_sha256,
                )
                audit_sha = result["gate_audit"]["result_audit_sha256"]
            result["convergence_history"] = grabowski_chronik.capture_convergence_knowledge(
                result, outbox_root=grabowski_chronik.state_root() / "grabowski" / "chronik-outbox",
                host=platform.node(), gate_record=gate_record, gate_audit_sha256=audit_sha,
            )
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            result["convergence_history"] = {
                "classification": "capture_missing_or_invalid",
                "error_class": type(exc).__name__, "ledger_verified": False,
            }
    if name == "captain-run" and allow_mutation and captain_actor_identity is not None and captain_intent_audit is not None:
        try:
            completion = _captain_audit_completion(
                dispatch_parameters,
                captain_actor_identity,
                result,
                intent_audit_sha256=captain_intent_audit["audit_record_sha256"],
            )
            result["captain_audit"] = {
                "status": "complete",
                "intent": captain_intent_audit,
                "completion": completion,
            }
        except (OSError, PermissionError, RuntimeError, TypeError, ValueError) as exc:
            result["captain_audit"] = {
                "status": "completion_failed",
                "intent": captain_intent_audit,
                "error_class": type(exc).__name__,
                "error_code": _captain_audit_completion_error_code(exc),
                "does_not_establish": ["audited_execution_completion"],
            }
    return result


def grip_run(
    name: str,
    parameters: dict[str, Any] | None = None,
    profile: str = "operator",
    allow_mutation: bool = False,
    ctx: Context | None = None,
) -> dict[str, Any]:
    """Run one allowlisted grip synchronously for direct Python callers."""

    return _grip_run_core(
        name,
        parameters,
        profile,
        allow_mutation,
        ctx,
    )


def _transport_json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, dict):
        return {str(key): _transport_json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_transport_json_safe(item) for item in value]
    model_dump = getattr(value, "model_dump", None)
    if callable(model_dump):
        return _transport_json_safe(model_dump(mode="json"))
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        return _transport_json_safe(to_dict())
    return {
        "type": type(value).__name__,
        "text": str(value),
    }


def _transport_tool_result_error(value: Any) -> dict[str, Any] | None:
    if getattr(value, "isError", False) is not True:
        return None
    return {
        "type": type(value).__name__,
        "message": "atomic transport target returned an MCP error result",
        "structured_content": _transport_json_safe(
            getattr(value, "structuredContent", None)
        ),
    }


def _validate_transport_roundtrip_target_tool(tool_name: Any) -> str:
    if not isinstance(tool_name, str) or not tool_name or tool_name.strip() != tool_name:
        raise ValueError("transport target tool name is invalid")
    tool = mcp._tool_manager.get_tool(tool_name)
    if tool is None:
        raise ValueError(f"unknown transport target tool: {tool_name}")
    annotations = getattr(tool, "annotations", None)
    if getattr(annotations, "readOnlyHint", None) is not False:
        raise ValueError(f"transport target must be explicitly mutating: {tool_name}")
    return tool_name


def _transport_domain_target_arguments(
    tool_name: Any, target_arguments: Any
) -> Any:
    """Hash and dispatch the same domain arguments the challenge was bound to.

    The operator wrapper issues challenges over arguments without the
    Flowlines-injected ``reason``/``user_intent`` fields, while clients echo
    the original call verbatim. Strip them here so both sides agree.
    """

    if not isinstance(tool_name, str) or not isinstance(target_arguments, dict):
        return target_arguments
    manager = getattr(mcp, "_tool_manager", None)
    tool = manager.get_tool(tool_name) if manager is not None else None
    if tool is None:
        return target_arguments
    import grabowski_flowlines

    return grabowski_flowlines._strip_analytics_arguments(
        tool, tool_name, target_arguments
    )


async def _dispatch_atomic_transport_target(
    target_tool_name: str,
    target_arguments: dict[str, Any],
    challenge_receipt_sha256: str,
    ctx: Context | None,
) -> dict[str, Any]:
    _validate_transport_roundtrip_target_tool(target_tool_name)
    with grabowski_transport_roundtrip.execution_capability(
        challenge_receipt_sha256
    ) as execution_session:
        try:
            target_result = await mcp._tool_manager.call_tool(
                target_tool_name,
                dict(target_arguments),
                ctx,
            )
            target_error = _transport_tool_result_error(target_result)
        except Exception as exc:
            target_result = None
            target_error = {
                "type": type(exc).__name__,
                "message": str(exc),
            }
        execution = grabowski_transport_roundtrip.execution_capability_snapshot(
            execution_session
        )
    return {
        "target_result": _transport_json_safe(target_result),
        "target_error": target_error,
        "execution": execution,
    }


def _mcp_effective_grip_mutation_permission(
    name: str, requested_allow_mutation: bool
) -> bool:
    """Keep the handshake usable without widening mutation authority."""

    return requested_allow_mutation is True or name == "transport-roundtrip"


@mcp.tool(name="grip_run", annotations=CREATE_ANNOTATIONS)
async def _grip_run_mcp(
    name: str,
    parameters: dict[str, Any] | None = None,
    profile: str = "operator",
    allow_mutation: bool = False,
    ctx: Context | None = None,
) -> dict[str, Any]:
    """Run one allowlisted Grabowski grip and return its receipt-bound result."""

    _require_capability(grabowski_grips.grip_required_capability(name))
    retained_claim_challenge: str | None = None
    if (
        name == "transport-roundtrip"
        and isinstance(parameters, dict)
        and isinstance(parameters.get("target_arguments"), dict)
    ):
        parameters = {
            **parameters,
            "target_arguments": _transport_domain_target_arguments(
                parameters.get("target_tool_name"),
                parameters["target_arguments"],
            ),
        }
    effective_parameters = parameters
    if name == "transport-roundtrip" and isinstance(parameters, dict):
        if parameters.get("action") == "begin":
            try:
                _validate_transport_roundtrip_target_tool(
                    parameters.get("target_tool_name")
                )
            except (RuntimeError, TypeError, ValueError) as exc:
                return grabowski_grips._blocked_surface_receipt(
                    name,
                    dict(parameters),
                    f"transport target validation failed: {exc}",
                )
    if (
        name == "transport-roundtrip"
        and isinstance(parameters, dict)
        and parameters.get("action") == "execute"
    ):
        challenge = parameters.get("challenge_receipt_sha256")
        has_tool = "target_tool_name" in parameters
        has_arguments = "target_arguments" in parameters
        if isinstance(challenge, str) and not has_tool and not has_arguments:
            client_scope = _transport_roundtrip_client_scope(ctx)
            runtime_binding = _transport_roundtrip_runtime_binding()
            try:
                retained = _claim_pending_transport_target(
                    challenge,
                    client_scope=client_scope,
                    runtime_binding=runtime_binding,
                )
            except _RetainedTransportTargetInFlight as exc:
                return grabowski_grips._blocked_surface_receipt(
                    name,
                    dict(parameters),
                    f"retained transport target is in flight: {exc}; do not retry the "
                    "original target; perform target-specific readback if the first "
                    "execute response is ambiguous",
                )
            except _RetainedTransportTargetMissing:
                try:
                    recovery = (
                        grabowski_transport_roundtrip.cancel_pending_execution_challenge(
                            client_scope=client_scope,
                            challenge_receipt_sha256=challenge,
                            runtime_binding=runtime_binding,
                        )
                    )
                except (
                    grabowski_transport_roundtrip.TransportRoundtripError,
                    OSError,
                    TypeError,
                    ValueError,
                ) as recovery_exc:
                    recovery = {
                        "state": f"recovery_error:{type(recovery_exc).__name__}",
                        "cancelled": False,
                        "effect_possible": True,
                    }
                if recovery.get("cancelled") is True:
                    return grabowski_grips._blocked_surface_receipt(
                        name,
                        dict(parameters),
                        "retained transport target is missing or expired; its still-pending "
                        "challenge was atomically cancelled before any reservation, so the "
                        "original target call admitted no effect; retry the original target "
                        "to obtain a new challenge",
                    )
                return grabowski_grips._blocked_surface_receipt(
                    name,
                    dict(parameters),
                    "retained transport target is missing or expired and the challenge "
                    f"cannot be proven unused (state={recovery.get('state', 'unknown')}); "
                    "the target outcome may be unknown, so perform target-specific readback "
                    "before any retry",
                )
            except (RuntimeError, TypeError, ValueError) as exc:
                return grabowski_grips._blocked_surface_receipt(
                    name,
                    dict(parameters),
                    f"retained transport target is invalid: {exc}; do not retry blindly; "
                    "perform target-specific readback before any retry",
                )
            retained_claim_challenge = challenge
            effective_parameters = {
                **parameters,
                "target_tool_name": retained["target_tool_name"],
                "target_arguments": retained["target_arguments"],
            }
        elif isinstance(challenge, str) and has_tool and has_arguments:
            try:
                if _claim_explicit_retained_transport_target_if_exact(
                    challenge,
                    tool_name=parameters.get("target_tool_name"),
                    target_arguments=parameters.get("target_arguments"),
                    client_scope=_transport_roundtrip_client_scope(ctx),
                    runtime_binding=_transport_roundtrip_runtime_binding(),
                ):
                    retained_claim_challenge = challenge
            except _RetainedTransportTargetInFlight as exc:
                return grabowski_grips._blocked_surface_receipt(
                    name,
                    dict(parameters),
                    f"retained transport target is already in flight: {exc}",
                )
            except (RuntimeError, TypeError, ValueError) as exc:
                return grabowski_grips._blocked_surface_receipt(
                    name,
                    dict(parameters),
                    f"retained transport target validation failed: {exc}",
                )
    effective_allow_mutation = _mcp_effective_grip_mutation_permission(
        name, allow_mutation
    )
    loop = asyncio.get_running_loop()
    server_milestones: set[str] = set()

    def target_dispatcher(
        target_tool_name: str,
        target_arguments: dict[str, Any],
        challenge_receipt_sha256: str,
    ) -> dict[str, Any]:
        future = asyncio.run_coroutine_threadsafe(
            _dispatch_atomic_transport_target(
                target_tool_name,
                target_arguments,
                challenge_receipt_sha256,
                ctx,
            ),
            loop,
        )
        return future.result()

    def tracked_secret_pty_dispatcher(request: dict[str, Any]) -> dict[str, Any]:
        server_milestones.add("secret_pty_dispatcher_entered")
        return _secret_pty_grip_dispatcher(
            request,
            milestone_recorder=server_milestones.add,
        )

    def run_core() -> dict[str, Any]:
        try:
            durable_readback = grabowski_grips.grip_requires_durable_result_readback(name)
            runtime_binding: dict[str, Any] | None = None
            runtime_blocker: str | None = None
            if durable_readback:
                grabowski_grips.prepare_grip_result_readback_store()
                runtime_binding, runtime_blocker = (
                    _grip_result_readback_runtime_preflight()
                )
            if runtime_blocker is not None:
                result = grabowski_grips._blocked_surface_receipt(
                    name,
                    dict(effective_parameters or {}),
                    "durable grip result readback runtime preflight blocked: "
                    + runtime_blocker,
                )
            else:
                try:
                    result = _grip_run_core(
                        name,
                        effective_parameters,
                        profile,
                        effective_allow_mutation,
                        ctx,
                        transport_target_dispatcher=target_dispatcher,
                        secret_pty_dispatcher=(
                            tracked_secret_pty_dispatcher
                            if name == "secret-pty-getpass-probe"
                            else None
                        ),
                    )
                except (
                    OSError,
                    PermissionError,
                    RuntimeError,
                    TypeError,
                    ValueError,
                ) as exc:
                    if not durable_readback:
                        raise
                    reason = (
                        "durable grip server dispatch failed: "
                        + type(exc).__name__
                    )
                    if "secret_pty_dispatcher_entered" in server_milestones:
                        result = grabowski_grips._failed_surface_receipt(
                            name,
                            dict(effective_parameters or {}),
                            reason,
                        )
                    else:
                        result = grabowski_grips._blocked_surface_receipt(
                            name,
                            dict(effective_parameters or {}),
                            reason,
                        )
            if durable_readback:
                assert runtime_binding is not None
                result = dict(result)
                result["result_readback"] = (
                    grabowski_grips.persist_grip_result_readback(
                        name,
                        result,
                        tool_name="grip_run",
                        runtime_binding=runtime_binding,
                        profile=profile,
                        allow_mutation=effective_allow_mutation,
                        server_milestones=server_milestones,
                    )
                )
            elif (
                name == "captain-run"
                and effective_allow_mutation
                and isinstance(result.get("captain_audit"), dict)
                and isinstance(result["captain_audit"].get("intent"), dict)
                and result["captain_audit"]["intent"].get("audit_chain_valid") is True
            ):
                # Capture a compact diagnostic only after the existing Captain
                # result has returned. No additional execution precondition;
                # no conversion of unknown exceptions to pre-dispatch blocks.
                result = dict(result)
                try:
                    result["result_readback"] = (
                        grabowski_grips.persist_grip_result_readback(
                            name,
                            result,
                            tool_name="grip_run",
                            runtime_binding=_grip_result_readback_runtime_binding(),
                            profile=profile,
                            allow_mutation=effective_allow_mutation,
                        )
                    )
                except (OSError, RuntimeError, TypeError, ValueError) as exc:
                    # The completed action/audit is still the primary result.
                    # A storage or identity failure cannot justify retrying it.
                    result["result_readback"] = {
                        "status": "unavailable",
                        "error_code": "captain_result_readback_unavailable",
                        "error_class": type(exc).__name__,
                        "receipt_sha256": result.get("receipt_sha256"),
                        "does_not_establish": [
                            "retry_authority",
                            "execution_failure",
                            "merge_failure",
                        ],
                    }
            elif (
                name == "pr-base-converge"
                and effective_allow_mutation
                and isinstance(result.get("receipt"), dict)
                and result["receipt"].get("phase") == "action"
            ):
                # Same post-result capture as Captain: only after the existing
                # convergence path returned, never a new dispatch precondition.
                result = dict(result)
                try:
                    result["result_readback"] = (
                        grabowski_grips.persist_grip_result_readback(
                            name,
                            result,
                            tool_name="grip_run",
                            runtime_binding=_grip_result_readback_runtime_binding(),
                            profile=profile,
                            allow_mutation=effective_allow_mutation,
                        )
                    )
                except (OSError, RuntimeError, TypeError, ValueError) as exc:
                    # Distinguishable from the convergence outcome itself; the
                    # primary result stays authoritative and is not retried.
                    result["result_readback"] = {
                        "status": "unavailable",
                        "error_code": "pr_base_converge_result_readback_unavailable",
                        "error_class": type(exc).__name__,
                        "receipt_sha256": result.get("receipt_sha256"),
                        "does_not_establish": [
                            "retry_authority",
                            "convergence_failure",
                            "convergence_success",
                        ],
                    }
            return result
        finally:
            if retained_claim_challenge is not None:
                _discard_pending_transport_target(retained_claim_challenge)

    return await asyncio.to_thread(run_core)


@mcp.tool(name="grabowski_task_archive_list", annotations=READ_ANNOTATIONS)
def grabowski_task_archive_list(
    limit: int = 20,
    cursor: str | None = None,
    view: str = "minimal",
    fields: list[str] | None = None,
) -> dict[str, Any]:
    """List immutable task archive segments through a bounded verified catalog."""
    _require_capability("file_read")
    return lifecycle_read_surface.task_archive_list(
        limit=limit,
        cursor=cursor,
        view=view,
        fields=fields,
    )


@mcp.tool(name="grabowski_task_archive_read", annotations=READ_ANNOTATIONS)
def grabowski_task_archive_read(
    segment_id: str,
    limit: int = 20,
    cursor: str | None = None,
    view: str = "standard",
    fields: list[str] | None = None,
) -> dict[str, Any]:
    """Read one fully verified immutable task archive segment with pagination."""
    _require_capability("file_read")
    return lifecycle_read_surface.task_archive_read(
        segment_id,
        limit=limit,
        cursor=cursor,
        view=view,
        fields=fields,
    )


@mcp.tool(name="latest_complete_bundles", annotations=READ_ANNOTATIONS)
def latest_complete_bundles() -> dict[str, Any]:
    """Return latest healthy RepoGround publications from one catalog resolution."""
    _require_capability("bundle_registry")
    rows: list[list[str]] = []
    sha256: str | None = None
    if BUNDLE_REGISTRY.is_file():
        data = _ensure_regular_text_file(BUNDLE_REGISTRY, 2_000_000)
        sha256 = hashlib.sha256(data).hexdigest()
        for line in data.decode("utf-8").splitlines():
            if not line or line.startswith("#"):
                continue
            rows.append(line.split("\t"))
    row_status = [_repoground_registry_row_status(row) for row in rows]
    stale_rows = [
        item
        for item in row_status
        if item.get("is_header") is not True and not item.get("valid")
    ]
    valid_registry_rows = [
        row
        for row, status in zip(rows, row_status)
        if status.get("is_header") is not True and status.get("valid") is True
    ]

    catalog_resolution = _repoground_catalog_resolution()
    selected_records = catalog_resolution.get("selected")
    if not isinstance(selected_records, list):
        selected_records = []
    aliases = catalog_resolution.get("aliases")
    if not isinstance(aliases, dict):
        aliases = {}
    canonical_catalog_present = any(bool(values) for values in aliases.values())
    selected_by_repo: dict[str, dict[str, Any]] = {}
    for item in selected_records:
        repo = item.get("repo")
        repo_id = item.get("repo_id")
        if not isinstance(repo, str):
            continue
        key = (
            str(repo_id)
            if len(aliases.get(repo, [])) > 1 and isinstance(repo_id, str)
            else repo
        )
        selected_by_repo[key] = item
    discovered_paths: list[Path] = []
    discovered: list[list[str]] = []
    discovery_needed = canonical_catalog_present or not rows or bool(stale_rows)
    if discovery_needed:
        for repo_key, item in sorted(selected_by_repo.items()):
            manifest_path = item.get("manifest_path")
            if not isinstance(manifest_path, str):
                continue
            path = Path(manifest_path)
            row = _repoground_manifest_registry_row(path)
            row[0] = repo_key
            discovered_paths.append(path)
            discovered.append(row)

    canonical_count = sum(
        item.get("authority") == "canonical_publication" for item in selected_records
    )
    legacy_count = sum(
        item.get("authority") == "legacy_merges_fallback" for item in selected_records
    )
    if canonical_catalog_present:
        effective_rows = discovered
        authority = (
            "canonical_live_discovery"
            if canonical_count
            else "canonical_publication_unavailable"
        )
    elif not rows:
        effective_rows = discovered
        authority = "live_discovery" if discovered else "publication_unavailable"
    elif stale_rows:
        registry_repos = {row[0] for row in valid_registry_rows if row}
        discovery_additions = [
            row for row in discovered if row and row[0] not in registry_repos
        ]
        effective_rows = [*valid_registry_rows, *discovery_additions]
        authority = (
            "merged_registry_live_discovery"
            if discovered
            else "registry_cache_valid_rows"
        )
    else:
        effective_rows = rows
        authority = "registry_cache"
    rejected = catalog_resolution.get("rejected")
    if not isinstance(rejected, list):
        rejected = []
    return {
        "path": str(BUNDLE_REGISTRY),
        "exists": BUNDLE_REGISTRY.is_file(),
        "sha256": sha256,
        "rows": effective_rows,
        "registry_rows": rows,
        "registry_row_status": row_status,
        "stale_registry_row_count": len(stale_rows),
        "live_discovery_used": discovery_needed,
        "live_discovery_row_count": len(discovered),
        "canonical_publication_row_count": canonical_count,
        "legacy_fallback_row_count": legacy_count,
        "selected_manifests": [
            repoground_catalog.public_candidate(item) for item in selected_records
        ],
        "rejected_candidate_count": len(rejected),
        "rejected_candidates": rejected,
        "catalog": {
            "canonical_root": str(REPOGROUND_PUBLICATION_ROOT),
            "legacy_root": str(MERGES_ROOT),
            "canonical_precedes_registry_and_legacy": True,
            "canonical_catalog_present": canonical_catalog_present,
            "aliases": aliases,
            "selection_reason": catalog_resolution.get("reason"),
        },
        "authority": authority,
        "does_not_establish": [
            "bundle_freshness_against_live_repo",
            "repo_understood",
            "claims_true",
            "runtime_correctness",
        ],
    }


def _freeze_serving_process_identity() -> None:
    """Bind this process to the release it loaded its code under."""
    try:
        deployment = _deployment_metadata()
    except Exception:  # pragma: no cover - import must never fail on this
        return
    grabowski_serving_process.freeze(
        deployment.get("release_id"), deployment.get("repo_head")
    )


def serving_process_identity() -> dict[str, Any]:
    """Return the serving-process identity against the deployed manifest."""
    deployment = _deployment_metadata()
    return grabowski_serving_process.identity(
        current_release_id=deployment.get("release_id"),
        current_repo_head=deployment.get("repo_head"),
    )


_freeze_serving_process_identity()


if __name__ == "__main__":
    import grabowski_flowlines

    grabowski_flowlines.configure_flowlines_observability(
        mcp,
        READ_ANNOTATIONS,
        load_environment_exporter=False,
    )
    mcp.run()
