from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timezone
from collections import Counter
import ctypes
import errno
import fcntl
import hashlib
import json
import os
import secrets
from pathlib import Path
import re
import stat as statmod
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Iterator
from urllib.parse import quote, urlsplit

import grabowski_repobrief
import grabowski_grip_orchestration
import grabowski_convergence
import grabowski_client_snapshot
import grabowski_transport_roundtrip
import grabowski_operator_obligation
import grabowski_operator_obligation_evidence
import grabowski_worktree_ensure
import grabowski_merge_guard
import grabowski_physical_checkout
import grabowski_git_ssh

Receipt = dict[str, Any]
CommandRunner = Callable[[Path, list[str]], dict[str, Any]]
GithubRunner = Callable[[Path, list[str]], dict[str, Any]]
TransportTargetDispatcher = Callable[[str, dict[str, Any], str], dict[str, Any]]
N8nProviderDispatcher = Callable[[str, dict[str, Any]], dict[str, Any]]
SecretPtyDispatcher = Callable[[dict[str, Any]], dict[str, Any]]


@dataclass(frozen=True)
class GripSpec:
    name: str
    version: str
    summary: str
    effect: str
    required_parameters: tuple[str, ...]
    acceptance_ids: tuple[str, ...]
    runner: str
    uses_github: bool = False
    operation_effect_class: str = "unknown"
    operation_class: str = "unknown"
    capability: str = "terminal_execute"


GRIP_RECEIPT_KIND = "grabowski.operator_grip_receipt"
GRIP_RECEIPT_SCHEMA_VERSION = 1
GRIP_RESULT_READBACK_KIND = "grabowski.grip_result_readback"
GRIP_RESULT_READBACK_SCHEMA_VERSION = 1
GRIP_RESULT_READBACK_MAX_BYTES = 128 * 1024
GRIP_RESULT_READBACK_ROOT = (
    Path.home() / ".local" / "state" / "grabowski" / "grip-result-readback"
)
DURABLE_GRIP_RESULT_READBACK_GRIPS = frozenset({"secret-pty-getpass-probe"})
# Captured only after the existing execution path returned; no new pre-dispatch
# gate and no reclassification of exceptions.
POST_RESULT_READBACK_GRIPS = frozenset({"captain-run", "pr-base-converge"})
_GRIP_RESULT_MILESTONE_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,95}\Z")
READ_ONLY = "read_only"
MUTATING = "mutating"
INTRINSIC_PROTECTED_BRANCHES = frozenset({"main", "master"})
REMOTE_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
PR_BASE_CONVERGE_VERIFY_ATTEMPTS = 4
PR_BASE_CONVERGE_VERIFY_DELAYS_SECONDS = (0.0, 0.5, 1.0)
WORKTREE_HYGIENE_CONFIRMATION = "reconcile-terminal-worktrees"
WORKTREE_HYGIENE_MAX_ACTIONS = 8
WORKTREE_HYGIENE_ARCHIVE_HANDOFF_SECONDS = 60
WORKTREE_HYGIENE_MAX_CANDIDATES = 32
REPOSKOP_RETIREMENT_SURFACE_BY_CONNECTOR_ID = {
    "primary": "grabowski",
    "kleiner-maulwurf": "der_kleine_maulwurf",
}
REPOSKOP_RETIREMENT_PUBLIC_FIELDS = frozenset(
    {
        "request_id",
        "observation_id",
        "query",
        "matched_tool_names",
        "source_reference",
    }
)
REPOSKOP_RETIREMENT_SERVER_BINDING_FIELDS = frozenset(
    {
        "schema_version",
        "connector_id",
        "surface_id",
        "client_scope_kind",
        "client_scope_sha256",
        "state_scope_sha256",
        "runtime_binding_sha256",
        "release_id",
        "repo_head",
        "registered_names_sha256",
        "agent_instructions_sha256",
    }
)

SITUATION_ACCEPTANCE_IDS = (
    "situation-readonly",
    "core-state-fields",
    "snapshot-digest",
    "next-safe-grip",
    "tests",
)
SITUATION_CHECK_REPO_STATE = "repo_state"
SITUATION_CHECK_PR_STATE = "pr_state"
SITUATION_CHECK_SNAPSHOT_DIGEST = "snapshot_digest"
SITUATION_CHECK_NEXT_SAFE_GRIP = "next_safe_grip"
SITUATION_NON_CLAIMS = (
    "does not refresh connectors",
    "does not mutate repositories",
    "does not dispatch work",
    "does not complete Bureau tasks",
    "does not establish Bureau truth",
)


GRIP_SPECS: dict[str, GripSpec] = {
    "repo-orient": GripSpec(
        name="repo-orient",
        version="1.0",
        summary="Orient on a Git checkout without mutating it.",
        effect=READ_ONLY,
        required_parameters=("repo",),
        acceptance_ids=("acceptance-1", "acceptance-2"),
        runner="repo_orient",
    ),
    "pr-check-readiness": GripSpec(
        name="pr-check-readiness",
        version="1.0",
        summary="Check whether a checkout is shaped like a publishable PR branch.",
        effect=READ_ONLY,
        required_parameters=("repo",),
        acceptance_ids=("acceptance-1", "acceptance-2"),
        runner="pr_check_readiness",
    ),
    "worktree-orient": GripSpec(
        name="worktree-orient",
        version="1.0",
        summary="Orient on Git worktrees without mutating them.",
        effect=READ_ONLY,
        required_parameters=("repo",),
        acceptance_ids=("worktree-orient-grip", "dirty-and-stale-visible", "next-safe-grip", "focused-tests"),
        runner="worktree_orient",
    ),
    "work-acquire": GripSpec(
        name="work-acquire",
        version="1.0",
        summary="Atomically bind one controller lane, acquire narrow leases and prepare an exact isolated worktree.",
        effect=MUTATING,
        required_parameters=(
            "source_kind",
            "source_id",
            "controller_actor",
            "repo",
            "base_head",
            "branch",
            "target_path",
            "purpose",
            "retention_until_unix",
            "idempotency_key",
        ),
        acceptance_ids=(
            "source-and-controller-bound",
            "lease-and-worktree-bound",
            "decision-explicit",
            "single-writer-authority-visible",
            "durable-lane-receipt",
        ),
        runner="work_acquire",
        operation_effect_class="worktree_admin",
        operation_class="worktree-admin",
    ),
    "worktree-ensure": GripSpec(
        name="worktree-ensure",
        version="1.0",
        summary=(
            "Ensure one exact Git worktree under pre-acquired owner-bound leases with durable "
            "idempotent recovery; use work-acquire when the leases do not exist yet."
        ),
        effect=MUTATING,
        required_parameters=(
            "repo",
            "base_head",
            "branch",
            "target_path",
            "lease_owner_id",
            "purpose",
            "retention_until_unix",
            "source_kind",
            "source_id",
            "artifact_class",
            "idempotency_key",
        ),
        acceptance_ids=(
            "typed-inputs",
            "lease-bound",
            "idempotent-replay",
            "post-state-readback",
            "durable-receipt",
        ),
        runner="worktree_ensure",
        operation_effect_class="worktree_admin",
        operation_class="worktree-admin",
    ),
    "worktree-hygiene-reconcile": GripSpec(
        name="worktree-hygiene-reconcile",
        version="1.0",
        summary="Reconcile owned or exactly merge-proven terminal worktrees through recovery-first archival and typed cleanup.",
        effect=MUTATING,
        required_parameters=("repo", "owner_id", "apply_cleanup", "confirmation"),
        acceptance_ids=(
            "owner-or-exact-merge-proof-bound",
            "merged-pr-head-bound",
            "dirty-and-coordinated-fail-closed",
            "recovery-before-cleanup",
            "typed-dry-run-before-apply",
            "bounded-actions",
        ),
        runner="worktree_hygiene_reconcile",
        uses_github=True,
        operation_effect_class="worktree_admin",
        operation_class="worktree-admin",
    ),
    "checkout-binding-terminal-preview": GripSpec(
        name="checkout-binding-terminal-preview",
        version="1.1",
        summary="Preview one evidence-bound terminal transition for a missing or safely retained managed checkout.",
        effect=MUTATING,
        required_parameters=("checkout_key",),
        acceptance_ids=(
            "checkout-key-bound",
            "preview-effect-gated",
            "terminal-evidence-visible",
            "coordination-visible",
            "preview-digest-bound",
        ),
        runner="checkout_binding_terminal_preview",
        operation_effect_class="worktree_admin",
        operation_class="worktree-admin",
    ),
    "checkout-binding-terminal-apply": GripSpec(
        name="checkout-binding-terminal-apply",
        version="1.0",
        summary="CAS-apply one evidence-bound terminal transition for a missing or safely retained managed checkout.",
        effect=MUTATING,
        required_parameters=(
            "checkout_key",
            "owner_id",
            "expected_preview_sha256",
            "preview_created_at_unix",
            "confirmation",
        ),
        acceptance_ids=(
            "checkout-key-bound",
            "preview-cas-bound",
            "terminal-source-revalidated",
            "lifecycle-only-effect",
            "active-capacity-transition",
            "durable-receipt",
        ),
        runner="checkout_binding_terminal_apply",
        operation_effect_class="worktree_admin",
        operation_class="worktree-admin",
    ),
    "checkout-binding-identity-rebind-preview": GripSpec(
        name="checkout-binding-identity-rebind-preview",
        version="1.2",
        summary="Preview one clean remote-secured managed checkout bounded identity rebind.",
        effect=MUTATING,
        required_parameters=("checkout_key",),
        acceptance_ids=(
            "checkout-key-bound",
            "identity-drift-mode-bound",
            "clean-uncoordinated",
            "remote-and-identity-proven",
            "snapshot-bound",
        ),
        runner="checkout_binding_identity_rebind_preview",
        operation_effect_class="worktree_admin",
        operation_class="worktree-admin",
    ),
    "checkout-binding-identity-rebind-apply": GripSpec(
        name="checkout-binding-identity-rebind-apply",
        version="1.1",
        summary="CAS-apply one preview-bound lifecycle identity rebind mode without Git, owner, archive or cleanup effects.",
        effect=MUTATING,
        required_parameters=(
            "checkout_key",
            "owner_id",
            "expected_snapshot_sha256",
            "preview_created_at_unix",
            "confirmation",
        ),
        acceptance_ids=(
            "checkout-key-bound",
            "snapshot-cas-bound",
            "retention-live-revalidated",
            "identity-only-effect",
            "target-identity-converged",
        ),
        runner="checkout_binding_identity_rebind_apply",
        operation_effect_class="worktree_admin",
        operation_class="worktree-admin",
    ),
    "checkout-owner-handoff-preview": GripSpec(
        name="checkout-owner-handoff-preview",
        version="1.1",
        summary="Preview exact owner alignment for one clean managed checkout with only owner drift.",
        effect=MUTATING,
        required_parameters=(
            "repo", "checkout_path", "source_lifecycle_owner_id",
            "source_retention_owner_id", "target_owner_id", "expected_head",
        ),
        acceptance_ids=(
            "exact-checkout-bound", "owner-drift-only", "clean-uncoordinated",
            "snapshot-bound",
        ),
        runner="checkout_owner_handoff_preview",
        operation_effect_class="worktree_admin",
        operation_class="worktree-admin",
    ),
    "checkout-owner-handoff-apply": GripSpec(
        name="checkout-owner-handoff-apply",
        version="1.0",
        summary="CAS-align lifecycle and retention ownership for one clean managed checkout.",
        effect=MUTATING,
        required_parameters=(
            "repo", "checkout_path", "source_lifecycle_owner_id",
            "source_retention_owner_id", "target_owner_id", "expected_head",
            "expected_snapshot_sha256", "preview_created_at_unix", "confirmation",
        ),
        acceptance_ids=(
            "exact-checkout-bound", "snapshot-cas-bound", "owner-drift-only",
            "ownership-converged", "no-cleanup-effect",
        ),
        runner="checkout_owner_handoff_apply",
        operation_effect_class="worktree_admin",
        operation_class="worktree-admin",
    ),
    "post-merge-sync": GripSpec(
        name="post-merge-sync",
        version="1.0",
        summary="Plan post-merge local synchronization as a dry-run grip.",
        effect=READ_ONLY,
        required_parameters=("repo", "target_branch"),
        acceptance_ids=("acceptance-1", "acceptance-2"),
        runner="post_merge_sync",
    ),
    "post-merge-sync-apply": GripSpec(
        name="post-merge-sync-apply",
        version="1.1",
        summary="Apply one exact protected-branch post-merge fast-forward under an exclusive repository guard.",
        effect=MUTATING,
        required_parameters=(
            "repo",
            "target_branch",
            "expected_local_head",
            "expected_remote_head",
            "expected_physical_identity_sha256",
            "confirmation",
        ),
        acceptance_ids=(
            "physical-checkout-bound",
            "protected-canonical-checkout",
            "clean-exact-preimage",
            "remote-head-bound",
            "fast-forward-only",
            "worktree-common-dir-branch-serialized",
            "branch-ref-cas",
            "post-state-verified",
            "outcome-unknown-fail-closed",
        ),
        runner="post_merge_sync_apply",
        operation_effect_class="worktree_admin",
        operation_class="worktree-admin",
    ),
    "situation": GripSpec(
        name="situation",
        version="1.0",
        summary="Summarize repo, PR, Bureau and grip context without mutating anything.",
        effect=READ_ONLY,
        required_parameters=("repo",),
        acceptance_ids=SITUATION_ACCEPTANCE_IDS,
        runner="situation",
        uses_github=True,
    ),
    "scout": GripSpec(
        name="scout",
        version="1.0",
        summary="Report only actionable changes across repository, PR and runtime signals.",
        effect=READ_ONLY,
        required_parameters=("repo",),
        acceptance_ids=("only-changes", "pr-and-runtime-drift", "disable-switch", "no-mutation"),
        runner="scout",
        uses_github=True,
    ),
    "runtime-deploy-check": GripSpec(
        name="runtime-deploy-check",
        version="1.0",
        summary="Check whether one registered runtime deployment adapter is ready without scheduling a deployment.",
        effect=READ_ONLY,
        required_parameters=("adapter", "expected_head"),
        acceptance_ids=("registered-adapter", "expected-head-bound", "deploy-preflight-readonly"),
        runner="runtime_deploy_check",
    ),
    "runtime-refresh-lease-release": GripSpec(
        name="runtime-refresh-lease-release",
        version="1.1",
        summary="Release one terminal Bureau runtime-refresh attempt's exact unchanged path leases.",
        effect=MUTATING,
        required_parameters=("target_sha256", "result_sha256"),
        acceptance_ids=(
            "canonical-terminal-receipt",
            "exact-intent-resource-binding",
            "unchanged-owner-release",
            "idempotent-reacquire-ready",
        ),
        runner="runtime_refresh_lease_release",
    ),
    "task-attention-decision": GripSpec(
        name="task-attention-decision",
        version="1.0",
        summary="Record one create-only, outcome-bound attention decision for the current task attempt.",
        effect=MUTATING,
        required_parameters=(
            "task_id",
            "decision",
            "expected_attempt",
            "expected_unit",
            "expected_authoritative_unit",
            "expected_argv_sha256",
            "expected_execution_envelope_sha256",
            "outcome_receipt_sha256",
            "authority",
            "evidence_ref",
        ),
        acceptance_ids=(
            "current-task-outcome-bound",
            "create-only-decision",
            "idempotent-replay",
            "task-store-unchanged",
        ),
        runner="task_attention_decision",
    ),
    "task-attention-reconciliation": GripSpec(
        name="task-attention-reconciliation",
        version="1.0",
        summary="Classify a bounded attention-task snapshot from outcome and create-only decision evidence.",
        effect=READ_ONLY,
        required_parameters=(),
        acceptance_ids=(
            "bounded-task-snapshot",
            "decision-evidence-validated",
            "conservative-classification",
            "no-probes-or-mutation",
        ),
        runner="task_attention_reconciliation",
    ),
    "task-closeout-archive": GripSpec(
        name="task-closeout-archive",
        version="1.0",
        summary="Archive and project one retention-eligible terminal task after evidence-bound closeout revalidation.",
        effect=MUTATING,
        required_parameters=(
            "task_id",
            "expected_attempt",
            "expected_unit",
            "expected_authoritative_unit",
            "expected_argv_sha256",
            "expected_execution_envelope_sha256",
            "expected_lifecycle_receipt_sha256",
            "minimum_age_seconds",
            "execution_id",
        ),
        acceptance_ids=(
            "closeout-ready",
            "retention-revalidated",
            "archive-effect-receipt",
            "projection-readback",
            "exact-resource-leases-released",
        ),
        runner="task_closeout_archive",
    ),
    "bureau-pickup-execute": GripSpec(
        name="bureau-pickup-execute",
        version="1.0",
        summary="Execute one Registry-root-bound coordinated Bureau pickup through the typed adapter.",
        effect=MUTATING,
        required_parameters=("request",),
        acceptance_ids=(
            "typed-request",
            "registry-root-bound",
            "lease-journal-bound",
            "commit-outcome-explicit",
        ),
        runner="bureau_pickup_execute",
    ),
    "bureau-pickup-status": GripSpec(
        name="bureau-pickup-status",
        version="1.0",
        summary="Read one coordinated Bureau pickup and its owner-bound lease state.",
        effect=READ_ONLY,
        required_parameters=("run_id",),
        acceptance_ids=(
            "run-id-bound",
            "authoritative-status-read",
            "lease-state-visible",
            "no-mutation",
        ),
        runner="bureau_pickup_status",
    ),
    "bureau-pickup-release": GripSpec(
        name="bureau-pickup-release",
        version="1.0",
        summary="Release one terminal pickup or retire one exactly published PR writer.",
        effect=MUTATING,
        required_parameters=("run_id",),
        acceptance_ids=(
            "run-id-bound",
            "terminal-readback-bound",
            "exact-owner-resources",
            "idempotent-release",
        ),
        runner="bureau_pickup_release",
    ),
    "bureau-pickup-orphan-reconcile": GripSpec(
        name="bureau-pickup-orphan-reconcile",
        version="1.0",
        summary="Terminalize exactly one unbound coordinated pickup and release only its unchanged owner-bound leases.",
        effect=MUTATING,
        required_parameters=("request",),
        acceptance_ids=(
            "typed-request",
            "run-id-bound",
            "digest-cas-bound",
            "terminal-or-readback-explicit",
            "terminal-preservation-or-readback",
        ),
        runner="bureau_pickup_orphan_reconcile",
    ),
    "browser-semantic-observe": GripSpec(
        name="browser-semantic-observe",
        version="1.0",
        summary=(
            "Observe one isolated browser worker through the canonical semantic "
            "gateway without introducing a second browser contract."
        ),
        effect=READ_ONLY,
        required_parameters=("worker_id",),
        acceptance_ids=(
            "canonical-semantic-gateway",
            "read-only-publication",
            "semantic-receipt-preserved",
            "no-second-browser-contract",
        ),
        runner="browser_semantic_observe",
        operation_effect_class="browser_semantic",
        operation_class="browser-semantic-observe",
        capability="browser_worker",
    ),
    "browser-semantic-act": GripSpec(
        name="browser-semantic-act",
        version="1.0",
        summary=(
            "Act on one snapshot-bound browser intent through the canonical semantic "
            "gateway under the mutating grip envelope."
        ),
        effect=MUTATING,
        required_parameters=("worker_id", "action_kind"),
        acceptance_ids=(
            "canonical-semantic-gateway",
            "mutation-envelope",
            "semantic-outcome-preserved",
            "retry-authority-not-widened",
        ),
        runner="browser_semantic_act",
        operation_effect_class="browser_semantic",
        operation_class="browser-semantic-act",
        capability="browser_worker",
    ),
    "connector-snapshot-bind": GripSpec(
        name="connector-snapshot-bind",
        version="1.1",
        summary=(
            "Bind one client-declared connector tool snapshot, with optional bounded "
            "sentinel schemas, to the current server release and tool contract."
        ),
        effect=MUTATING,
        required_parameters=(
            "client_id",
            "session_id",
            "observed_tool_count",
            "observed_names_sha256",
            "observed_release_id",
            "observed_agent_instructions_sha256",
        ),
        acceptance_ids=(
            "client-declaration-bounded",
            "server-tool-contract-bound",
            "release-bound",
            "private-receipt-persisted",
        ),
        runner="connector_snapshot_bind",
    ),
    "reposkop-retirement-surface-observe": GripSpec(
        name="reposkop-retirement-surface-observe",
        version="1.0",
        summary=(
            "Persist one request-, principal-, state-scope- and runtime-bound ChatGPT "
            "Reposkop tool-discovery observation without promoting generic platform convergence."
        ),
        effect=MUTATING,
        required_parameters=(
            "request_id",
            "observation_id",
            "query",
            "matched_tool_names",
            "source_reference",
        ),
        acceptance_ids=(
            "server-principal-bound",
            "state-store-bound",
            "runtime-bound",
            "request-contract-bound",
            "surface-query-complete",
            "generic-publication-not-promoted",
            "private-retirement-evidence-persisted",
        ),
        runner="reposkop_retirement_surface_observe",
    ),
    "n8n-workflow-edge-verify": GripSpec(
        name="n8n-workflow-edge-verify",
        version="1.0",
        summary=(
            "Read and semantically verify one fixed-profile n8n workflow edge state without "
            "returning workflow bodies, credential references or secret material."
        ),
        effect=READ_ONLY,
        required_parameters=(
            "provider_profile",
            "secret_path",
            "expected_secret_sha256",
            "expected_state",
        ),
        acceptance_ids=(
            "provider-profile-bound",
            "secret-hash-bound",
            "provider-readback",
            "semantic-state-bound",
            "no-provider-mutation",
        ),
        runner="n8n_workflow_edge_verify",
        operation_effect_class="external_provider",
        operation_class="n8n-workflow-edge-verify",
    ),
    "n8n-workflow-edge-apply": GripSpec(
        name="n8n-workflow-edge-apply",
        version="1.1",
        summary=(
            "Precondition-apply exactly one fixed-profile isolated-source n8n edge, revalidate "
            "the exact provider snapshot immediately before PUT, and read the provider back."
        ),
        effect=MUTATING,
        required_parameters=(
            "provider_profile",
            "secret_path",
            "expected_secret_sha256",
            "expected_version_id",
            "expected_response_sha256",
        ),
        acceptance_ids=(
            "provider-profile-bound",
            "secret-hash-bound",
            "revision-precondition-bound",
            "provider-prewrite-revalidated",
            "provider-concurrency-contract-explicit",
            "single-edge-only",
            "provider-post-readback",
            "receipt-bound-effect",
        ),
        runner="n8n_workflow_edge_apply",
        operation_effect_class="external_provider",
        operation_class="n8n-workflow-edge-apply",
    ),
    "secret-pty-getpass-probe": GripSpec(
        name="secret-pty-getpass-probe",
        version="1.0",
        summary=(
            "Run the fixed recovery-gated T172 double-getpass probe through the root-owned "
            "secret PTY broker while keeping secret bytes outside grip parameters and receipts."
        ),
        effect=MUTATING,
        required_parameters=("source_path", "expected_source_sha256"),
        acceptance_ids=(
            "secret-hash-bound",
            "broker-contract-bound",
            "exclusive-host-lease-bound",
            "double-getpass-complete",
            "secret-output-redacted",
            "temporary-authority-cleaned",
            "host-lease-released",
            "retry-locked",
        ),
        runner="secret_pty_getpass_probe",
        operation_effect_class="privileged_execution",
        operation_class="secret-pty-getpass-probe",
        capability="power_execute",
    ),
    "grip-result-readback": GripSpec(
        name="grip-result-readback",
        version="1.0",
        summary=(
            "Read one durable secret-free result projection for a non-repeatable grip "
            "without re-running the original grip."
        ),
        effect=READ_ONLY,
        required_parameters=("receipt_sha256",),
        acceptance_ids=(
            "receipt-sha-bound",
            "durable-result-integrity",
            "no-retry-authority",
        ),
        runner="grip_result_readback",
        capability="file_read",
    ),
    "transport-roundtrip": GripSpec(
        name="transport-roundtrip",
        version="2.2",
        summary=(
            "Issue a private exact-target challenge or atomically execute its target. "
            "action=begin requires target_tool_name and target_arguments. For shared_unlabeled "
            "cross-call execution, action=execute canonically carries the returned challenge, "
            "exact target_tool_name and exact unchanged target_arguments. Challenge-only execute "
            "is a same-process optimization when that exact target is still retained. "
            "action=ack remains available only for a stable client-declared scope and is "
            "fail-closed for shared_unlabeled callers."
        ),
        effect=MUTATING,
        required_parameters=("action",),
        acceptance_ids=(
            "client-scope-bound",
            "runtime-contract-bound",
            "response-roundtrip",
            "exact-target-bound",
            "private-receipt-persisted",
        ),
        runner="transport_roundtrip",
    ),
    "convergence-assess": GripSpec(
        name="convergence-assess",
        version="1.0",
        summary="Evaluate one hash-bound convergence request with the pinned external protocol before closure.",
        effect=READ_ONLY,
        required_parameters=("request_path", "expected_request_sha256", "expected_protocol_head"),
        acceptance_ids=(
            "protocol-identity-bound",
            "request-hash-bound",
            "deterministic-assessment",
            "terminal-closure-gate",
        ),
        runner="convergence_assess",
    ),
    "gate-evidence-preflight": GripSpec(
        name="gate-evidence-preflight",
        version="1.0",
        summary="Prepare bounded evidence for one fail-closed gate without granting execution authority.",
        effect=READ_ONLY,
        required_parameters=(
            "gate_owner",
            "policy_boundary",
            "target",
            "scope",
            "expected_identity",
            "evidence",
            "attempt",
        ),
        acceptance_ids=(
            "typed-gate-input",
            "required-evidence-visible",
            "changed-retry-bound",
            "no-policy-authority",
        ),
        runner="gate_evidence_preflight",
    ),
    "convergence-state-classify": GripSpec(
        name="convergence-state-classify",
        version="1.0",
        summary="Classify bounded historical states from explicit evidence without rewriting history.",
        effect=READ_ONLY,
        required_parameters=("records",),
        acceptance_ids=(
            "bounded-records",
            "evidence-only-classification",
            "contradictions-visible",
            "no-history-mutation",
        ),
        runner="convergence_state_classify",
    ),
    "mechanic-loop": GripSpec(
        name="mechanic-loop",
        version="1.0",
        summary="Run a bounded sequence of normal receipt-bound grips.",
        effect=MUTATING,
        required_parameters=("actions",),
        acceptance_ids=("normal-grips-only", "scope-visible", "receipt-per-grip"),
        runner="mechanic_loop",
        uses_github=True,
    ),
    "saga-plan": GripSpec(
        name="saga-plan",
        version="1.0",
        summary="Build one immutable five-phase operator saga plan without executing effects.",
        effect=READ_ONLY,
        required_parameters=("saga_kind", "target", "idempotency_key"),
        acceptance_ids=("named-saga", "five-phase-contract", "identity-bound", "captain-boundary"),
        runner="saga_plan",
    ),
    "saga-run": GripSpec(
        name="saga-run",
        version="1.0",
        summary="Run only the normal Mechanic prepare phase of one exact saga and emit a Captain handoff.",
        effect=MUTATING,
        required_parameters=("saga_kind", "target", "idempotency_key", "expected_plan_sha256"),
        acceptance_ids=("plan-bound", "mechanic-receipts", "captain-handoff-only", "no-blind-retry"),
        runner="saga_run",
        uses_github=True,
        operation_effect_class="orchestration",
        operation_class="operator-saga-prepare",
    ),
    "saga-settle": GripSpec(
        name="saga-settle",
        version="1.0",
        summary="Settle one exact saga from verified run/Captain references or explicit legacy plan parameters and typed live readback.",
        effect=READ_ONLY,
        required_parameters=("run_receipt", "captain_result"),
        acceptance_ids=("plan-run-captain-bound", "captain-audit-bound", "live-readback-bound", "partial-failure-explicit", "authority-preserved"),
        runner="saga_settle",
        uses_github=True,
    ),
    "saga-external-merge-closeout": GripSpec(
        name="saga-external-merge-closeout",
        version="1.0",
        summary="Persist one externally merged PR saga without granting retroactive Captain success.",
        effect=MUTATING,
        required_parameters=(
            "saga_kind", "target", "idempotency_key", "expected_plan_sha256",
            "run_receipt", "captain_result",
        ),
        acceptance_ids=(
            "plan-run-audit-bound",
            "Captain-no-dispatch-proven",
            "protected-merge-ancestry-proven",
            "terminal-audit-recorded",
            "Captain-authority-preserved",
        ),
        runner="saga_external_merge_closeout",
        uses_github=True,
        operation_effect_class="orchestration",
        operation_class="operator-saga-external-closeout",
    ),
    "captain-preflight": GripSpec(
        name="captain-preflight",
        version="1.2",
        summary="Evaluate Captain authority gates for high-impact actions without executing privileged mutations.",
        effect=READ_ONLY,
        required_parameters=("actions",),
        acceptance_ids=("high-impact-marked", "recovery-or-irreversibility", "target-change-record"),
        runner="captain_preflight",
    ),
    "captain-settlement-prepare": GripSpec(
        name="captain-settlement-prepare",
        version="1.0",
        summary="Prepare one exact PR settlement from policy-validated local or sealed review and live evidence without executing it.",
        effect=READ_ONLY,
        required_parameters=("actions", "prepare_pr_settlement"),
        acceptance_ids=("settlement-request-prepared",),
        runner="captain_settlement_prepare",
        uses_github=True,
    ),
    "captain-run": GripSpec(
        name="captain-run",
        version="1.1",
        summary="Execute action-specific Captain operations when autonomy gates are satisfied.",
        effect=MUTATING,
        required_parameters=("actions",),
        acceptance_ids=("captain-gates-pass", "execution-intent-bound", "trusted-owner-autonomy", "receipt-bound-execution"),
        runner="captain_run",
        uses_github=True,
    ),
    "operator-obligation-open": GripSpec(
        name="operator-obligation-open",
        version="1.0",
        summary="Open a durable acceptance-bound operator obligation before nontrivial work.",
        effect=MUTATING,
        required_parameters=("obligation_id", "objective", "acceptance"),
        acceptance_ids=("durable-open", "acceptance-bound", "response-remains-open"),
        runner="operator_obligation_open",
    ),
    "operator-obligation-list": GripSpec(
        name="operator-obligation-list",
        version="1.0",
        summary="List bounded operator obligations so interrupted work can be resumed.",
        effect=READ_ONLY,
        required_parameters=(),
        acceptance_ids=("bounded-list", "origin-filter", "continuation-attention"),
        runner="operator_obligation_list",
    ),
    "operator-obligation-status": GripSpec(
        name="operator-obligation-status",
        version="1.0",
        summary="Read whether an operator obligation still requires continuation.",
        effect=READ_ONLY,
        required_parameters=("obligation_id",),
        acceptance_ids=("integrity-bound-read", "continuation-decision", "no-completion-inference"),
        runner="operator_obligation_status",
    ),
    "operator-obligation-evidence-assess": GripSpec(
        name="operator-obligation-evidence-assess",
        version="1.1",
        summary="Shadow-assess or prepare source-bound operator-obligation evidence without changing closeout truth.",
        effect=READ_ONLY,
        required_parameters=("mode",),
        acceptance_ids=("read-only-shadow", "bounded-assessment", "no-completion-authority"),
        runner="operator_obligation_evidence_assess",
    ),
    "operator-obligation-close": GripSpec(
        name="operator-obligation-close",
        version="1.1",
        summary="Close an operator obligation with explicit process-only or convergence-bound completion semantics.",
        effect=MUTATING,
        required_parameters=("obligation_id", "outcome", "evidence"),
        acceptance_ids=(
            "open-binding",
            "delegation-live-observation",
            "completion-classification",
            "systemic-convergence-gate",
            "terminal-shape",
            "create-only-close",
            "response-end-decision",
        ),
        runner="operator_obligation_close",
    ),
    "operator-obligation-resolve": GripSpec(
        name="operator-obligation-resolve",
        version="1.0",
        summary="Resolve a blocked or delegated obligation as historical, superseded, or explicitly deferred.",
        effect=MUTATING,
        required_parameters=("obligation_id", "disposition", "evidence"),
        acceptance_ids=(
            "open-and-close-binding",
            "resolution-evidence-bound",
            "delegation-terminal-observation",
            "create-only-resolution",
            "attention-projection",
        ),
        runner="operator_obligation_resolve",
    ),
    "branch-publish": GripSpec(
        name="branch-publish",
        version="1.0",
        summary="Publish the current HEAD to a work branch with expected-head verification.",
        effect=MUTATING,
        required_parameters=("repo", "branch", "expected_head"),
        acceptance_ids=("acceptance-1", "acceptance-2"),
        runner="branch_publish",
        operation_effect_class="publication",
        operation_class="push",
    ),
    "agent-execution-happy-path": GripSpec(
        name="agent-execution-happy-path",
        version="1.2",
        summary=(
            "Bind one bounded Source request to Route/ExecutionPlan/Work Lane/Agent Workspace, "
            "or resume an existing lane-backed Workspace, and advance its bound Candidate or Delivery profile to integration_ready."
        ),
        effect=MUTATING,
        required_parameters=("base", "title"),
        acceptance_ids=(
            "source-route-plan-bound",
            "source-lane-workspace-bound",
            "workspace-coordinator-bound",
            "revision-command-server-bound",
            "closed-candidate-exact",
            "candidate-integration-composed",
            "durable-continuation-bound",
            "unknown-effect-no-retry",
        ),
        runner="agent_execution_happy_path",
        uses_github=True,
        operation_effect_class="integration",
        operation_class="agent-execution-happy-path",
    ),
    "candidate-integration-ready": GripSpec(
        name="candidate-integration-ready",
        version="1.0",
        summary="Adopt one exact verified Candidate and publish its controller-owned commit to one exact ready PR.",
        effect=MUTATING,
        required_parameters=(
            "workspace_id",
            "expected_candidate_id",
            "expected_result_sha256",
            "base",
            "title",
        ),
        acceptance_ids=(
            "candidate-adoption-bound",
            "source-lane-terminal",
            "branch-published",
            "pr-exact-head",
            "source-lane-leases-released",
        ),
        runner="candidate_integration_ready",
        uses_github=True,
        operation_effect_class="integration",
        operation_class="candidate-integration-ready",
    ),
    "forrest-server-exit-apply": GripSpec(
        name="forrest-server-exit-apply",
        version="1.0",
        summary="Remove only Forrest's fixed HTTPS 443 serve route on commonserver after exact protected-route and backend-port preconditions.",
        effect=MUTATING,
        required_parameters=(),
        acceptance_ids=(
            "fixed-target-bound",
            "forrest-route-precondition",
            "backend-port-precondition",
            "https-443-only",
            "protected-8443-preserved",
            "provider-post-readback",
        ),
        runner="forrest_server_exit_apply",
        operation_effect_class="network_control",
        operation_class="forrest-server-exit",
    ),
    "remote-head-materialize": GripSpec(
        name="remote-head-materialize",
        version="1.1",
        summary=(
            "Import one exact remote branch head into local Git object storage "
            "for an existing clean Grabowski-owned writer lane while preserving "
            "that lane branch and worktree."
        ),
        effect=MUTATING,
        required_parameters=(
            "repo",
            "lane_id",
            "remote_branch",
            "expected_local_head",
            "expected_remote_head",
        ),
        acceptance_ids=(
            "lane-binding-exact",
            "lane-leases-live",
            "remote-head-exact",
            "object-import-ref-isolated",
            "fast-forward-ancestry",
            "lane-preserved",
            "successor-handoff-explicit",
        ),
        runner="remote_head_materialize",
        operation_effect_class="worktree_admin",
        operation_class="remote-head-materialize",
    ),
    "pr-base-converge": GripSpec(
        name="pr-base-converge",
        version="1.3",
        summary=(
            "Converge one exact open same-repository PR by merging the bound base/head commits and CAS-updating the existing PR head; optionally preview or apply an explicit same-path conflict resolution from prepared head blobs."
        ),
        effect=MUTATING,
        required_parameters=(
            "repo",
            "pr_number",
            "base",
            "expected_head",
            "expected_base_sha",
        ),
        acceptance_ids=(
            "pr-binding-exact",
            "base-identity-exact",
            "base-content-bound",
            "head-cas-bound",
            "same-pr-preserved",
            "prior-head-contained-after",
            "base-contained-after",
        ),
        runner="pr_base_converge",
        uses_github=True,
        operation_effect_class="publication",
        operation_class="pr-publication",
    ),
    "pr-create-or-update": GripSpec(
        name="pr-create-or-update",
        version="1.2",
        summary="Create or update an open PR with exact published-head and draft-state verification.",
        effect=MUTATING,
        required_parameters=("repo", "branch", "base", "expected_head", "title"),
        acceptance_ids=("acceptance-1", "acceptance-2"),
        runner="pr_create_or_update",
        uses_github=True,
        operation_effect_class="publication",
        operation_class="pr-publication",
    ),
}


GRIP_SURFACE_ALLOWLIST = frozenset(
    {
        "repo-orient",
        "worktree-orient",
        "work-acquire",
        "worktree-ensure",
        "worktree-hygiene-reconcile",
        "checkout-binding-terminal-preview",
        "checkout-binding-terminal-apply",
        "checkout-binding-identity-rebind-preview",
        "checkout-binding-identity-rebind-apply",
        "checkout-owner-handoff-preview",
        "checkout-owner-handoff-apply",
        "situation",
        "scout",
        "runtime-deploy-check",
        "runtime-refresh-lease-release",
        "task-attention-decision",
        "task-attention-reconciliation",
        "task-closeout-archive",
        "bureau-pickup-execute",
        "bureau-pickup-status",
        "bureau-pickup-release",
        "bureau-pickup-orphan-reconcile",
        "browser-semantic-observe",
        "browser-semantic-act",
        "connector-snapshot-bind",
        "reposkop-retirement-surface-observe",
        "n8n-workflow-edge-verify",
        "n8n-workflow-edge-apply",
        "secret-pty-getpass-probe",
        "grip-result-readback",
        "forrest-server-exit-apply",
        "transport-roundtrip",
        "convergence-assess",
        "gate-evidence-preflight",
        "convergence-state-classify",
        "mechanic-loop",
        "saga-plan",
        "saga-run",
        "saga-settle",
        "saga-external-merge-closeout",
        "captain-preflight",
        "captain-settlement-prepare",
        "captain-run",
        "pr-check-readiness",
        "post-merge-sync",
        "post-merge-sync-apply",
        "operator-obligation-open",
        "operator-obligation-list",
        "operator-obligation-status",
        "operator-obligation-evidence-assess",
        "operator-obligation-close",
        "operator-obligation-resolve",
        "branch-publish",
        "remote-head-materialize",
        "pr-base-converge",
        "pr-create-or-update",
        "candidate-integration-ready",
        "agent-execution-happy-path",
    }
)
GRIP_SURFACE_PROFILES = {"observer", "operator", "captain"}
GRIP_SURFACE_MUTATING_PROFILES = {"operator", "captain"}
GRIP_SURFACE_TARGETS = {
    "repo-orient": "repository checkout",
    "worktree-orient": "repository worktree inventory",
    "work-acquire": "one controller-owned work lane and exact isolated worktree",
    "worktree-ensure": "one exact repository worktree",
    "worktree-hygiene-reconcile": "terminal repository worktree lifecycle",
    "checkout-binding-terminal-preview": "one missing or safely retained managed checkout lifecycle binding",
    "checkout-binding-terminal-apply": "one preview-bound terminal checkout lifecycle transition",
    "checkout-binding-identity-rebind-preview": "one existing managed checkout with one proven bounded identity drift mode",
    "checkout-binding-identity-rebind-apply": "one snapshot-bound lifecycle and retention expected-identity update",
    "checkout-owner-handoff-preview": "one clean managed checkout with lifecycle/retention owner drift",
    "checkout-owner-handoff-apply": "one snapshot-bound managed checkout owner alignment",
    "situation": "repository and PR situation snapshot",
    "scout": "change-only repository, PR and runtime drift signal",
    "runtime-deploy-check": "registered runtime deployment adapter readiness",
    "runtime-refresh-lease-release": "one terminal Bureau runtime-refresh lease release",
    "task-attention-decision": "one create-only current-attempt attention decision",
    "task-attention-reconciliation": "bounded attention-task evidence classification",
    "task-closeout-archive": "one retention-eligible terminal task archive and current projection switch",
    "bureau-pickup-execute": "one Registry-root-bound coordinated Bureau pickup execution",
    "bureau-pickup-status": "one coordinated Bureau pickup status and lease projection",
    "bureau-pickup-release": "one terminal coordinated pickup lease release",
    "bureau-pickup-orphan-reconcile": "one exact unbound coordinated pickup reconciliation",
    "browser-semantic-observe": "one canonical semantic browser observation",
    "browser-semantic-act": "one snapshot-bound canonical semantic browser action",
    "connector-snapshot-bind": "one connector client snapshot receipt",
    "reposkop-retirement-surface-observe": (
        "one ChatGPT Reposkop retirement observation bound to server connector identity"
    ),
    "n8n-workflow-edge-verify": "one fixed-profile n8n workflow edge readback",
    "n8n-workflow-edge-apply": "one precondition-bound fixed-profile n8n single-edge mutation",
    "secret-pty-getpass-probe": "one fixed T172 recovery-gated root double-getpass secret PTY probe",
    "grip-result-readback": "one durable secret-free non-repeatable grip result projection",
    "transport-roundtrip": "one client-scope and runtime-bound transport roundtrip",
    "convergence-assess": "one hash-bound convergence closure assessment",
    "gate-evidence-preflight": "one fail-closed gate evidence preparation",
    "convergence-state-classify": "bounded historical convergence state records",
    "mechanic-loop": "bounded normal grip action sequence",
    "saga-plan": "one immutable named five-phase operator saga plan",
    "saga-run": "one exact saga prepare phase through mechanic-loop plus Captain handoff",
    "saga-settle": "one exact Saga run/Captain/live-readback settlement",
    "saga-external-merge-closeout": "one immutable externally merged PR Saga audit-only terminal closeout",
    "captain-preflight": "high-impact Captain action preflight only",
    "captain-settlement-prepare": "one read-only GitHub-backed PR settlement request preparation",
    "captain-run": "action-specific high-impact Captain execution",
    "pr-check-readiness": "pull request readiness evidence",
    "post-merge-sync": "post-merge local checkout sync",
    "post-merge-sync-apply": "one exact clean canonical protected branch plus its worktree and Git common directory",
    "operator-obligation-open": "one durable operator obligation open record",
    "operator-obligation-list": "bounded operator obligation continuation inventory",
    "operator-obligation-status": "one integrity-bound operator obligation status",
    "operator-obligation-evidence-assess": "one read-only operator obligation evidence shadow assessment",
    "operator-obligation-close": "one create-only operator obligation terminal record",
    "operator-obligation-resolve": "one create-only historical operator obligation resolution",
    "branch-publish": "git branch publication",
    "remote-head-materialize": "one exact remote branch head imported for one existing Grabowski-owned writer lane without moving that lane",
    "pr-base-converge": "one exact open same-repository GitHub pull request head branch",
    "pr-create-or-update": "GitHub pull request metadata",
    "candidate-integration-ready": "one closed verified Agent Workspace through controller custody to an exact ready PR",
    "agent-execution-happy-path": "one bounded Source request or lane-backed Agent Workspace through profile-bound autonomous coordination to integration_ready",
}
GRIP_SURFACE_RECOVERY_PATHS = {
    READ_ONLY: "rerun the grip with the same inputs; no local recovery should be required",
    MUTATING: "inspect the emitted receipt, verify target/scope, then use git/GitHub rollback or retry from the recorded head",
}
GRIP_RECOVERY_PATHS_BY_NAME = {
    "post-merge-sync-apply": (
        "read back the exact canonical checkout, protected branch, remote-tracking ref and advertised remote head; "
        "outcome_unknown never authorizes replay. Form a fresh intent only after authoritative readback establishes "
        "either the exact clean preimage or the exact clean final state."
    ),
    "remote-head-materialize": (
        "read back the exact writer lane, imported object and exact remote branch head before retry; "
        "never infer authority to advance the existing lane from an imported object; use work-acquire for a successor lane"
    ),
    "pr-base-converge": (
        "read back the same PR number, exact base SHA and current head before any retry; "
        "the exact-base merge plus exact-old-head Git CAS reconciles every non-successful push through remote-ref readback, and an outcome_unknown result must never be replayed or converted into a successor PR without fresh authoritative readback"
    ),
    "saga-run": (
        "inspect the nested mechanic-loop receipts; never invoke Captain from the saga runner. "
        "If Captain was later invoked and its outcome is ambiguous, obtain the target-specific typed readback "
        "and use saga-settle; never replay Captain from the saga receipt"
    ),
    "saga-settle": (
        "read-only repeat is allowed for runtime readback_pending; for recovery_required, repair named evidence "
        "and obtain authoritative target readback before any new Captain intent"
    ),
    "saga-external-merge-closeout": (
        "read the exact immutable external settlement audit record and current GitHub PR/base ancestry; "
        "do not replay Captain, change PR state, or promote external merge to Captain compliance"
    ),
    "agent-execution-happy-path": (
        "read back the exact Source-derived Work Lane, Workspace coordinator status, continuation job and any nested "
        "candidate-integration-ready receipt or immutable CandidateDeliveryManifest.v1; never replay an unknown lane/workspace/collect/revision/close/commit/adoption/push/PR "
        "effect without its named authoritative readback"
    ),
    "candidate-integration-ready": (
        "read back the immutable Candidate adoption, source Work Lane terminal state, remote branch and open PR; "
        "never repeat an ambiguous adoption or publication effect without exact target readback"
    ),
    "checkout-binding-terminal-apply": (
        "rerun checkout-binding-terminal-preview for the exact checkout key and apply only "
        "a fresh matching digest; never force-release leases, delete refs, or infer terminality "
        "from checkout absence"
    ),
    "checkout-binding-identity-rebind-apply": (
        "rerun checkout-binding-identity-rebind-preview only while the same bounded branch-rename or repo-path-canonicalization drift still exists; "
        "after outcome_unknown inspect lifecycle and retention identity before any retry; never rewrite "
        "Git history, change owner, archive or cleanup as recovery"
    ),
    "checkout-owner-handoff-apply": (
        "rerun checkout-owner-handoff-preview against the exact clean checkout and existing "
        "owner pair; after outcome_unknown inspect checkout binding reconciliation before retry"
    ),
    "runtime-refresh-lease-release": (
        "re-read the exact runtime-refresh result and inspect retained rows; "
        "never substitute generic or forced lease release"
    ),
    "bureau-pickup-execute": (
        "read bureau-pickup-status for the exact run; retain owner-bound leases on ambiguity; "
        "retry only after a named status change or use bureau-pickup-release after terminal readback"
    ),
    "bureau-pickup-status": "rerun the same read-only status grip against the exact run id",
    "bureau-pickup-release": (
        "read bureau-pickup-status for the exact run and inspect the release receipt; "
        "never substitute generic resource release or force-release"
    ),
    "bureau-pickup-orphan-reconcile": (
        "read bureau-pickup-status for the exact run; on outcome_unknown perform the named "
        "required readback before any retry; never substitute generic fail, release or force-release"
    ),
    "n8n-workflow-edge-apply": (
        "run n8n-workflow-edge-verify against the exact provider profile before any retry; "
        "after an ambiguous write, verify expected_state=final first and do not issue a new "
        "apply unless fresh readback proves the source is still isolated"
    ),
    "secret-pty-getpass-probe": (
        "inspect the rootbroker audit and exact host lease state after any ambiguous result; "
        "the PTY contract is retry_safe=false and a failed or lost response never authorizes "
        "an unchanged second privileged prompt session"
    ),
    "browser-semantic-act": (
        "honor the canonical gateway retry_readback contract; after outcome_unknown perform "
        "authoritative browser readback and form a new explicit intent instead of retrying "
        "the lost action"
    ),
    "transport-roundtrip": (
        "invoke the mutating MCP target normally; for shared_unlabeled cross-call execution, "
        "continue with action=execute, the returned challenge, exact target_tool_name and exact "
        "unchanged target_arguments. Challenge-only execute is only a same-process optimization "
        "while the server-retained target is fresh. The server reserves, consumes and dispatches "
        "through the normal central gate in one bounded operation. After an ambiguous target "
        "result, read back the target before any new challenge; no transport receipt grants retry authority"
    ),
}
# Conditional requirements cannot be expressed as static required_parameters,
# so the published contract carries them explicitly per action.
GRIP_CONDITIONAL_PRECONDITIONS = {
    "remote-head-materialize": (
        "lane_id must bind the supplied existing writer checkout and every lane resource lease must be live and owned by that lane",
        "main/master may be read as an exact source only with source_role=protected-base-object-only and a non-protected lane branch; default protected-source rejection remains; this mode grants no protected-ref mutation authority",
        "the effective remote must be SSH and the repository must be non-shallow; expected_remote_head must equal the advertised remote branch before, during and after object import; object import writes no FETCH_HEAD, tags, prune state or remote-tracking ref",
        "expected_local_head must be an ancestor of expected_remote_head; after import the durable lane and live leases are revalidated under the lane lock and the existing branch/worktree must still be clean at expected_local_head",
        "a differing remote head is handed off explicitly for successor work-acquire; this grip never moves the existing lane branch, pushes, changes PR metadata, merges a PR or grants Captain authority",
    ),
    "pr-base-converge": (
        "the PR must still be OPEN, same-repository, on the requested base branch and exact expected head before dispatch; expected_base_sha must match a fresh live base-ref read",
        "the head branch must not be main/master; existing review, saga and Captain evidence is intentionally invalidated by any resulting head change and must be renewed",
        "the update is constructed only from the exact expected head and exact expected base, then the existing head branch alone is CAS-published with an exact-old-head lease; a newer base can never be substituted into the merge commit",
        "the live base branch ref, not the PR baseRefOid projection, is read before no-op or publication success and again after publication; if it advances during the head update the applied head remains content-bound to the old exact base and the grip requires a fresh same-PR convergence instead of claiming currentness",
        "a non-successful or exceptional push response is reconciled by remote branch readback before return; outcome_unknown forbids an unchanged retry",
        "optional conflict_resolution preview returns exact stage bindings and, when all paths are explicitly selected, the resolved tree without any remote mutation; apply requires every live three-stage regular-file same-path binding and the exact preview tree; selected conflict content must already be prepared in the exact PR head",
        "conflict resolution does not establish semantic completeness; the normal fresh CI/review/Captain gates remain mandatory; unsupported conflicts fail closed",
        "this grip never closes the PR, creates a successor PR, merges or grants Captain authority",
    ),
    "agent-execution-happy-path": (
        "exactly one mode is required: workspace_id resumes one lane-backed Agent Workspace; otherwise source_kind, source_id, repo, source_revision, write_paths, objective, test_argv and retention_until_unix form one bounded Source request",
        "Source mode derives branch, target checkout, idempotency identity and canonical route server-side; mutable controller/scoped-writer routes additionally derive ExecutionPlan.v1, while direct-review routes return only a read-only source/revision/route binding; effect_profile defaults to candidate and delivery is an explicit scoped-writer-only opt-in; resume derives the profile from the lane plan",
        "callers cannot select branch, target, Candidate, delivery action or revision identities",
        "Source mode materializes one controller-owned Work Lane only for mutable controller or scoped-writer routes; direct_review_required routes create no Work Lane or Agent Workspace and hand back one read-only controller review binding; mutable controller routes stop at a lane-bound controller execution boundary, while scoped-writer routes bind scoped-writer authority without scoped_writer_argv so Agent Workspace remains the only delegated writer-start owner",
        "the internal execution coordinator owns no state store and may only collect, consume the one bounded candidate revision, or close through existing workspace seams",
        "ordinary pending async progress is handed to one deterministic existing Grabowski job; a continuation runner never creates another continuation job",
        "candidate-integration-ready remains the candidate-default P1-P5 path; delivery commit/push/PR runs internally only after exact closed PASS Candidate bindings and candidate/commit tree equality are revalidated",
        "writer delivery never terminalizes, releases, merges or deploys; the outer controller alone may terminalize pr_opened/pr_updated and snapshot-release exact lane leases",
    ),
    "candidate-integration-ready": (
        "workspace_id must name a closed lane-backed Agent Workspace whose current Candidate is fully PASS-verified; "
        "repository, work branch and adoption commit are derived from immutable workspace evidence, never caller-selected",
        "the source Work Lane becomes terminal candidate_adopted before branch/PR publication; its existing leases are retained only "
        "as short coordination until exact ready-PR readback and then released with snapshot guards",
    ),
    "checkout-binding-terminal-apply": (
        "requires the exact preview SHA-256, preview creation time and terminal-reconciliation confirmation; "
        "the existing reconciliation implementation revalidates terminal source evidence, coordination and CAS state",
    ),
    "checkout-binding-identity-rebind-apply": (
        "requires the exact dedicated rebind snapshot, preview time and confirmation; apply revalidates clean checkout, "
        "same owner, exactly one supported identity drift mode, remote security, coordination, live retention and both SQLite CAS preimages; branch rename additionally requires head ancestry, while repo-path canonicalization requires unchanged head/branch and same Git common-dir",
    ),
    "worktree-ensure": (
        "the leases for path:<target_path> and repo:<repo>:branch:<branch> must already be live "
        "and owned by lease_owner_id; worktree-ensure never creates or renews leases and rejects "
        "fail-closed with a typed lease_remediation otherwise",
        "prefer the work-acquire grip, which binds source, controller lane, both leases and the "
        "exact worktree atomically in one call",
    ),
    "work-acquire": (
        "source_kind may be bureau_task, github_issue, operator_obligation, thread_focus, work_lane, direct or direct-user; "
        "direct and direct-user are rebound server-side to durable work_lane lifecycle evidence, while unsupported "
        "source kinds fail closed before checkout creation",
    ),
    "operator-obligation-close": (
        "outcome=completed requires closure_classification with explicit convergence_required and reason; missing classification never defaults to process-only",
        "convergence_required=false is accepted only with reason=process_only and makes no systemic-convergence claim; an optional canonical system_convergence_plan is persisted as an explicit non-systemic/bypass binding",
        "convergence_required=true requires reason=systemic plus the exact passed convergence-assess grip result with a v2 terminally_closed assessment; its receipt, output, parameters, request file, protocol head, assessment id and closure_id=operator-obligation:<obligation_id> are revalidated before the create-only close",
        "when system_convergence_plan is supplied it is recomputed by the canonical convergence module, not by obligation code; systemic plan and assessment protocol heads must match",
        "blocked and delegated outcomes may not carry closure_classification",
    ),
    "reposkop-retirement-surface-observe": (
        "surface_id is never caller-supplied; the MCP wrapper derives it from the enrolled connector capability",
        "the server injects connector scope, per-user client-snapshot state scope and current runtime binding",
        "query must be exactly reposkop and every returned matching tool name must be supplied; any non-empty match set blocks retirement",
        "this grip never establishes or mutates generic platform_converged state",
    ),
    "n8n-workflow-edge-verify": (
        "provider_profile must be a server-known fixed target; expected_state must be isolated or final; "
        "secret_path content is never returned and must match expected_secret_sha256",
    ),
    "n8n-workflow-edge-apply": (
        "provider_profile must be a server-known fixed target; the current provider workflow must be inactive, "
        "semantically isolated and match expected_version_id plus expected_response_sha256 on both the initial "
        "read and an immediate pre-write re-read; only the named single edge may be added; post-readback is mandatory",
        "the n8n Public API update path is not treated as an atomic external-writer CAS boundary; a concurrent "
        "provider write after the final pre-write read remains outside this grip's guarantee",
    ),
    "browser-semantic-observe": (
        "the operation is fixed to observe; only worker_id and optional timeout_seconds, observation_filter "
        "and include_catalog are forwarded to the canonical browser_semantic_gateway",
    ),
    "browser-semantic-act": (
        "the operation is fixed to act; effect_class remains server-owned and cannot be supplied by the caller",
        "element_id, navigation_target and timeout_seconds are optional at the adapter boundary; intent-specific "
        "requirements plus snapshot, target and element validity remain exclusively the canonical "
        "browser_semantic_gateway contract",
    ),
    "secret-pty-getpass-probe": (
        "source_path must resolve through the configured secret-use roots and expected_source_sha256 must bind its exact current bytes",
        "the server acquires the exact root-contract required resource keys under the contract task owner only when every required key is initially free",
        "reference and session authority are minted server-side from the commit-bound action contract; the rootbroker independently revalidates the installed root-owned contract before spawn",
        "temporary reference/authority files and the exact acquired lease are cleaned in finally paths; secret bytes use only the existing bounded FD transport",
    ),
    "post-merge-sync-apply": (
        "target_branch must be main or master and already checked out in the primary canonical worktree",
        "expected_local_head must be an ancestor of expected_remote_head; both are exact Git object ids",
        "confirmation must equal apply-protected-post-merge-sync",
        "the operation acquires an exclusive broad repository guard plus exact checkout and Git-common-dir resources before any fetch/ref/worktree mutation",
        "any ambiguous post-effect state returns outcome_unknown with retry_authorized=false",
        "optional lifecycle=heim-pc-operator-entry only for exact canonical Heim-PC origin/main; separately leased user projection after verified Git synchronization; not eligible for Git-only replay",
    ),
    "transport-roundtrip": (
        "action=begin requires target_tool_name and target_arguments together; "
        "an unbound begin is refused fail-closed",
        "action=execute requires challenge_receipt_sha256; shared_unlabeled cross-call execution "
        "canonically supplies target_tool_name and target_arguments together, while the MCP wrapper "
        "may inject a fresh server-retained exact target only as a same-process optimization",
        "action=ack requires challenge_receipt_sha256 and must not carry target fields; "
        "shared_unlabeled callers are refused and must use action=execute",
    ),
}
MECHANIC_NORMAL_GRIPS = frozenset(
    {
        "bureau-pickup-status",
        "repo-orient",
        "worktree-orient",
        "work-acquire",
        "worktree-ensure",
        "situation",
        "scout",
        "runtime-deploy-check",
        "convergence-assess",
        "gate-evidence-preflight",
        "convergence-state-classify",
        "pr-check-readiness",
        "post-merge-sync",
        "branch-publish",
        "remote-head-materialize",
        "pr-base-converge",
        "pr-create-or-update",
    }
)
CAPTAIN_HIGH_IMPACT_ACTIONS = frozenset(
    {
        "pr-merge",
        "runtime-deploy",
        "service-restart",
        "fleet-mutation",
        "cleanup-apply",
    }
)
GRIP_SURFACE_CAPTAIN_ONLY = frozenset({"captain-preflight", "captain-settlement-prepare", "captain-run"})
MECHANIC_FORBIDDEN_EFFECTS = tuple(sorted(CAPTAIN_HIGH_IMPACT_ACTIONS | {"force-push", "secret-mutation", "database-migration", "privileged-broker-mutation"}))
GRIP_RISK_LEVELS = {
    name: (
        "high"
        if name in GRIP_SURFACE_CAPTAIN_ONLY
        or name in {"worktree-hygiene-reconcile", "task-closeout-archive", "secret-pty-getpass-probe"}
        else "medium"
        if spec.effect == MUTATING
        else "low"
    )
    for name, spec in GRIP_SPECS.items()
}
MECHANIC_MAX_ACTIONS = 10
CAPTAIN_MAX_ACTIONS = 10
CAPTAIN_SCOPE_RECOMMENDED_KEYS = ("allowed_effects", "forbidden_effects", "boundaries", "max_targets")
CAPTAIN_WILDCARD_TOKENS = frozenset({"*", "all", "any", "every", "wildcard"})
CAPTAIN_GENERIC_OPERATIONS = frozenset({"mutate", "change", "update", "apply", "operate", "do", "run"})
CAPTAIN_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
CAPTAIN_GATE_IDS = (
    "high-impact-marked",
    "target-bound",
    "scope-bound",
    "target-change-record",
    "recovery-or-irreversibility",
    "status-projection-fresh",
    "evidence-digest-bound",
    "execution-authority-present",
    "review-evidence-present",
    "independent-review-policy",
    "codex-review-settled",
    "diff-bound",
    "ci-green",
    "autonomy-policy",
    "human-authorization-present",
)
CAPTAIN_EXECUTABLE_ACTIONS = frozenset({"pr-merge", "runtime-deploy"})
CAPTAIN_TRUSTED_OWNER_AUTONOMY_POLICY = "act_unless_irreversible_or_ambiguous"
CAPTAIN_AUTHORITY_CONTRACT_VERSION = 1
CAPTAIN_ACTION_EVIDENCE_SCHEMA_VERSION = 1
CAPTAIN_AUTHORITY_CONTRACT_SURFACES = frozenset({"captain-preflight", "captain-run"})
CAPTAIN_COMMAND_OUTPUT_PREVIEW_LIMIT = 4096
CAPTAIN_POST_MERGE_VERIFY_ATTEMPTS = 3
CAPTAIN_POST_MERGE_VERIFY_DELAYS_SECONDS = (0.5, 1.0)
RUNTIME_DEPLOY_ADAPTER_GRABOWSKI_SELF = "grabowski-self"
RUNTIME_DEPLOY_ADAPTERS = frozenset({RUNTIME_DEPLOY_ADAPTER_GRABOWSKI_SELF})
RUNTIME_DEPLOY_GRABOWSKI_SERVICE = "grabowski-mcp"
RUNTIME_DEPLOY_GRABOWSKI_REPO = "heimgewebe/grabowski"
RUNTIME_DEPLOY_GRABOWSKI_TARGET = "heim-pc"
RUNTIME_DEPLOY_DEFAULT_DELAY_SECONDS = 8
RUNTIME_DEPLOY_MIN_DELAY_SECONDS = 5
RUNTIME_DEPLOY_MAX_DELAY_SECONDS = 60
CAPTAIN_PREFLIGHT_SETTLE_ATTEMPTS = 3
CAPTAIN_PREFLIGHT_SETTLE_DELAYS_SECONDS = (0.5, 1.0)
CAPTAIN_PREFLIGHT_TRANSIENT_ERRORS = frozenset({
    "pr_mergeable_not_confirmed_before_execution",
    "pr_merge_state_not_clean_before_execution",
})
CAPTAIN_STATUS_PROJECTION_SCHEMA_VERSION = 1
CAPTAIN_STATUS_PROJECTION_ALLOWLISTED_SOURCES = frozenset({
    "bureau status-projection",
    "grabowski status-projection",
    "captain status-projection",
})
# Compatibility alias for older receipts/tests; new callers should use source_allowlisted.
CAPTAIN_STATUS_PROJECTION_TRUSTED_SOURCES = CAPTAIN_STATUS_PROJECTION_ALLOWLISTED_SOURCES
CAPTAIN_STATUS_PROJECTION_MAX_AGE_SECONDS = 3600
CAPTAIN_CODEX_REVIEW_MAX_AGE_SECONDS = 1800
CAPTAIN_CODEX_EXCEPTION_MAX_AGE_SECONDS = 7200
CAPTAIN_TRUSTED_CODEX_ACTORS = frozenset({
    "chatgpt-codex-connector",
    "chatgpt-codex-connector[bot]",
})
CAPTAIN_STATUS_PROJECTION_CLOCK_SKEW_TOLERANCE_SECONDS = 300
CAPTAIN_EXECUTION_INTENT_KIND = "grabowski_captain_execution_intent"
CAPTAIN_EXECUTION_INTENT_SCHEMA_VERSION = 1
CAPTAIN_EXECUTION_INTENT_MAX_AGE_SECONDS = 600
CAPTAIN_EXECUTION_INTENT_CLOCK_SKEW_TOLERANCE_SECONDS = 120
CAPTAIN_EXECUTION_INTENT_FIELDS = (
    "schema_version",
    "kind",
    "action",
    "target_sha256",
    "expected_head",
    "expected_base",
    "evidence_sha256",
    "actor",
    "context",
    "issued_at",
)
CAPTAIN_EXECUTION_INTENT_ACTION_FIELDS = {
    "pr-merge": ("expected_base_sha",),
}
CAPTAIN_EXECUTION_INTENT_CODEX_EVIDENCE_KEYS = (
    "codex_review_evidence_sha256",
    "codex_review_exception_sha256",
)
CAPTAIN_EXECUTION_INTENT_EVIDENCE_KEYS = (
    "actions_sha256",
    "status_projection_sha256",
    "diff_sha256",
    "review_evidence_sha256",
    *CAPTAIN_EXECUTION_INTENT_CODEX_EVIDENCE_KEYS,
    "ci_evidence_sha256",
    "authorization_sha256",
)
CAPTAIN_EXECUTION_INTENT_LEGACY_OPTIONAL_EVIDENCE_KEYS = (
    "merge_delivery_receipt_sha256",
)
CAPTAIN_EXECUTION_INTENT_ALLOWED_EVIDENCE_KEYS = (
    *CAPTAIN_EXECUTION_INTENT_EVIDENCE_KEYS,
    *CAPTAIN_EXECUTION_INTENT_LEGACY_OPTIONAL_EVIDENCE_KEYS,
)
CAPTAIN_BASE_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")
CAPTAIN_DOES_NOT_ESTABLISH = (
    "automatic_merge_authority",
    "automatic_deploy_authority",
    "service_restart_safety",
    "fleet_mutation_safety",
    "cleanup_safety",
    "runtime_correctness",
    "semantic_correctness",
    "review_completeness",
    "production_safety",
    "privileged_execution",
)
CAPTAIN_EXECUTION_DOES_NOT_ESTABLISH = tuple(
    "privileged_execution_outside_this_receipt" if claim == "privileged_execution" else claim
    for claim in CAPTAIN_DOES_NOT_ESTABLISH
    if claim != "automatic_merge_authority"
)
CAPTAIN_NON_CLAIMS = (
    "captain-preflight never mutates; captain-run executes only actions in the explicit executable allowlist",
    "does not treat status projection as runtime truth; projection is evidence only",
    "does not treat CI green as production safety",
    "does not treat review approval as semantic correctness",
    "does not grant execution because allow_execution, execution_authority or any other single parameter is set",
    "trusted-owner autonomy requires the explicit autonomy_policy and still blocks irreversible or ambiguous actions",
    "human authorization is recorded evidence, never an automatic execution release",
    "captain-run requires a fresh action-bound execution_intent; receipts never echo raw intent, actor or context values",
)
CAPTAIN_NO_MUTATION_REASON = (
    "captain-preflight is read-only authority evaluation; it never mutates. "
    "Use captain-run for action-specific execution after the same evidence gates pass."
)



def _captain_authority_contract(surface: str) -> dict[str, Any]:
    if surface not in CAPTAIN_AUTHORITY_CONTRACT_SURFACES:
        raise ValueError(f"unknown Captain authority contract surface: {surface}")
    return {
        "schema_version": CAPTAIN_AUTHORITY_CONTRACT_VERSION,
        "surface": surface,
        "required_gates": list(CAPTAIN_GATE_IDS),
        "executable_action_allowlist": sorted(CAPTAIN_EXECUTABLE_ACTIONS),
        "terms": {
            "evaluation_authority": {
                "meaning": "permission to evaluate Captain evidence gates and emit a read-only receipt",
                "surfaces": ["captain-preflight", "captain-run"],
                "effects": ["read-only gate evaluation", "receipt construction"],
                "does_not_grant": ["merge", "deploy", "service_restart", "fleet_mutation", "cleanup"],
            },
            "execution_authority": {
                "meaning": "one explicit prerequisite for an implemented captain-run executor",
                "evidence_field": "execution_authority",
                "gate": "execution-authority-present",
                "required_with": [
                    "allow_execution=true",
                    "all Captain gates pass",
                    "exactly one action",
                    "implemented executor",
                    "expected_head and target binding",
                    "fresh action-bound execution_intent",
                    "post-execution verification",
                ],
                "does_not_grant_by_itself": ["execution", "mutation", "merge", "deploy", "service_restart", "fleet_mutation", "cleanup"],
            },
            "execution_intent": {
                "meaning": "a fresh structured intent that binds action, canonical target digest, expected head, expected base, decisive evidence digests, actor/context and a plausibility-checked UTC timestamp before any executor call",
                "parameter": "execution_intent",
                "check": "execution-intent-bound",
                "surfaces": ["captain-run"],
                "required_fields": list(CAPTAIN_EXECUTION_INTENT_FIELDS),
                "action_specific_required_fields": {
                    action: list(fields)
                    for action, fields in CAPTAIN_EXECUTION_INTENT_ACTION_FIELDS.items()
                },
                "evidence_digests": list(CAPTAIN_EXECUTION_INTENT_EVIDENCE_KEYS),
                "freshness": {
                    "max_age_seconds": CAPTAIN_EXECUTION_INTENT_MAX_AGE_SECONDS,
                    "clock_skew_tolerance_seconds": CAPTAIN_EXECUTION_INTENT_CLOCK_SKEW_TOLERANCE_SECONDS,
                },
                "does_not_grant_by_itself": ["execution", "mutation", "merge", "deploy", "service_restart", "fleet_mutation", "cleanup"],
            },
        },
        "release_conditions": {
            "captain_preflight": ["never executes", "top-level status remains blocked by design"],
            "captain_run": [
                "allow_execution must be true",
                "same evidence gates must pass",
                "action must be in executable_action_allowlist",
                "a fresh execution_intent must bind action, canonical target digest, expected head, expected base and decisive evidence digests",
                "executor must verify the target before and after mutation",
            ],
        },
        "non_claims": [
            "allow_execution alone is never sufficient",
            "execution_authority evidence alone is never sufficient",
            "execution_intent alone is never sufficient",
            "trusted-owner autonomy is limited to reversible, target-bound implemented executors",
            "unsupported high-impact actions remain blocked",
            "receipts never echo raw execution_intent, actor or context values; only normalized fields and digests",
        ],
    }

class GripPreflightError(ValueError):
    pass


class GripActionError(RuntimeError):
    pass


def _json_compatible(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {str(key): _json_compatible(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_compatible(item) for item in value]
    return {
        "__non_json_type__": f"{type(value).__module__}.{type(value).__qualname__}",
        "repr": repr(value),
    }


def canonical_json(value: Any) -> str:
    return json.dumps(_json_compatible(value), ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_json(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()




def grip_requires_durable_result_readback(name: str) -> bool:
    return name in DURABLE_GRIP_RESULT_READBACK_GRIPS


def _grip_result_readback_file_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_nlink,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _grip_result_readback_root(*, create: bool = False) -> Path:
    root = GRIP_RESULT_READBACK_ROOT
    parent = root.parent
    parent_metadata = parent.lstat()
    if (
        not statmod.S_ISDIR(parent_metadata.st_mode)
        or parent_metadata.st_uid != os.getuid()
        or statmod.S_IMODE(parent_metadata.st_mode) & 0o077
    ):
        raise PermissionError(
            "grip result readback parent must be a private owned directory"
        )
    if root.is_symlink():
        raise PermissionError("grip result readback root may not be a symlink")
    if not root.exists():
        if not create:
            raise FileNotFoundError("grip result readback root does not exist")
        root.mkdir(mode=0o700, exist_ok=True)
    metadata = root.lstat()
    if (
        not statmod.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.getuid()
        or statmod.S_IMODE(metadata.st_mode) & 0o077
    ):
        raise PermissionError(
            "grip result readback root must be a private owned directory"
        )
    return root.resolve(strict=True)


_GRIP_RESULT_READBACK_LOCK_NAME = ".publish.lock"
_GRIP_RESULT_READBACK_PENDING_PREFIX = ".pending-"


_AT_FDCWD = -100
_RENAME_NOREPLACE = 1


def _rename_noreplace(source: Path, destination: Path) -> None:
    """Rename ``source`` onto ``destination`` only if it does not exist yet.

    Uses the kernel-atomic ``renameat2(RENAME_NOREPLACE)``, so an existing
    destination is never replaced, also not one created concurrently by a
    writer that does not honour the publisher lock.  Raises
    ``FileExistsError`` when the destination exists.  Fails closed with
    ``OSError`` when the kernel, libc or filesystem lacks the primitive; it
    never falls back to a replacing rename.
    """
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        renameat2 = libc.renameat2
    except AttributeError as exc:
        raise OSError(errno.ENOSYS, "renameat2 is unavailable") from exc
    renameat2.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    renameat2.restype = ctypes.c_int
    result = renameat2(
        _AT_FDCWD,
        os.fsencode(source),
        _AT_FDCWD,
        os.fsencode(destination),
        _RENAME_NOREPLACE,
    )
    if result != 0:
        error = ctypes.get_errno()
        if error == errno.EEXIST:
            raise FileExistsError(error, os.strerror(error), str(destination))
        raise OSError(error, os.strerror(error), str(destination))


@contextmanager
def _grip_result_readback_publisher_lock(root: Path):
    """Serialize publishers only; readers take no lock and write nothing.

    Publication renames a complete, fsynced pending file onto the
    receipt-named path with RENAME_NOREPLACE, so readers always see either no
    file or a complete single-link file and an existing record is never
    replaced.  The lock serializes cooperating publishers and their cleanup of
    abandoned pending files; the no-replace guarantee itself comes from the
    kernel, not from the lock.
    """
    flags = os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(root / _GRIP_RESULT_READBACK_LOCK_NAME, flags, 0o600)
    try:
        metadata = os.fstat(descriptor)
        if (
            not statmod.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or statmod.S_IMODE(metadata.st_mode) & 0o077
        ):
            raise PermissionError("grip result readback lock is unsafe")
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        # Closing the descriptor releases the lock.
        os.close(descriptor)


def _read_grip_result_readback_file(path: Path) -> dict[str, Any]:
    root = _grip_result_readback_root()
    if path.parent.resolve(strict=True) != root:
        raise PermissionError("grip result readback path escaped its private root")
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        linked = path.lstat()
        if (
            not statmod.S_ISREG(opened.st_mode)
            or not statmod.S_ISREG(linked.st_mode)
            or _grip_result_readback_file_identity(opened)
            != _grip_result_readback_file_identity(linked)
            or opened.st_uid != os.getuid()
            or opened.st_nlink != 1
            or statmod.S_IMODE(opened.st_mode) != 0o600
            or opened.st_size <= 0
            or opened.st_size > GRIP_RESULT_READBACK_MAX_BYTES
        ):
            raise PermissionError("grip result readback file is unsafe")
        remaining = opened.st_size
        chunks: list[bytes] = []
        while remaining:
            chunk = os.read(descriptor, min(64 * 1024, remaining))
            if not chunk:
                raise RuntimeError("grip result readback file was truncated")
            chunks.append(chunk)
            remaining -= len(chunk)
        after = os.fstat(descriptor)
        rebound = path.lstat()
        if (
            _grip_result_readback_file_identity(opened)
            != _grip_result_readback_file_identity(after)
            or _grip_result_readback_file_identity(opened)
            != _grip_result_readback_file_identity(rebound)
        ):
            raise RuntimeError("grip result readback changed while reading")
    finally:
        os.close(descriptor)
    try:
        value = json.loads(b"".join(chunks).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("grip result readback is invalid JSON") from exc
    if not isinstance(value, dict):
        raise RuntimeError("grip result readback must be a JSON object")
    return value


def _validate_grip_result_readback_payload(
    value: dict[str, Any], *, receipt_sha256: str
) -> dict[str, Any]:
    if re.fullmatch(r"[0-9a-f]{64}", receipt_sha256) is None:
        raise ValueError("receipt_sha256 must be a lowercase SHA-256 digest")
    unsigned = {key: item for key, item in value.items() if key != "readback_sha256"}
    if (
        value.get("kind") != GRIP_RESULT_READBACK_KIND
        or value.get("schema_version") != GRIP_RESULT_READBACK_SCHEMA_VERSION
        or value.get("receipt_sha256") != receipt_sha256
        or value.get("readback_sha256") != sha256_json(unsigned)
        or value.get("secret_material_persisted") is not False
    ):
        raise RuntimeError("grip result readback identity or digest is invalid")
    return value


def read_grip_result_readback(receipt_sha256: str) -> dict[str, Any]:
    if re.fullmatch(r"[0-9a-f]{64}", receipt_sha256) is None:
        raise ValueError("receipt_sha256 must be a lowercase SHA-256 digest")
    try:
        path = _grip_result_readback_root() / f"{receipt_sha256}.json"
        value = _read_grip_result_readback_file(path)
    except FileNotFoundError as exc:
        raise GripPreflightError(
            "durable grip result readback is missing for the supplied receipt"
        ) from exc
    return _validate_grip_result_readback_payload(
        value, receipt_sha256=receipt_sha256
    )


def prepare_grip_result_readback_store() -> Path:
    return _grip_result_readback_root(create=True)


_PR_BASE_CONVERGE_CAS_FAILURE_FIELDS = (
    "schema_version", "kind", "outcome", "phase", "code",
    "matched_marker", "porcelain_ref_flag", "porcelain_target_line_present",
    "push_returncode", "exception_type", "push_stdout_sha256", "push_stderr_sha256",
    "effect_proven", "effect_not_applied_proven", "merge_sha",
    "remote_readback", "cas_evidence_sha256",
)


def _revalidated_pr_base_converge_cas_failure(
    failure: Any, *, old_head: Any
) -> dict[str, Any]:
    """Re-check every persisted cas_failure field against its closed type.

    The receipt binding already rejects tampering; this keeps the durable
    readback bounded even if a future producer emits an unexpected shape.
    Any mismatch fails closed instead of being copied or silently repaired.
    ``old_head`` is the receipt-bound expected PR head: a ``not_applied_proven``
    outcome is only valid when its own evidence (nonzero push result and an
    authoritative post-push head equal to ``old_head``) supports it.
    """
    if not isinstance(failure, dict) or failure.get("kind") != (
        "grabowski.pr_base_converge_cas_failure"
    ):
        raise RuntimeError("pr-base-converge cas_failure kind is invalid")

    def sha(value: Any) -> bool:
        return value is None or (
            isinstance(value, str) and _PR_BASE_CONVERGE_SHA_RE.fullmatch(value) is not None
        )

    def digest(value: Any) -> bool:
        return value is None or (
            isinstance(value, str) and _PR_BASE_CONVERGE_DIGEST_RE.fullmatch(value) is not None
        )

    def flag(value: Any) -> bool:
        return value is None or type(value) is bool

    code = failure.get("code")
    phase = failure.get("phase")
    marker = failure.get("matched_marker")
    marker_codes = _pr_base_converge_marker_codes()
    exception_type = failure.get("exception_type")
    returncode = failure.get("push_returncode")
    readback = failure.get("remote_readback")
    valid = (
        type(failure.get("schema_version")) is int
        and failure.get("schema_version") == 1
        and _pr_base_converge_closed_member(
            failure.get("outcome"), {"not_applied_proven", "outcome_unknown"}
        )
        and (
            (phase, code) == ("unknown", "evidence_missing")
            or (
                phase == grabowski_merge_guard._PR_HEAD_CAS_PUSH_FAILURE_PHASE
                and isinstance(code, str)
                and code in grabowski_merge_guard._PR_HEAD_CAS_PUSH_FAILURE_CODES
            )
        )
        and _pr_base_converge_marker_justifies_code(marker, code, marker_codes)
        and flag(failure.get("porcelain_target_line_present"))
        and _pr_base_converge_cause_evidence_consistent(
            phase, code, exception_type, returncode, failure.get("porcelain_ref_flag"),
            failure.get("porcelain_target_line_present"),
        )
        and (
            failure.get("porcelain_ref_flag") is None
            or _pr_base_converge_closed_member(
                failure.get("porcelain_ref_flag"),
                grabowski_merge_guard._PR_HEAD_CAS_PORCELAIN_FLAGS,
            )
        )
        and (returncode is None or type(returncode) is int)
        and (
            exception_type is None
            or (
                isinstance(exception_type, str)
                and grabowski_merge_guard._PR_HEAD_CAS_PUSH_EXCEPTION_RE.fullmatch(
                    exception_type
                )
                is not None
            )
        )
        and digest(failure.get("push_stdout_sha256"))
        and digest(failure.get("push_stderr_sha256"))
        and (
            # A classified cause is bound to the exact push response.
            phase == "unknown"
            or (
                failure.get("push_stdout_sha256") is not None
                and failure.get("push_stderr_sha256") is not None
            )
        )
        and flag(failure.get("effect_proven"))
        and flag(failure.get("effect_not_applied_proven"))
        and _pr_base_converge_outcome_matches_effects(
            failure.get("outcome"),
            failure.get("effect_proven"),
            failure.get("effect_not_applied_proven"),
        )
        and sha(failure.get("merge_sha"))
        and isinstance(readback, dict)
        and set(readback) == {"base_sha", "head_sha", "pr_head_sha"}
        and all(sha(readback[key]) for key in readback)
        and isinstance(failure.get("cas_evidence_sha256"), str)
        and _PR_BASE_CONVERGE_DIGEST_RE.fullmatch(failure["cas_evidence_sha256"]) is not None
        and (
            failure.get("outcome") != "not_applied_proven"
            or _pr_base_converge_not_applied_supported(
                phase, code, returncode, old_head, readback.get("head_sha"),
                readback.get("pr_head_sha"),
            )
        )
    )
    if not valid:
        raise RuntimeError("pr-base-converge cas_failure field is outside its closed type")
    projected = {key: failure.get(key) for key in _PR_BASE_CONVERGE_CAS_FAILURE_FIELDS}
    projected["remote_readback"] = {
        key: readback[key] for key in ("base_sha", "head_sha", "pr_head_sha")
    }
    return projected


def _pr_base_converge_result_readback_projection(
    result: dict[str, Any],
) -> dict[str, Any]:
    """Project only receipt-bound pr-base-converge output; add no authority."""
    receipt = result.get("receipt")
    output = result.get("output")
    if (
        not isinstance(receipt, dict)
        or not isinstance(output, dict)
        or sha256_json(output) != receipt.get("output_sha256")
    ):
        raise RuntimeError("pr-base-converge readback output is not bound to the receipt")
    action = output.get("action")
    failure = output.get("cas_failure")
    if (action == "cas_failed") != (failure is not None):
        raise RuntimeError(
            "pr-base-converge cas_failure must accompany exactly the cas_failed action"
        )
    # The action must agree with the receipt outcome: a failed CAS is only ever
    # a failed receipt, a completed action only a passed one, a result without
    # an action (preflight/action error) never a passed one, and any other
    # action value is outside the closed set and is rejected, not erased.
    status = receipt.get("status")
    requested = output.get("receipt_status")
    if action == "cas_failed":
        consistent = status == "failed" and requested == "failed"
    elif isinstance(action, str) and action in {"updated", "unchanged", "conflict_preview"}:
        consistent = status == "passed" and _pr_base_converge_closed_member(
            requested, {None, "passed"}
        )
    elif action is None:
        consistent = _pr_base_converge_closed_member(status, {"failed", "blocked"})
    else:
        consistent = False  # closed action set: unknown actions fail closed
    if action is not None and receipt.get("phase") != "action":
        consistent = False  # an action can only come from the action phase
    if not consistent or result.get("status", status) != status:
        raise RuntimeError(
            "pr-base-converge action is inconsistent with the receipt status"
        )
    return {
        "action": action,
        "cas_failure": (
            None
            if failure is None
            else _revalidated_pr_base_converge_cas_failure(
                failure, old_head=output.get("old_head")
            )
        ),
        "does_not_establish": [
            "retry_authority", "merge_authority", "current_remote_state",
        ],
    }


def _captain_result_readback_projection(result: dict[str, Any]) -> dict[str, Any]:
    """Project only observed result fields; never persist raw guard messages.

    Captain's audit remains authoritative. Missing execution evidence is unknown,
    not proof that no effect occurred. The compact projection adds no authority.
    """
    receipt = result["receipt"]
    output = result.get("output")
    if not isinstance(output, dict) or sha256_json(output) != receipt.get("output_sha256"):
        raise RuntimeError("Captain readback output is not bound to the receipt")
    records = output.get("executions")
    execution = (
        records[0]
        if isinstance(records, list) and len(records) == 1 and isinstance(records[0], dict)
        else {}
    )
    flags = {
        key: execution.get(key) if type(execution.get(key)) is bool else None
        for key in (
            "execution_invoked", "execution_attempted", "command_returned",
            "verification_passed", "merge_queued", "merge_completion_verified",
            "remote_mutation_observed",
        )
    }
    # Match the Captain audit's canonical reconciliation evidence, retaining
    # unknown rather than inventing a negative observation when absent.
    external = execution.get("external_merge_reconciliation")
    external_observed = None
    if isinstance(external, dict) and external.get("dispatch_called") is False:
        observed = external.get("external_merge_observed")
        if type(observed) is bool:
            external_observed = observed
    if flags["execution_invoked"] is False and flags["merge_completion_verified"] is True:
        external_observed = True
    flags["external_merge_observed"] = external_observed
    guard = execution.get("merge_lease_guard")
    guard = guard if isinstance(guard, dict) else {}
    guard_status = guard.get("status")
    known_guard_states = {
        "not_reached", "blocked_before_guard", "blocked_by_live_lease",
        "guard_acquired", "blocked_after_guard_revalidation",
        "queue_reconciled_before_dispatch", "completed",
        "guard_release_failed", "guard_release_incomplete",
    }
    if not isinstance(guard_status, str) or guard_status.removesuffix("_released") not in known_guard_states:
        guard_status = None
    dispatch_called = guard.get("dispatch_called")
    if type(dispatch_called) is not bool:
        dispatch_called = None
    errors = guard.get("errors")
    errors = errors if isinstance(errors, list) else []
    # Only internal stable codes and known exception classes are retained.
    # Details after a colon can contain paths, arguments or provider text.
    exception_classes = {
        "ResourceConflict", "ResourceUncertaintyConflict",
        "SameOwnerBranchAttemptConflict", "RuntimeError", "PermissionError",
        "ValueError", "TypeError", "OSError", "TimeoutError",
        "FileNotFoundError", "KeyError",
    }
    codes: list[str] = []
    redacted_count = 0
    for error in errors:
        prefix = error.split(":", 1)[0] if isinstance(error, str) else ""
        if (
            prefix in exception_classes
            or re.fullmatch(r"(?:merge_guard|merge_queue|decision_review|captain|review)_[a-z][a-z0-9_]{0,100}", prefix)
        ) and len(codes) < 32:
            codes.append(prefix)
        else:
            redacted_count += 1
    if flags["external_merge_observed"] is True:
        outcome = "external_merge_observed"
    elif flags["merge_completion_verified"] is True:
        outcome = "merge_verified"
    elif flags["merge_queued"] is True and flags["verification_passed"] is True:
        outcome = "queue_verified"
    elif receipt.get("status") == "blocked" and (
        (flags["execution_invoked"] is False and dispatch_called is False)
        or (not execution and receipt.get("phase") == "preflight")
    ):
        outcome = "blocked_before_dispatch"
    elif flags["verification_passed"] is True:
        outcome = "execution_verified"
    else:
        outcome = "outcome_unknown"
    audit = result.get("captain_audit")
    audit = audit if isinstance(audit, dict) else {}
    audit_refs = {}
    for phase in ("intent", "completion"):
        record = audit.get(phase)
        digest = record.get("audit_record_sha256") if isinstance(record, dict) else None
        audit_refs[phase] = digest if isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest) else None
    return {
        "outcome": outcome,
        "execution_record_present": bool(execution),
        "effect_boundary": flags,
        "guard": {
            "status": guard_status,
            "dispatch_called": dispatch_called,
            "error_codes": codes,
            "observed_error_count": len(errors),
            "redacted_or_truncated_error_count": redacted_count,
        },
        "audit_refs": audit_refs,
        "does_not_establish": [
            "retry_authority", "merge_authority", "deployment_authority",
            "missing_historical_guard_details",
        ],
    }


def persist_grip_result_readback(
    name: str,
    result: dict[str, Any],
    *,
    tool_name: str,
    runtime_binding: dict[str, Any],
    profile: str,
    allow_mutation: bool,
    server_milestones: set[str] | tuple[str, ...] | list[str] = (),
) -> dict[str, Any]:
    # Captain is captured after its existing execution path. It must not
    # inherit the secret-PTY pre-dispatch gate or exception classification.
    if (
        not grip_requires_durable_result_readback(name)
        and name not in POST_RESULT_READBACK_GRIPS
    ):
        raise ValueError(f"grip does not use durable result readback: {name}")
    receipt = result.get("receipt")
    receipt_sha256 = result.get("receipt_sha256")
    if (
        not isinstance(receipt, dict)
        or not isinstance(receipt_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", receipt_sha256) is None
        or receipt.get("receipt_sha256") != receipt_sha256
        or sha256_json(
            {key: value for key, value in receipt.items() if key != "receipt_sha256"}
        )
        != receipt_sha256
        or receipt.get("grip", {}).get("name") != name
        or result.get("status") != receipt.get("status")
    ):
        raise RuntimeError("grip result is not bound to a valid receipt")
    if tool_name != "grip_run":
        raise ValueError("grip result readback tool_name must be grip_run")
    if (
        not isinstance(runtime_binding, dict)
        or set(runtime_binding)
        != {"release_id", "repo_head", "entrypoint_contract_sha256"}
        or not isinstance(runtime_binding.get("release_id"), str)
        or not runtime_binding["release_id"]
        or not isinstance(runtime_binding.get("repo_head"), str)
        or re.fullmatch(r"[0-9a-f]{40}", runtime_binding["repo_head"]) is None
        or not isinstance(runtime_binding.get("entrypoint_contract_sha256"), str)
        or re.fullmatch(
            r"[0-9a-f]{64}", runtime_binding["entrypoint_contract_sha256"]
        )
        is None
    ):
        raise ValueError("grip result readback runtime binding is invalid")
    milestones = sorted(set(server_milestones))
    if any(
        not isinstance(item, str)
        or _GRIP_RESULT_MILESTONE_RE.fullmatch(item) is None
        for item in milestones
    ):
        raise ValueError("grip result readback contains an invalid server milestone")
    checks = receipt.get("checks")
    if not isinstance(checks, list) or not all(
        isinstance(item, dict) for item in checks
    ):
        raise RuntimeError("grip receipt checks are invalid")
    safe_checks = []
    for item in checks:
        check_id = item.get("id")
        status = item.get("status")
        if not isinstance(check_id, str) or not isinstance(status, str):
            raise RuntimeError("grip receipt check identity is invalid")
        safe_checks.append({"id": check_id, "status": status})
    payload: dict[str, Any] = {
        "schema_version": GRIP_RESULT_READBACK_SCHEMA_VERSION,
        "kind": GRIP_RESULT_READBACK_KIND,
        "tool_name": tool_name,
        "grip": dict(receipt.get("grip") or {}),
        "runtime_binding": dict(runtime_binding),
        "runtime_binding_sha256": sha256_json(runtime_binding),
        "profile": profile,
        "allow_mutation": allow_mutation is True,
        "parameters_sha256": receipt.get("parameters_sha256"),
        "status": receipt.get("status"),
        "phase": receipt.get("phase"),
        "started_at": receipt.get("started_at"),
        "ended_at": receipt.get("ended_at"),
        "receipt_sha256": receipt_sha256,
        "output_sha256": receipt.get("output_sha256"),
        "checks": safe_checks,
        "checks_sha256": sha256_json(checks),
        "server_milestones": milestones,
        "effect_boundary": {
            key: (key in milestones if name == "secret-pty-getpass-probe" else None)
            for key in (
                "secret_pty_dispatcher_entered",
                "secret_pty_lease_acquired",
                "secret_pty_broker_client_invocation_attempted",
                "secret_pty_broker_client_returned",
                "secret_pty_domain_effect_completed",
            )
        },
        "secret_material_persisted": False,
        "does_not_establish": [
            "domain_effect_outcome_when_dispatcher_entered",
            "retry_authority",
            "secret_content",
            "raw_grip_output",
        ],
    }
    if name == "captain-run":
        payload["captain_result"] = _captain_result_readback_projection(result)
    elif name == "pr-base-converge":
        payload["pr_base_converge_result"] = (
            _pr_base_converge_result_readback_projection(result)
        )
    payload["readback_sha256"] = sha256_json(payload)
    root = _grip_result_readback_root(create=True)
    path = root / f"{receipt_sha256}.json"
    data = (
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    if len(data) > GRIP_RESULT_READBACK_MAX_BYTES:
        raise RuntimeError("grip result readback exceeds its size bound")
    replayed = False
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | os.O_CLOEXEC
        | getattr(os, "O_NOFOLLOW", 0)
    )

    def replay_existing() -> None:
        existing = _validate_grip_result_readback_payload(
            _read_grip_result_readback_file(path),
            receipt_sha256=receipt_sha256,
        )
        if existing != payload:
            raise RuntimeError(
                "existing grip result readback conflicts with current result"
            )

    pending_prefix = f"{_GRIP_RESULT_READBACK_PENDING_PREFIX}{receipt_sha256}-"
    with _grip_result_readback_publisher_lock(root):
        # Pending files only exist while their publisher holds this lock, so
        # any left over were abandoned by an interrupted publisher.
        with os.scandir(root) as entries:
            abandoned = [
                entry.name for entry in entries if entry.name.startswith(pending_prefix)
            ]
        for name_ in abandoned:
            try:
                os.unlink(root / name_)
            except FileNotFoundError:
                pass
        if os.path.lexists(path):
            replay_existing()
            replayed = True
        else:
            # Write and fsync a private pending file first; the receipt-named
            # path only ever appears as a complete single-link file (atomic
            # no-replace rename, so a record created concurrently by any other
            # writer is validated as a replay, never replaced).
            raced = False
            pending = root / f"{pending_prefix}{secrets.token_hex(8)}.json"
            descriptor = os.open(pending, flags, 0o600)
            try:
                try:
                    view = memoryview(data)
                    while view:
                        written = os.write(descriptor, view)
                        if written <= 0:
                            raise RuntimeError("grip result readback write was short")
                        view = view[written:]
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
                try:
                    _rename_noreplace(pending, path)
                except FileExistsError:
                    raced = True
            finally:
                try:
                    os.unlink(pending)
                except FileNotFoundError:
                    pass
            if raced:
                replay_existing()
                replayed = True
            else:
                directory = os.open(root, os.O_RDONLY | os.O_CLOEXEC)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
                _validate_grip_result_readback_payload(
                    _read_grip_result_readback_file(path),
                    receipt_sha256=receipt_sha256,
                )
    return {
        "schema_version": 1,
        "kind": "grabowski.grip_result_readback_binding",
        "receipt_sha256": receipt_sha256,
        "readback_sha256": payload["readback_sha256"],
        "result_readback_receipt_sha256": payload["readback_sha256"],
        "runtime_binding_sha256": payload["runtime_binding_sha256"],
        "path": str(path),
        "replayed": replayed,
        "secret_material_persisted": False,
    }

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _git_transport_subcommand(arguments: list[str]) -> str | None:
    """Extract only the Git verb; option values and operands are not verbs.

    Unknown global options fail closed to the SSH-disabled local runner.
    """
    index = 0
    no_value = frozenset({
        "--no-optional-locks", "--no-pager", "--paginate", "-p", "-P",
        "--no-replace-objects", "--literal-pathspecs", "--glob-pathspecs",
        "--noglob-pathspecs", "--icase-pathspecs", "--no-lazy-fetch",
    })
    value_options = frozenset({
        "-c", "-C", "--git-dir", "--work-tree", "--namespace", "--config-env",
        "--exec-path", "--super-prefix",
    })
    assigned_options = (
        "--git-dir=", "--work-tree=", "--namespace=", "--config-env=",
        "--exec-path=", "--super-prefix=",
    )
    while index < len(arguments):
        item = arguments[index]
        if item in value_options:
            index += 2
            continue
        if item in no_value or (
            item.startswith(("-c", "-C")) and len(item) > 2
        ) or item.startswith(assigned_options):
            index += 1
            continue
        # A new/unknown Git switch is not grounds to expose writer credentials.
        return None if item.startswith("-") else item
    return None


def _default_command_runner(repo: Path, argv: list[str]) -> dict[str, Any]:
    command = [grabowski_git_ssh.trusted_git_cli_path(), "--no-optional-locks", "-C", str(repo), *argv]
    env = os.environ.copy()
    # Purely local reads must not depend on any GitHub writer credential.
    # Unknown/aliased operations remain SSH-disabled rather than falling back.
    remote_ssh_operation = _git_transport_subcommand(argv) in {"push", "fetch", "pull", "clone", "ls-remote"}
    exact_deny = {
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_INDEX_FILE",
        "GIT_NAMESPACE",
        "GIT_EXEC_PATH",
        "GIT_CONFIG",
        "GIT_EXTERNAL_DIFF",
        "GIT_DIFF_OPTS",
        "GIT_PAGER",
        "GIT_EDITOR",
        "GIT_SEQUENCE_EDITOR",
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_PROXY_COMMAND",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "GIT_ALLOW_PROTOCOL",
        "PAGER",
    }
    for key in tuple(env):
        if key in exact_deny or key.startswith("GIT_CONFIG_"):
            env.pop(key, None)
    command_config = (
        ("core.fsmonitor", "false"),
        ("core.hooksPath", "/dev/null"),
        ("protocol.ext.allow", "never"),
    )
    env.update(
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_GRAFT_FILE": os.devnull,
            "GIT_CONFIG_COUNT": str(len(command_config)),
            "GIT_PAGER": "cat",
            "PAGER": "cat",
            "GIT_ALLOW_PROTOCOL": "ssh",
            "GIT_SSH_COMMAND": (
                grabowski_git_ssh.hardened_git_ssh_command()
                if remote_ssh_operation
                else "/__grabowski_ssh_transport_disabled__/ssh"
            ),
            "GIT_SSH_VARIANT": "ssh",
            "GIT_ASKPASS": "/bin/false",
            "SSH_ASKPASS": "/bin/false",
        }
    )
    for index, (key, value) in enumerate(command_config):
        env[f"GIT_CONFIG_KEY_{index}"] = key
        env[f"GIT_CONFIG_VALUE_{index}"] = value
    try:
        completed = subprocess.run(
            command,
            text=True,
            capture_output=True,
            check=False,
            timeout=30,
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        return {
            "returncode": 124,
            "stdout": (exc.stdout or "").rstrip("\n") if isinstance(exc.stdout, str) else "",
            "stderr": "git command timed out after 30 seconds",
            "argv": command,
        }
    return {
        "returncode": completed.returncode,
        "stdout": completed.stdout.rstrip("\n"),
        "stderr": completed.stderr.rstrip("\n"),
        "argv": command,
    }


def _default_github_runner(repo: Path, argv: list[str]) -> dict[str, Any]:
    command = [grabowski_git_ssh.trusted_github_cli_path(), *argv]
    env = os.environ.copy()
    # Prevent gh child Git/helpers from inheriting a caller-controlled PATH.
    env["PATH"] = "/run/current-system/sw/bin:/usr/bin:/bin"
    for key in (
        "GIT_EXTERNAL_DIFF",
        "GIT_DIFF_OPTS",
        "GIT_PAGER",
        "GIT_EDITOR",
        "GIT_SEQUENCE_EDITOR",
        "GIT_ASKPASS",
        "PAGER",
    ):
        env.pop(key, None)
    env.update({"GH_PROMPT_DISABLED": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_PAGER": "cat", "PAGER": "cat"})
    # A complete PR file list can take multiple pages. Give only this known
    # read-only endpoint more time; rename and full-file checks stay intact.
    paginated_pr_files = (
        len(argv) >= 3
        and argv[:2] == ["api", "--paginate"]
        and argv[2].startswith("repos/")
        and "/pulls/" in argv[2]
        and argv[2].endswith("/files?per_page=100")
    )
    timeout_seconds = 90 if paginated_pr_files else 30
    try:
        completed = subprocess.run(
            command,
            cwd=repo,
            text=False,
            capture_output=True,
            check=False,
            timeout=timeout_seconds,
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        stdout_bytes = exc.stdout if isinstance(exc.stdout, bytes) else b""
        stderr_bytes = exc.stderr if isinstance(exc.stderr, bytes) else b""
        partial_stderr = stderr_bytes.decode("utf-8", errors="replace").rstrip("\n")
        timeout_message = f"gh command timed out after {timeout_seconds} seconds"
        if partial_stderr:
            timeout_message += f"; partial stderr: {partial_stderr}"
        return {
            "returncode": 124,
            "stdout": stdout_bytes.decode("utf-8", errors="replace").rstrip("\n"),
            "stderr": timeout_message,
            "stdout_bytes": stdout_bytes,
            "stderr_bytes": stderr_bytes,
            "argv": command,
        }
    stdout_bytes = completed.stdout
    stderr_bytes = completed.stderr
    return {
        "returncode": completed.returncode,
        "stdout": stdout_bytes.decode("utf-8", errors="replace").rstrip("\n"),
        "stderr": stderr_bytes.decode("utf-8", errors="replace").rstrip("\n"),
        "stdout_bytes": stdout_bytes,
        "stderr_bytes": stderr_bytes,
        "argv": command,
    }


def _grip_receipt_safe_parameters(value: Any) -> Any:
    """Never publish an offline-guessable hash of browser text from any Grip envelope."""
    if isinstance(value, dict):
        return {
            key: (
                "<redacted-browser-text>"
                if key == "text_value" else _grip_receipt_safe_parameters(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_grip_receipt_safe_parameters(item) for item in value]
    return value


def _new_receipt(spec: GripSpec, parameters: dict[str, Any]) -> Receipt:
    return {
        "kind": GRIP_RECEIPT_KIND,
        "schema_version": GRIP_RECEIPT_SCHEMA_VERSION,
        "grip": {
            "name": spec.name,
            "version": spec.version,
            "effect": spec.effect,
        },
        "status": "running",
        "phase": "preflight",
        "started_at": utc_now(),
        "ended_at": None,
        "parameters_sha256": sha256_json(_grip_receipt_safe_parameters(parameters)),
        "acceptance_ids": list(spec.acceptance_ids),
        "checks": [],
        "output_sha256": None,
    }


def _finish(receipt: Receipt, status: str, phase: str, output: dict[str, Any] | None = None) -> dict[str, Any]:
    output = output or {}
    receipt["status"] = status
    receipt["phase"] = phase
    receipt["ended_at"] = utc_now()
    receipt["output_sha256"] = sha256_json(output)
    receipt["receipt_sha256"] = sha256_json({k: v for k, v in receipt.items() if k != "receipt_sha256"})
    return {
        "status": status,
        "receipt_sha256": receipt["receipt_sha256"],
        "receipt": receipt,
        "output": output,
    }


def _check(receipt: Receipt, check_id: str, status: str, detail: str) -> None:
    receipt["checks"].append({"id": check_id, "status": status, "detail": detail})


def _repo_path(parameters: dict[str, Any]) -> Path:
    raw = parameters.get("repo")
    if not isinstance(raw, str) or not raw.strip():
        raise GripPreflightError("repo parameter must be a non-empty string")
    return Path(raw).expanduser().resolve()


def _physical_checkout_identity(parameters: dict[str, Any]) -> dict[str, Any]:
    raw = parameters.get("repo")
    if not isinstance(raw, str) or not raw.strip():
        raise GripPreflightError("repo parameter must be a non-empty string")
    try:
        return grabowski_physical_checkout.capture_physical_checkout_identity(
            Path(raw).expanduser()
        )
    except (
        OSError,
        ValueError,
        grabowski_physical_checkout.PhysicalCheckoutIdentityError,
    ) as exc:
        raise GripPreflightError(
            f"repository physical identity is not safely observable: {exc}"
        ) from exc


def _require_parameters(spec: GripSpec, parameters: dict[str, Any]) -> None:
    missing = [name for name in spec.required_parameters if name not in parameters]
    if missing:
        raise GripPreflightError(f"missing required parameters: {', '.join(missing)}")


def _git(repo: Path, runner: CommandRunner, argv: list[str]) -> dict[str, Any]:
    result = runner(repo, argv)
    if int(result.get("returncode", 1)) != 0:
        message = result.get("stderr") or result.get("stdout") or "git command failed"
        raise GripActionError(str(message))
    return result


def _git_optional(repo: Path, runner: CommandRunner, argv: list[str]) -> dict[str, Any]:
    return runner(repo, argv)


def _github(repo: Path, runner: GithubRunner, argv: list[str]) -> dict[str, Any]:
    result = runner(repo, argv)
    if int(result.get("returncode", 1)) != 0:
        message = result.get("stderr") or result.get("stdout") or "gh command failed"
        raise GripActionError(str(message))
    return result


def _json_stdout(result: dict[str, Any]) -> Any:
    raw = str(result.get("stdout", "")).strip()
    if not raw:
        raise GripActionError("expected JSON output from gh command")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise GripActionError("invalid JSON output from gh command") from exc


def _upstream_orientation(
    repo: Path,
    runner: CommandRunner,
    branch: str,
) -> dict[str, Any]:
    resolved = _git_optional(
        repo,
        runner,
        ["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"],
    )
    if _returncode(resolved) == 0:
        name = str(resolved.get("stdout", "")).strip()
        if name:
            return {
                "name": name,
                "source": "resolved-ref",
                "ref_materialized": True,
                "remote": None,
                "merge_ref": None,
            }

    if not branch or branch == "HEAD":
        return {
            "name": None,
            "source": "none",
            "ref_materialized": False,
            "remote": None,
            "merge_ref": None,
        }

    remote_result = _git_optional(
        repo, runner, ["config", "--get", f"branch.{branch}.remote"]
    )
    merge_result = _git_optional(
        repo, runner, ["config", "--get", f"branch.{branch}.merge"]
    )
    remote = (
        str(remote_result.get("stdout", "")).strip()
        if _returncode(remote_result) == 0
        else ""
    )
    merge_ref = (
        str(merge_result.get("stdout", "")).strip()
        if _returncode(merge_result) == 0
        else ""
    )
    remote_configured = False
    if remote and remote != ".":
        remote_urls = _git_optional(
            repo, runner, ["config", "--get-all", f"remote.{remote}.url"]
        )
        remote_configured = bool(
            _returncode(remote_urls) == 0
            and str(remote_urls.get("stdout", "")).strip()
        )
    prefix = "refs/heads/"
    if (
        remote_configured
        and merge_ref.startswith(prefix)
        and len(merge_ref) > len(prefix)
    ):
        return {
            "name": f"{remote}/{merge_ref.removeprefix(prefix)}",
            "source": "branch-config",
            "ref_materialized": False,
            "remote": remote,
            "merge_ref": merge_ref,
        }
    return {
        "name": None,
        "source": "none",
        "ref_materialized": False,
        "remote": remote or None,
        "merge_ref": merge_ref or None,
    }


def _orient(repo: Path, runner: CommandRunner) -> dict[str, Any]:
    root = _git(repo, runner, ["rev-parse", "--show-toplevel"])["stdout"]
    branch = _git(repo, runner, ["rev-parse", "--abbrev-ref", "HEAD"])["stdout"]
    head = _git(repo, runner, ["rev-parse", "HEAD"])["stdout"]
    status = _git(repo, runner, ["status", "--short", "--branch"])["stdout"]
    upstream = _upstream_orientation(repo, runner, str(branch).strip())
    lines = [line for line in status.splitlines() if line]
    body = [line for line in lines[1:] if line]
    return {
        "repo": str(repo),
        "root": root,
        "branch": branch,
        "head": head,
        "dirty": bool(body),
        "status_header": lines[0] if lines else "",
        "status_entries": body,
        "upstream": upstream["name"],
        "upstream_source": upstream["source"],
        "upstream_ref_materialized": upstream["ref_materialized"],
        "upstream_remote": upstream["remote"],
        "upstream_merge_ref": upstream["merge_ref"],
    }


_REPOGROUND_EXACT_FRESHNESS = frozenset({"fresh", "fresh_exact"})


def _repo_orient_admit_repoground_context(
    orientation: dict[str, Any],
    context: dict[str, Any],
) -> dict[str, Any]:
    """Expose RepoGround context only when it exactly matches the clean checkout."""
    target_revision = _normalize_git_object_id(orientation.get("head"))
    snapshot_commit = _normalize_git_object_id(context.get("snapshot_commit"))
    source_status = str(context.get("status") or "unknown")
    source_freshness = str(context.get("freshness_status") or "unknown")
    dirty = orientation.get("dirty") is True
    snapshot_dirty = context.get("snapshot_dirty")
    exact_identity = (
        target_revision is not None
        and snapshot_commit is not None
        and target_revision == snapshot_commit
    )
    exact = (
        context.get("available") is True
        and not dirty
        and snapshot_dirty is False
        and exact_identity
        and source_freshness in _REPOGROUND_EXACT_FRESHNESS
    )
    if exact:
        admitted = dict(context)
        admitted.update(
            {
                "target_revision": target_revision,
                "context_revision": snapshot_commit,
                "admission": "exact",
            }
        )
        return admitted

    if dirty:
        status = "dirty_unbound"
        reason = "dirty_worktree_is_not_bound_to_repoground_snapshot"
    elif context.get("available") is not True:
        if source_status == "excluded":
            status = "excluded"
        else:
            status = (
                "unavailable"
                if source_freshness == "publication_unavailable"
                or source_status
                in {
                    "missing",
                    "canonical_publication_unavailable",
                    "missing_publication_root",
                }
                else "unknown"
            )
        reason = str(context.get("reason") or "exact_repoground_context_unavailable")
    elif target_revision is None or snapshot_commit is None:
        status = "unknown"
        reason = "repoground_context_identity_unproven"
    elif not exact_identity:
        status = "stale"
        reason = "snapshot_commit_does_not_match_target_revision"
    elif snapshot_dirty is not False:
        status = "dirty_overlay" if snapshot_dirty is True else "unknown"
        reason = (
            "repoground_snapshot_is_dirty"
            if snapshot_dirty is True
            else "repoground_snapshot_cleanliness_unproven"
        )
    else:
        status = "unknown"
        reason = "repoground_freshness_not_exact"

    return {
        "available": False,
        "status": status,
        "freshness_status": status,
        "reason": reason,
        "repository": context.get("repository"),
        "ref": context.get("ref"),
        "target_revision": target_revision,
        "snapshot_commit": snapshot_commit,
        "snapshot_dirty": snapshot_dirty,
        "current_head_matches_snapshot": exact_identity,
        "admission": "withheld",
        "source_status": source_status,
        "source_freshness_status": source_freshness,
        "fallback": {
            "mode": "live_fallback",
            "targeted_build_recommended": False,
            "live_fallback_allowed": True,
            "live_fallback_required": True,
        },
        "does_not_establish": [
            "repoground_context_available",
            "dirty_worktree_identity",
            "snapshot_cleanliness",
            "targeted_build_success",
            "live_fallback_completed",
        ],
    }


def _run_repo_orient(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    repo = _repo_path(parameters)
    if not repo.exists():
        _check(receipt, "repo_exists", "fail", str(repo))
        raise GripPreflightError(f"repo does not exist: {repo}")
    _check(receipt, "repo_exists", "pass", str(repo))
    orientation = _orient(repo, runner)
    expected = parameters.get("expected_branch")
    if isinstance(expected, str) and expected:
        matches = orientation["branch"] == expected
        _check(
            receipt,
            "expected_branch",
            "pass" if matches else "fail",
            f"actual={orientation['branch']} expected={expected}",
        )
        orientation["expected_branch_match"] = matches
        if not matches:
            raise GripPreflightError(
                f"expected_branch mismatch: actual={orientation['branch']} expected={expected}"
            )
    else:
        _check(receipt, "expected_branch", "skip", "no expected_branch parameter")
        orientation["expected_branch_match"] = None
    # Native Git is sufficient for ordinary orientation. Keep the existing
    # explicit publication-root selector only for retained historical evidence.
    if "repobrief_publication_root" not in parameters:
        orientation["repobrief_context"] = {
            "available": False,
            "status": "not_requested",
            "reason": "native_git_default",
        }
        _check(receipt, "repobrief_context", "skip", "native_git_default")
        return orientation
    try:
        rb = grabowski_repobrief.context(repo, runner, orientation, parameters)
    except Exception as exc:
        rb = {"available": False, "status": "error", "reason": str(exc)}
    rb = _repo_orient_admit_repoground_context(orientation, rb)
    orientation["repobrief_context"] = rb
    rb_status = str(rb.get("status") or "unknown")
    rb_check = "pass" if rb.get("available") else ("skip" if rb_status == "excluded" else "warn")
    _check(receipt, "repobrief_context", rb_check, rb_status)
    return orientation


def _check_results(parameters: dict[str, Any]) -> dict[str, str]:
    raw = parameters.get("check_results", {})
    if not isinstance(raw, dict):
        raise GripPreflightError("check_results must be a dictionary of check name to state")
    result: dict[str, str] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise GripPreflightError("check_results must map strings to strings")
        result[key] = value.lower()
    return result

def _is_hex_sha(value: Any, *, lengths: tuple[int, ...]) -> bool:
    if not isinstance(value, str) or len(value) not in lengths:
        return False
    hex_digits = set("0123456789abcdef")
    return all(char in hex_digits for char in value.lower())

def _is_sha256_hex(value: Any) -> bool:
    return _is_hex_sha(value, lengths=(64,))


def _normalize_40_sha(value: Any) -> str | None:
    if not _is_hex_sha(value, lengths=(40,)):
        return None
    return str(value).lower()


def _normalize_git_object_id(value: Any) -> str | None:
    if not _is_hex_sha(value, lengths=(40, 64)):
        return None
    return str(value).lower()


def _returncode(result: dict[str, Any]) -> int:
    try:
        return int(result.get("returncode", 1))
    except (TypeError, ValueError):
        return 1


def _command_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _command_bytes(value: Any) -> bytes:
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    return _command_text(value).encode("utf-8", errors="replace")


def _bounded_command_output(value: Any, *, limit: int = CAPTAIN_COMMAND_OUTPUT_PREVIEW_LIMIT) -> str:
    if limit <= 0:
        return ""
    if isinstance(value, bytes):
        if len(value) <= limit:
            return value.decode("utf-8", errors="replace")
        suffix = f"...[truncated {len(value) - limit} bytes]"
        suffix_bytes = suffix.encode("utf-8")
        if len(suffix_bytes) >= limit:
            return value[:limit].decode("utf-8", errors="replace")
        prefix = value[: limit - len(suffix_bytes)].decode("utf-8", errors="replace")
        return f"{prefix}{suffix}"
    text = _command_text(value)
    if len(text) <= limit:
        return text
    suffix = f"...[truncated {len(text) - limit} chars]"
    if len(suffix) >= limit:
        return text[:limit]
    return f"{text[: limit - len(suffix)]}{suffix}"


def _command_result_info(result: Any) -> dict[str, Any]:
    if not isinstance(result, dict):
        stderr = f"command runner returned non-object result: {type(result).__name__}"
        return {
            "returncode": 1,
            "stdout": "",
            "stderr": _bounded_command_output(stderr),
            "stdout_sha256": hashlib.sha256(b"").hexdigest(),
            "stderr_sha256": hashlib.sha256(_command_bytes(stderr)).hexdigest(),
            "stdout_truncated": False,
            "stderr_truncated": len(stderr) > CAPTAIN_COMMAND_OUTPUT_PREVIEW_LIMIT,
            "schema_warning": "result_not_mapping",
        }
    raw_stdout = result.get("stdout", "")
    raw_stderr = result.get("stderr", "")
    stdout_bytes = _command_bytes(raw_stdout)
    stderr_bytes = _command_bytes(raw_stderr)
    info: dict[str, Any] = {
        "returncode": _returncode(result),
        "stdout": _bounded_command_output(raw_stdout),
        "stderr": _bounded_command_output(raw_stderr),
        "stdout_sha256": hashlib.sha256(stdout_bytes).hexdigest(),
        "stderr_sha256": hashlib.sha256(stderr_bytes).hexdigest(),
        "stdout_truncated": len(stdout_bytes) > CAPTAIN_COMMAND_OUTPUT_PREVIEW_LIMIT,
        "stderr_truncated": len(stderr_bytes) > CAPTAIN_COMMAND_OUTPUT_PREVIEW_LIMIT,
    }
    if "returncode" not in result:
        info["schema_warning"] = "returncode_missing"
    elif not isinstance(result.get("returncode"), int) or isinstance(result.get("returncode"), bool):
        info["schema_warning"] = "returncode_not_integer"
    return info


def _captain_sleep(seconds: float) -> None:
    if seconds > 0:
        time.sleep(seconds)


def _external_review_evidence_errors(evidence: Any, *, expected_head: str | None) -> list[str]:
    """Validate optional legacy external-review diagnostics."""
    if not isinstance(evidence, dict):
        return ["external review evidence must be a structured object"]
    errors: list[str] = []
    head_sha = evidence.get("head_sha")
    if not _is_hex_sha(head_sha, lengths=(40,)):
        errors.append("head_sha must be a 40 character hex SHA")
    elif expected_head is not None and head_sha != expected_head:
        errors.append("head_sha does not match expected_head")
    if not _is_hex_sha(evidence.get("diff_sha256"), lengths=(64,)):
        errors.append("diff_sha256 must be a 64 character hex SHA")
    reviews = evidence.get("reviews")
    if not isinstance(reviews, list) or not reviews or not all(isinstance(item, dict) for item in reviews):
        errors.append("reviews must be a non-empty list of review objects")
    elif not any(item.get("verdict") for item in reviews):
        errors.append("at least one review must include a verdict")
    if evidence.get("external_reviews_triaged") is not True:
        errors.append("external_reviews_triaged must be true")
    findings = evidence.get("findings", [])
    if not isinstance(findings, list) or not all(isinstance(item, dict) for item in findings):
        errors.append("findings must be a list of finding objects")
    return errors


def _self_review_audit_errors(
    evidence: Any,
    *,
    expected_head: str | None,
    expected_diff_sha256: str | None = None,
    expected_base_sha: str | None = None,
    expected_repo: str | None = None,
    expected_pr: int | None = None,
) -> list[str]:
    if not isinstance(evidence, dict):
        return ["self-review audit must be a structured object"]
    errors: list[str] = []
    if evidence.get("schema_version") != 1 or isinstance(evidence.get("schema_version"), bool):
        errors.append("schema_version must be integer 1")
    if evidence.get("kind") != "grabowski_self_review_audit":
        errors.append("kind must be grabowski_self_review_audit")
    version = evidence.get("review_policy_version")
    if type(version) is not int or version != grabowski_merge_guard.REVIEW_POLICY_VERSION:
        errors.append("review_policy_version is stale or invalid")
    if type(evidence.get("independent_review_required")) is not bool:
        errors.append("independent_review_required must be a boolean")
    if evidence.get("review_tier") not in {
        "documentation",
        "very_small",
        "standard",
        "important_repo",
        "high_critical",
    }:
        errors.append("review_tier is missing or invalid")
    repo = evidence.get("repo")
    if not isinstance(repo, str) or re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo.strip()) is None:
        errors.append("repo must have owner/repo form")
    elif expected_repo is not None and repo.strip().lower() != expected_repo.strip().lower():
        errors.append("repo does not match PR target")
    pr_number = evidence.get("pr")
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
        errors.append("pr must be a positive integer")
    elif expected_pr is not None and pr_number != expected_pr:
        errors.append("pr does not match PR target")
    generated_at = evidence.get("generated_at")
    if not isinstance(generated_at, str) or not generated_at.strip():
        errors.append("generated_at must be an RFC3339 timestamp with timezone")
    else:
        try:
            parsed_generated_at = datetime.fromisoformat(generated_at.strip().replace("Z", "+00:00"))
        except ValueError:
            parsed_generated_at = None
        if parsed_generated_at is None or parsed_generated_at.tzinfo is None:
            errors.append("generated_at must be an RFC3339 timestamp with timezone")
    head_sha = evidence.get("head_sha")
    if not _is_hex_sha(head_sha, lengths=(40,)):
        errors.append("head_sha must be a 40 character hex SHA")
    elif expected_head is not None and head_sha != expected_head:
        errors.append("head_sha does not match expected_head")
    base_sha = evidence.get("base_sha")
    if expected_base_sha is not None:
        if not _is_hex_sha(base_sha, lengths=(40,)):
            errors.append("base_sha must be a 40 character hex SHA")
        elif base_sha != expected_base_sha:
            errors.append("base_sha does not match expected_base_sha")
    elif base_sha is not None and not _is_hex_sha(base_sha, lengths=(40,)):
        errors.append("base_sha must be a 40 character hex SHA when provided")
    diff_sha256 = evidence.get("diff_sha256")
    if not _is_hex_sha(diff_sha256, lengths=(64,)):
        errors.append("diff_sha256 must be a 64 character hex SHA")
    elif expected_diff_sha256 is not None and diff_sha256 != expected_diff_sha256:
        errors.append("diff_sha256 does not match expected diff")
    if evidence.get("gate_verdict") != "PASS":
        errors.append("gate_verdict must be PASS")
    if evidence.get("self_review_gate_valid") is not True:
        errors.append("self_review_gate_valid must be true")
    if evidence.get("all_findings_triaged") is not True:
        errors.append("all_findings_triaged must be true")
    minimum = evidence.get("minimum_review_iterations")
    actual = evidence.get("actual_review_iterations")
    if isinstance(minimum, bool) or not isinstance(minimum, int) or not 1 <= minimum <= 5:
        errors.append("minimum_review_iterations must be an integer from 1 to 5")
    if isinstance(actual, bool) or not isinstance(actual, int) or actual < 1:
        errors.append("actual_review_iterations must be a positive integer")
    elif isinstance(minimum, int) and not isinstance(minimum, bool) and actual < minimum:
        errors.append("actual_review_iterations is below required minimum")
    if evidence.get("review_tier") == "high_critical":
        if type(minimum) is not int or minimum != 5 or type(actual) is not int or actual < 5:
            errors.append("high-critical self-review depth must be at least 5")
        errors.extend(
            grabowski_merge_guard.high_critical_review_pass_evidence_errors(evidence)
        )
    remaining = evidence.get("material_findings_remaining")
    if isinstance(remaining, bool) or not isinstance(remaining, int) or remaining < 0:
        errors.append("material_findings_remaining must be an integer >= 0")
    elif remaining > 0:
        errors.append(
            "material findings remain; each must be resolved or disproven"
        )
    if evidence.get("tuning_signal") != "observe":
        errors.append("tuning_signal must be observe for merge evidence")
    return errors


def _captain_evidence_time(value: Any, *, label: str, errors: list[str]) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{label} must be an RFC3339 timestamp with timezone")
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        parsed = None
    if parsed is None or parsed.tzinfo is None:
        errors.append(f"{label} must be an RFC3339 timestamp with timezone")
        return None
    return parsed.astimezone(timezone.utc)


def _codex_review_evidence_errors(
    evidence: Any,
    *,
    expected_head: str | None,
    expected_diff_sha256: str | None,
    expected_base_sha: str | None,
    expected_repo: str | None,
    expected_pr: int | None,
) -> list[str]:
    if not isinstance(evidence, dict):
        return ["codex review evidence must be a structured object"]
    errors: list[str] = []
    if evidence.get("schema_version") != 1 or isinstance(evidence.get("schema_version"), bool):
        errors.append("schema_version must be integer 1")
    if evidence.get("kind") != "github_codex_review_settlement":
        errors.append("kind must be github_codex_review_settlement")
    repo = evidence.get("repo")
    if not isinstance(repo, str) or re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo.strip()) is None:
        errors.append("repo must have owner/repo form")
    elif expected_repo is not None and repo.strip().lower() != expected_repo.strip().lower():
        errors.append("repo does not match PR target")
    pr_number = evidence.get("pr")
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
        errors.append("pr must be a positive integer")
    elif expected_pr is not None and pr_number != expected_pr:
        errors.append("pr does not match PR target")
    for field, expected, length in (
        ("head_sha", expected_head, 40),
        ("base_sha", expected_base_sha, 40),
        ("diff_sha256", expected_diff_sha256, 64),
    ):
        value = evidence.get(field)
        if not _is_hex_sha(value, lengths=(length,)):
            errors.append(f"{field} must be a {length} character hex digest")
        elif expected is not None and value != expected:
            errors.append(f"{field} does not match expected value")
    generated_at = _captain_evidence_time(
        evidence.get("generated_at"), label="generated_at", errors=errors
    )
    if generated_at is not None:
        age_seconds = (datetime.now(timezone.utc) - generated_at).total_seconds()
        if age_seconds < -300:
            errors.append("generated_at is too far in the future")
        elif age_seconds > CAPTAIN_CODEX_REVIEW_MAX_AGE_SECONDS:
            errors.append("codex review evidence is stale")
    review_tier = evidence.get("review_tier")
    if review_tier not in {
        "documentation",
        "very_small",
        "standard",
        "important_repo",
        "high_critical",
    }:
        errors.append("review_tier is missing or invalid")
    request = evidence.get("request")
    request_time: datetime | None = None
    if not isinstance(request, dict):
        errors.append("request must be a structured object")
    else:
        comment_id = request.get("comment_id")
        if isinstance(comment_id, bool) or not isinstance(comment_id, int) or comment_id <= 0:
            errors.append("request.comment_id must be a positive integer")
        request_id = request.get("request_id")
        if not isinstance(request_id, str) or re.fullmatch(r"[0-9a-f]{32}", request_id) is None:
            errors.append("request.request_id must be a 32 character lowercase hex digest")
        elif (
            isinstance(repo, str)
            and isinstance(pr_number, int)
            and not isinstance(pr_number, bool)
            and _is_hex_sha(evidence.get("head_sha"), lengths=(40,))
            and _is_hex_sha(evidence.get("base_sha"), lengths=(40,))
            and _is_hex_sha(evidence.get("diff_sha256"), lengths=(64,))
        ):
            request_core = {
                "schema_version": 1,
                "kind": "grabowski_codex_review_request",
                "repo": repo.strip().lower(),
                "pr": pr_number,
                "head_sha": evidence["head_sha"],
                "base_sha": evidence["base_sha"],
                "diff_sha256": evidence["diff_sha256"],
            }
            if request_id != sha256_json(request_core)[:32]:
                errors.append("request.request_id does not bind repo, PR, base, head and diff")
        request_time = _captain_evidence_time(
            request.get("created_at"), label="request.created_at", errors=errors
        )
        actor = request.get("actor")
        association = request.get("author_association")
        if (
            association not in {"OWNER", "MEMBER", "COLLABORATOR"}
            and actor != "github-actions[bot]"
        ):
            errors.append("request actor is not trusted")
        if not _is_hex_sha(request.get("body_sha256"), lengths=(64,)):
            errors.append("request.body_sha256 must be a 64 character hex digest")
    completion = evidence.get("completion")
    completion_time: datetime | None = None
    if not isinstance(completion, dict):
        errors.append("completion must be a structured object")
    else:
        mode = completion.get("mode")
        if mode not in {"review", "reaction", "clean_comment"}:
            errors.append(
                "completion.mode must be review, reaction or clean_comment"
            )
        actor = completion.get("actor")
        if actor not in CAPTAIN_TRUSTED_CODEX_ACTORS:
            errors.append("completion.actor is not a trusted Codex actor")
        state = completion.get("state")
        if mode == "review" and state not in {"APPROVED", "COMMENTED"}:
            errors.append("completion review state is not accepted")
        if mode == "reaction" and state != "THUMBS_UP":
            errors.append("completion reaction state must be THUMBS_UP")
        if mode == "clean_comment" and state != "CLEAN":
            errors.append("completion clean-comment state must be CLEAN")
        if completion.get("review_performed") is False:
            errors.append(
                "performed Codex completion cannot state review_performed=false"
            )
        if evidence.get("review_performed") is False:
            errors.append(
                "performed Codex evidence cannot state review_performed=false"
            )
        if completion.get("accepted_state") is not True:
            errors.append("completion.accepted_state must be true")
        if completion.get("blocking_state") is not False:
            errors.append("completion.blocking_state must be false")
        review_id = completion.get("review_id")
        if mode == "review":
            if isinstance(review_id, bool) or not isinstance(review_id, int) or review_id <= 0:
                errors.append("completion.review_id must be a positive integer for review mode")
        elif review_id is not None:
            errors.append("completion.review_id must be null outside review mode")
        comment_id = completion.get("comment_id")
        if mode in {"clean_comment", "reaction"}:
            if (
                isinstance(comment_id, bool)
                or not isinstance(comment_id, int)
                or comment_id <= 0
            ):
                errors.append(
                    "completion.comment_id must be a positive integer for "
                    f"{mode} mode"
                )
        elif comment_id is not None:
            errors.append(
                "completion.comment_id must be null outside clean_comment or reaction mode"
            )
        reviewed_prefix = completion.get("reviewed_commit_prefix")
        if mode == "clean_comment":
            if (
                not isinstance(reviewed_prefix, str)
                or re.fullmatch(r"[0-9a-f]{10,40}", reviewed_prefix) is None
            ):
                errors.append(
                    "completion.reviewed_commit_prefix must be 10 to 40 lowercase hex characters"
                )
            elif (
                isinstance(expected_head, str)
                and not expected_head.startswith(reviewed_prefix)
            ):
                errors.append(
                    "completion.reviewed_commit_prefix does not bind expected_head"
                )
        elif reviewed_prefix is not None:
            errors.append(
                "completion.reviewed_commit_prefix must be null outside clean_comment mode"
            )
        completion_time = _captain_evidence_time(
            completion.get("submitted_at"), label="completion.submitted_at", errors=errors
        )
        if (
            request_time is not None
            and completion_time is not None
            and completion_time < request_time
        ):
            errors.append("completion predates the current-head request")
        if not _is_hex_sha(completion.get("body_sha256"), lengths=(64,)):
            errors.append("completion.body_sha256 must be a 64 character hex digest")
    finding_count = evidence.get("finding_count")
    if isinstance(finding_count, bool) or not isinstance(finding_count, int) or finding_count < 0:
        errors.append("finding_count must be an integer >= 0")
    thread_ids = evidence.get("thread_ids")
    if (
        not isinstance(thread_ids, list)
        or any(not isinstance(item, str) or not item for item in thread_ids)
        or thread_ids != sorted(set(thread_ids))
    ):
        errors.append("thread_ids must be a sorted unique list of non-empty strings")
    elif evidence.get("thread_ids_sha256") != sha256_json(thread_ids):
        errors.append("thread_ids_sha256 mismatch")
    unresolved = evidence.get("unresolved_thread_ids")
    if unresolved != []:
        errors.append("unresolved_thread_ids must be empty")
    elif evidence.get("unresolved_thread_ids_sha256") != sha256_json([]):
        errors.append("unresolved_thread_ids_sha256 mismatch")
    if evidence.get("all_findings_triaged") is not True:
        errors.append("all_findings_triaged must be true")
    if evidence.get("settled") is not True:
        errors.append("settled must be true")
    if evidence.get("status") != "pass":
        errors.append("status must be pass")
    if evidence.get("errors") != []:
        errors.append("errors must be an empty list")
    evidence_sha256 = evidence.get("evidence_sha256")
    core = {key: value for key, value in evidence.items() if key != "evidence_sha256"}
    if not _is_hex_sha(evidence_sha256, lengths=(64,)):
        errors.append("evidence_sha256 must be a 64 character hex digest")
    elif evidence_sha256 != sha256_json(core):
        errors.append("evidence_sha256 mismatch")
    return errors


def _codex_review_exception_errors(
    evidence: Any,
    *,
    expected_head: str | None,
    expected_base_sha: str | None,
    expected_diff_sha256: str | None,
    expected_repo: str | None,
    expected_pr: int | None,
) -> list[str]:
    if not isinstance(evidence, dict):
        return ["codex review exception must be a structured object"]
    errors: list[str] = []
    if evidence.get("schema_version") != 1 or isinstance(evidence.get("schema_version"), bool):
        errors.append("schema_version must be integer 1")
    if evidence.get("kind") != "grabowski_codex_review_exception":
        errors.append("kind must be grabowski_codex_review_exception")
    repo = evidence.get("repo")
    if not isinstance(repo, str) or re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo.strip()) is None:
        errors.append("repo must have owner/repo form")
    elif expected_repo is not None and repo.strip().lower() != expected_repo.strip().lower():
        errors.append("repo does not match PR target")
    pr_number = evidence.get("pr")
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
        errors.append("pr must be a positive integer")
    elif expected_pr is not None and pr_number != expected_pr:
        errors.append("pr does not match PR target")
    for field, expected, length in (
        ("head_sha", expected_head, 40),
        ("base_sha", expected_base_sha, 40),
        ("diff_sha256", expected_diff_sha256, 64),
    ):
        value = evidence.get(field)
        if not _is_hex_sha(value, lengths=(length,)):
            errors.append(f"{field} must be a {length} character hex digest")
        elif expected is not None and value != expected:
            errors.append(f"{field} does not match expected value")
    generated_at = _captain_evidence_time(
        evidence.get("generated_at"), label="generated_at", errors=errors
    )
    expires_at = _captain_evidence_time(
        evidence.get("expires_at"), label="expires_at", errors=errors
    )
    now = datetime.now(timezone.utc)
    if generated_at is not None and expires_at is not None:
        lifetime = (expires_at - generated_at).total_seconds()
        if lifetime <= 0 or lifetime > CAPTAIN_CODEX_EXCEPTION_MAX_AGE_SECONDS:
            errors.append("codex review exception lifetime must be between 1 second and 2 hours")
        if generated_at > now:
            errors.append("codex review exception is from the future")
        if expires_at <= now:
            errors.append("codex review exception is expired")
    approved_by = evidence.get("approved_by")
    if not isinstance(approved_by, str) or not approved_by.strip():
        errors.append("approved_by must be a non-empty string")
    reason = evidence.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        errors.append("reason must be a non-empty string")
    exception_sha256 = evidence.get("exception_sha256")
    core = {key: value for key, value in evidence.items() if key != "exception_sha256"}
    if not _is_hex_sha(exception_sha256, lengths=(64,)):
        errors.append("exception_sha256 must be a 64 character hex digest")
    elif exception_sha256 != sha256_json(core):
        errors.append("exception_sha256 mismatch")
    return errors


def _string_list_parameter(parameters: dict[str, Any], name: str, default: list[str] | None = None) -> list[str]:
    raw = parameters.get(name, default or [])
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise GripPreflightError(f"{name} must be a list of strings")
    return raw




def _parse_worktree_porcelain(value: str) -> list[dict[str, str | bool | list[str]]]:
    entries: list[dict[str, str | bool | list[str]]] = []
    current: dict[str, str | bool | list[str]] | None = None

    for raw_line in value.splitlines():
        if not raw_line:
            continue

        if raw_line.startswith("worktree "):
            if current is not None:
                entries.append(current)
            current = {"path": raw_line[len("worktree ") :]}
            continue

        if current is None:
            continue

        if raw_line.startswith("HEAD "):
            current["head"] = raw_line[len("HEAD ") :]
        elif raw_line.startswith("branch "):
            current["branch"] = raw_line[len("branch ") :].removeprefix("refs/heads/")
        elif raw_line == "detached":
            current["detached"] = True
        elif raw_line == "bare":
            current["bare"] = True
        elif raw_line == "locked":
            current["locked"] = True
            current["locked_reason"] = ""
        elif raw_line.startswith("locked "):
            current["locked"] = True
            current["locked_reason"] = raw_line.removeprefix("locked ")
        elif raw_line == "prunable":
            current["prunable"] = True
            current["prunable_reason"] = ""
        elif raw_line.startswith("prunable "):
            current["prunable"] = True
            current["prunable_reason"] = raw_line.removeprefix("prunable ")
        else:
            unknown = current.get("unknown_fields")
            if not isinstance(unknown, list):
                unknown = []
                current["unknown_fields"] = unknown
            unknown.append(raw_line)

    if current is not None:
        entries.append(current)

    return entries


def _worktree_status(path: Path, runner: CommandRunner) -> dict[str, Any]:
    status = _git_optional(path, runner, ["status", "--short", "--branch"])
    try:
        returncode = int(status.get("returncode", 1))
    except (TypeError, ValueError):
        returncode = 1
    status_available = returncode == 0
    stdout_raw = status.get("stdout") if status_available else ""
    stdout = stdout_raw if isinstance(stdout_raw, str) else ""
    lines = [line for line in stdout.splitlines() if line] if status_available else []
    body = [line for line in lines[1:] if line]
    error_raw = status.get("stderr") or status.get("stdout") or "git status failed"
    if not isinstance(error_raw, str):
        error_raw = f"git status failed with non-text output ({type(error_raw).__name__})"
    return {
        "path": str(path),
        "dirty": bool(body) if status_available else None,
        "status_header": lines[0] if lines else "",
        "status_entries": body,
        "status_available": status_available,
        "status_error": "" if status_available else error_raw,
        "status_returncode": returncode,
    }


def _run_worktree_orient(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    repo = _repo_path(parameters)
    if not repo.exists():
        _check(receipt, "repo_exists", "fail", str(repo))
        raise GripPreflightError(f"repo does not exist: {repo}")
    _check(receipt, "repo_exists", "pass", str(repo))

    try:
        protected = _string_list_parameter(parameters, "protected_branches", ["main", "master"])
    except GripPreflightError as exc:
        _check(receipt, "protected_branches_valid", "fail", str(exc))
        raise
    if not protected:
        _check(receipt, "protected_branches_valid", "fail", "empty list")
        raise GripPreflightError("protected_branches must not be empty")
    invalid_protected = [item for item in protected if not item or item != item.strip() or item.startswith("refs/")]
    if invalid_protected:
        _check(receipt, "protected_branches_valid", "fail", "branch names must be non-empty trimmed short names")
        raise GripPreflightError("protected_branches entries must be non-empty trimmed short branch names")
    if len(set(protected)) != len(protected):
        _check(receipt, "protected_branches_valid", "fail", "duplicate branch names")
        raise GripPreflightError("protected_branches entries must be unique")
    _check(receipt, "protected_branches_valid", "pass", ", ".join(protected))

    worktree_result = _git(repo, runner, ["worktree", "list", "--porcelain"])
    raw = worktree_result.get("stdout")
    if not isinstance(raw, str):
        raise GripActionError("git worktree porcelain output must be text")
    entries = _parse_worktree_porcelain(raw)
    _check(receipt, "worktree_list", "pass" if entries else "warn", f"count={len(entries)}")

    worktrees: list[dict[str, Any]] = []
    active_feature_worktrees: list[str] = []
    clean_feature_worktrees: list[str] = []
    dirty_worktrees: list[str] = []
    unobservable_worktrees: list[str] = []
    detached_worktrees: list[str] = []
    prunable_worktrees: list[str] = []
    locked_worktrees: list[str] = []
    bare_worktrees: list[str] = []
    stale_candidates: list[str] = []
    cleanup_candidates: list[dict[str, Any]] = []
    cleanup_candidate_index: dict[str, dict[str, Any]] = {}
    stale_candidate_seen: set[str] = set()

    canonical_checkout: str | None = None
    canonical_checkout_reason: str | None = None
    repo_resolved = repo.resolve()

    def same_resolved_path(path_value: str) -> bool:
        try:
            return Path(path_value).expanduser().resolve() == repo_resolved
        except OSError:
            return False

    def add_cleanup_candidate(path_value: str, branch: str | None, reason: str) -> None:
        if not path_value:
            return
        if path_value not in stale_candidate_seen:
            stale_candidate_seen.add(path_value)
            stale_candidates.append(path_value)

        existing = cleanup_candidate_index.get(path_value)
        if existing is not None:
            reasons = existing.setdefault("reasons", [])
            if reason not in reasons:
                reasons.append(reason)
                existing["reason"] = "; ".join(reasons)
            if branch and not existing.get("branch"):
                existing["branch"] = branch
            return

        record: dict[str, Any] = {
            "path": path_value,
            "branch": branch,
            "reason": reason,
            "reasons": [reason],
            "cleanup_allowed": False,
        }
        cleanup_candidate_index[path_value] = record
        cleanup_candidates.append(record)

    for entry in entries:
        path_value = str(entry.get("path", ""))
        branch = entry.get("branch") if isinstance(entry.get("branch"), str) else None
        detached = bool(entry.get("detached"))
        bare = bool(entry.get("bare"))
        locked = bool(entry.get("locked"))
        prunable = bool(entry.get("prunable"))

        status = (
            _worktree_status(Path(path_value), runner)
            if path_value
            else {
                "dirty": None,
                "status_available": False,
                "status_error": "missing worktree path",
                "status_returncode": 1,
            }
        )
        status_available = bool(status.get("status_available"))
        dirty = status.get("dirty") is True

        is_protected = branch in protected if branch else False
        is_feature = bool(branch and branch not in protected)

        record = {
            **entry,
            **status,
            "branch": branch,
            "is_protected": is_protected,
            "is_feature": is_feature,
            "is_canonical": False,
            "is_cleanup_candidate": False,
        }

        if same_resolved_path(path_value) and canonical_checkout is None:
            canonical_checkout = path_value
            canonical_checkout_reason = "matches requested repo path"
            record["is_canonical"] = True

        if detached and path_value:
            detached_worktrees.append(path_value)
        if bare and path_value:
            bare_worktrees.append(path_value)
        if locked and path_value:
            locked_worktrees.append(path_value)
        if prunable and path_value:
            prunable_worktrees.append(path_value)
        if not status_available and path_value:
            unobservable_worktrees.append(path_value)
        if dirty and path_value:
            dirty_worktrees.append(path_value)

        if is_feature and path_value:
            active_feature_worktrees.append(path_value)
            if status_available and not dirty:
                clean_feature_worktrees.append(path_value)

        if prunable and path_value:
            if status_available:
                add_cleanup_candidate(
                    path_value,
                    branch,
                    str(entry.get("prunable_reason") or "git marks worktree prunable"),
                )
                record["is_cleanup_candidate"] = True
            else:
                record["classification_degraded_reason"] = "prunable marker present but status unavailable"

        worktrees.append(record)

    if canonical_checkout is None:
        for protected_branch in protected:
            for record in worktrees:
                if record.get("path") and record.get("branch") == protected_branch:
                    canonical_checkout = str(record.get("path"))
                    canonical_checkout_reason = "first protected branch worktree by protected_branches order"
                    record["is_canonical"] = True
                    break
            if canonical_checkout is not None:
                break

    if canonical_checkout is None and worktrees:
        canonical_checkout = str(worktrees[0].get("path"))
        canonical_checkout_reason = "fallback to first listed worktree"
        worktrees[0]["is_canonical"] = True

    unavailable_count = len(unobservable_worktrees)
    _check(
        receipt,
        "worktree_status_read",
        "pass" if unavailable_count == 0 else "warn",
        f"unavailable={unavailable_count} observed={len(worktrees) - unavailable_count}",
    )
    _check(
        receipt,
        "status_unavailable_count",
        "pass" if unavailable_count == 0 else "warn",
        str(unavailable_count),
    )
    _check(
        receipt,
        "classification_degraded",
        "warn" if unavailable_count else "pass",
        "status unavailable for some worktrees" if unavailable_count else "all listed worktrees classified",
    )

    blocked_by_worktree_review = bool(cleanup_candidates or unobservable_worktrees)
    if blocked_by_worktree_review:
        next_safe_grip = {
            "name": None,
            "parameters": None,
            "reason": "manual review is required before cleanup or unknown-status worktree handling; no automatic next grip is recommended",
            "effect": READ_ONLY,
        }
    elif len(active_feature_worktrees) == 1 and len(clean_feature_worktrees) == 1:
        next_safe_grip = {
            "name": "pr-check-readiness",
            "parameters": {"repo": clean_feature_worktrees[0]},
            "reason": "one clean feature worktree is the unambiguous next read-only PR readiness target",
            "effect": READ_ONLY,
        }
    elif len(clean_feature_worktrees) > 1:
        next_safe_grip = {
            "name": None,
            "parameters": None,
            "reason": "multiple clean feature worktrees exist; choose a target manually",
            "effect": READ_ONLY,
        }
    else:
        next_safe_grip = {
            "name": None,
            "parameters": None,
            "reason": "no unambiguous clean PR worktree target",
            "effect": READ_ONLY,
        }

    return {
        "repo": str(repo),
        "canonical_checkout": canonical_checkout,
        "canonical_checkout_reason": canonical_checkout_reason,
        "active_feature_worktrees": active_feature_worktrees,
        "clean_feature_worktrees": clean_feature_worktrees,
        "detached_worktrees": detached_worktrees,
        "dirty_worktrees": dirty_worktrees,
        "unobservable_worktrees": unobservable_worktrees,
        "prunable_worktrees": prunable_worktrees,
        "locked_worktrees": locked_worktrees,
        "bare_worktrees": bare_worktrees,
        "stale_candidates": stale_candidates,
        "cleanup_candidates": cleanup_candidates,
        "cleanup_candidate_count": len(cleanup_candidates),
        "worktrees": worktrees,
        "next_safe_grip": next_safe_grip,
    }




def _grip_catalog_snapshot() -> dict[str, Any]:
    return {
        "receipt_kind": GRIP_RECEIPT_KIND,
        "receipt_schema_version": GRIP_RECEIPT_SCHEMA_VERSION,
        "grips": {
            name: {
                "name": spec.name,
                "version": spec.version,
                "summary": spec.summary,
                "effect": spec.effect,
                "required_parameters": list(spec.required_parameters),
                "acceptance_ids": list(spec.acceptance_ids),
                "runner": spec.runner,
                "uses_github": spec.uses_github,
                "operation_effect_class": spec.operation_effect_class,
                "operation_class": spec.operation_class,
                "capability": spec.capability,
            }
            for name, spec in sorted(GRIP_SPECS.items())
        },
    }


def _grip_catalog_digest() -> str:
    return sha256_json(_grip_catalog_snapshot())


def _bool_parameter(parameters: dict[str, Any], name: str, default: bool) -> bool:
    value = parameters.get(name, default)
    if not isinstance(value, bool):
        raise GripPreflightError(f"{name} must be a boolean when provided")
    return value


def _source_object(parameters: dict[str, Any], name: str) -> dict[str, Any]:
    value = parameters.get(name)
    if value is None:
        return {"available": False, "reason": f"{name} parameter not provided"}
    if not isinstance(value, dict):
        raise GripPreflightError(f"{name} must be an object when provided")
    return {"available": True, "value": value}


def _source_list(parameters: dict[str, Any], name: str) -> dict[str, Any]:
    value = parameters.get(name)
    if value is None:
        return {"available": False, "items": [], "reason": f"{name} parameter not provided"}
    if not isinstance(value, list):
        raise GripPreflightError(f"{name} must be a list when provided")
    return {"available": True, "items": value}


def _truncate_reason(value: Any, limit: int = 500) -> str:
    text = str(value).strip()
    return text[:limit] if text else "unknown"


def _check_rollup_summary(checks: Any) -> dict[str, Any]:
    states: list[str] = []
    check_results: dict[str, str] = {}
    if isinstance(checks, list):
        for item in checks:
            if not isinstance(item, dict):
                continue
            state = item.get("conclusion") or item.get("status") or item.get("state")
            if not isinstance(state, str):
                continue
            states.append(state)
            name = item.get("name") or item.get("context") or item.get("workflowName")
            if isinstance(name, str) and name.strip():
                check_results[name] = state
    counter = Counter(states)
    return {
        "check_state_counts": {state: counter[state] for state in sorted(counter)},
        "check_results": dict(sorted(check_results.items())),
    }


def _valid_pr_candidate(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    return (
        isinstance(value.get("number"), int)
        and isinstance(value.get("headRefName"), str)
        and bool(value.get("headRefName"))
        and isinstance(value.get("headRefOid"), str)
        and bool(value.get("headRefOid"))
    )


def _summarize_pr_candidate(value: dict[str, Any]) -> dict[str, Any]:
    check_summary = _check_rollup_summary(value.get("statusCheckRollup"))
    return {
        "number": value.get("number"),
        "url": value.get("url"),
        "state": value.get("state"),
        "base": value.get("baseRefName"),
        "head": value.get("headRefName"),
        "head_oid": value.get("headRefOid"),
        "is_draft": value.get("isDraft"),
        "mergeable": value.get("mergeable"),
        **check_summary,
    }


def _lookup_open_prs_for_branch(
    repo: Path,
    branch: str,
    github_runner: GithubRunner,
) -> dict[str, Any]:
    if branch == "HEAD":
        return {
            "available": False,
            "ambiguous": False,
            "count": 0,
            "reason": "detached HEAD; PR lookup by branch skipped",
        }

    pr_result = github_runner(
        repo,
        [
            "pr",
            "list",
            "--head",
            branch,
            "--state",
            "open",
            "--json",
            "number,url,state,baseRefName,headRefName,headRefOid,isDraft,mergeable,statusCheckRollup",
        ],
    )
    if int(pr_result.get("returncode", 1)) != 0:
        return {
            "available": False,
            "ambiguous": False,
            "count": 0,
            "reason": _truncate_reason(
                pr_result.get("stderr") or pr_result.get("stdout") or "PR lookup unavailable"
            ),
        }

    raw = str(pr_result.get("stdout", "")).strip()
    try:
        parsed = json.loads(raw) if raw else []
    except json.JSONDecodeError:
        return {
            "available": False,
            "ambiguous": False,
            "count": 0,
            "reason": "PR lookup returned invalid JSON",
        }
    if not isinstance(parsed, list):
        return {
            "available": False,
            "ambiguous": False,
            "count": 0,
            "reason": "PR lookup returned non-list JSON",
        }

    candidates = [_summarize_pr_candidate(item) for item in parsed if _valid_pr_candidate(item)]
    if not candidates:
        reason = "no open PR for current branch" if not parsed else "PR lookup returned incomplete PR object"
        return {"available": False, "ambiguous": False, "count": 0, "reason": reason}
    if len(candidates) == 1:
        return {"available": True, "ambiguous": False, "count": 1, **candidates[0]}
    return {
        "available": True,
        "ambiguous": True,
        "count": len(candidates),
        "reason": "multiple open PRs for current branch",
        "candidates": [
            {"number": item.get("number"), "url": item.get("url"), "head_oid": item.get("head_oid")}
            for item in candidates
        ],
    }


def _situation_digest_info(parameters: dict[str, Any], receipt: Receipt) -> dict[str, Any]:
    digest = _grip_catalog_digest()
    expected_digest = parameters.get("expected_grip_catalog_sha256")
    stale_warning = None
    if expected_digest is not None:
        if not _is_hex_sha(expected_digest, lengths=(64,)):
            raise GripPreflightError(
                "expected_grip_catalog_sha256 must be a 64 character hex SHA when provided"
            )
        if expected_digest != digest:
            stale_warning = "expected grip catalog digest differs from runtime grip catalog digest"
    _check(
        receipt,
        SITUATION_CHECK_SNAPSHOT_DIGEST,
        "warn" if stale_warning else "pass",
        stale_warning or digest,
    )
    return {
        "generated_at": utc_now(),
        "grip_catalog_sha256": digest,
        "expected_grip_catalog_sha256": expected_digest,
        "stale_warning": stale_warning,
        "source_identity": {
            "module": __name__,
            "receipt_kind": GRIP_RECEIPT_KIND,
            "receipt_schema_version": GRIP_RECEIPT_SCHEMA_VERSION,
            "grip_count": len(GRIP_SPECS),
        },
    }


def _build_situation_bureau_section(parameters: dict[str, Any]) -> dict[str, Any]:
    return {
        "task": _source_object(parameters, "bureau_task"),
        "run": _source_object(parameters, "bureau_run"),
        "blockers": _source_list(parameters, "blockers"),
    }


def _determine_situation_next_safe_grip(
    repo: Path,
    orientation: dict[str, Any],
    pr_summary: dict[str, Any],
) -> dict[str, Any]:
    if orientation["dirty"]:
        return {
            "name": "repo-orient",
            "parameters": {"repo": str(repo), "expected_branch": orientation["branch"]},
            "reason": "checkout is dirty; stay read-only until the dirty state is reviewed",
            "preconditions": ["same repo path", "same branch"],
            "does_not_establish": list(SITUATION_NON_CLAIMS),
        }
    if pr_summary.get("ambiguous"):
        return {
            "name": None,
            "parameters": None,
            "reason": "multiple open PRs match the current branch; choose the PR explicitly first",
            "preconditions": ["one PR target is selected explicitly"],
            "does_not_establish": list(SITUATION_NON_CLAIMS),
        }
    if pr_summary.get("available"):
        parameters: dict[str, Any] = {
            "repo": str(repo),
            "expected_head": orientation["head"],
            "self_review_required": True,
        }
        check_results = pr_summary.get("check_results")
        if isinstance(check_results, dict) and check_results:
            parameters["check_results"] = check_results
        return {
            "name": "pr-check-readiness",
            "parameters": parameters,
            "reason": "open PR exists for current branch and checkout is clean",
            "preconditions": [
                "PR head is re-read before acting",
                "checks, current diff hash and self-review audit are re-read before readiness can pass",
            ],
            "does_not_establish": list(SITUATION_NON_CLAIMS),
        }
    return {
        "name": "worktree-orient",
        "parameters": {"repo": str(repo)},
        "reason": "no open PR was observed; orient worktrees before choosing an action target",
        "preconditions": ["worktree list remains readable"],
        "does_not_establish": list(SITUATION_NON_CLAIMS),
    }


def _run_situation(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
    github_runner: GithubRunner,
) -> dict[str, Any]:
    repo = _repo_path(parameters)
    if not repo.exists():
        _check(receipt, "repo_exists", "fail", str(repo))
        raise GripPreflightError(f"repo does not exist: {repo}")
    _check(receipt, "repo_exists", "pass", str(repo))

    include_pr = _bool_parameter(parameters, "include_pr", True)
    orientation = _orient(repo, runner)
    _check(
        receipt,
        SITUATION_CHECK_REPO_STATE,
        "pass" if not orientation["dirty"] else "warn",
        f"branch={orientation['branch']} dirty={orientation['dirty']}",
    )
    digest_info = _situation_digest_info(parameters, receipt)

    pr_summary = (
        _lookup_open_prs_for_branch(repo, str(orientation["branch"]), github_runner)
        if include_pr
        else {"available": False, "ambiguous": False, "count": 0, "reason": "PR lookup skipped"}
    )
    _check(
        receipt,
        SITUATION_CHECK_PR_STATE,
        "pass" if pr_summary.get("available") and not pr_summary.get("ambiguous") else "warn",
        str(pr_summary.get("number") or pr_summary.get("reason")),
    )

    next_safe = _determine_situation_next_safe_grip(repo, orientation, pr_summary)
    _check(receipt, SITUATION_CHECK_NEXT_SAFE_GRIP, "pass", str(next_safe["name"]))

    return {
        "repo": orientation,
        "pr": pr_summary,
        "bureau": _build_situation_bureau_section(parameters),
        "jobs": _source_list(parameters, "jobs"),
        "snapshot_digest": digest_info,
        "next_safe_grip": next_safe,
        "non_claims": list(SITUATION_NON_CLAIMS),
    }

def _run_pr_check_readiness(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    orientation = _run_repo_orient(spec, parameters, receipt, runner)
    protected = parameters.get("protected_branches", ["main", "master"])
    if not isinstance(protected, list) or not all(isinstance(item, str) for item in protected):
        raise GripPreflightError("protected_branches must be a list of strings")
    branch_is_work = orientation["branch"] not in set(protected)
    upstream_set = orientation["upstream"] is not None
    clean_required = _bool_parameter(parameters, "require_clean", False)
    clean_ok = not orientation["dirty"] if clean_required else True
    blocking_reasons: list[str] = []
    warnings: list[str] = []
    _check(
        receipt,
        "work_branch",
        "pass" if branch_is_work else "fail",
        f"branch={orientation['branch']}",
    )
    if not branch_is_work:
        blocking_reasons.append("protected branch is not a PR work branch")
    _check(
        receipt,
        "upstream",
        "pass" if upstream_set else "warn",
        orientation["upstream"] or "no upstream configured",
    )
    if not upstream_set:
        warnings.append("no upstream configured")
    _check(
        receipt,
        "cleanliness",
        "pass" if clean_ok else "fail",
        "clean required" if clean_required else "clean not required",
    )
    if not clean_ok:
        blocking_reasons.append("worktree is dirty")
    expected_head = parameters.get("expected_head")
    if expected_head is not None:
        expected_head = _sha_parameter(parameters, "expected_head")
        head_ok = orientation["head"] == expected_head
        _check(receipt, "expected_head", "pass" if head_ok else "fail", f"actual={orientation['head']} expected={expected_head}")
        if not head_ok:
            blocking_reasons.append("expected_head mismatch")
    required_checks = _string_list_parameter(parameters, "required_checks")
    check_results = _check_results(parameters)
    missing_checks = [name for name in required_checks if name not in check_results]
    failing_checks = [name for name in required_checks if check_results.get(name) not in (None, "success", "pass", "passed")]
    if required_checks:
        checks_ok = not missing_checks and not failing_checks
        detail = f"required={required_checks} missing={missing_checks} failing={failing_checks}"
        _check(receipt, "required_checks", "pass" if checks_ok else "fail", detail)
        if missing_checks:
            blocking_reasons.append("required checks missing")
        if failing_checks:
            blocking_reasons.append("required checks failing")
    else:
        _check(receipt, "required_checks", "skip", "no required_checks parameter")
    review_decision = parameters.get("review_decision")
    if review_decision is not None:
        if not isinstance(review_decision, str):
            raise GripPreflightError("review_decision must be a string when provided")
        normalized_review = review_decision.upper()
        status = "pass" if normalized_review == "APPROVED" else "warn"
        _check(receipt, "review_decision", status, normalized_review or "empty")
        warnings.append("review_decision is deprecated advisory metadata and never satisfies or blocks self-review")
    unresolved_findings = _string_list_parameter(parameters, "unresolved_findings")
    if unresolved_findings:
        _check(receipt, "unresolved_findings", "fail", ", ".join(unresolved_findings))
        blocking_reasons.append("unresolved review findings")
    else:
        _check(receipt, "unresolved_findings", "pass", "none")
    requested_self_review_required = _bool_parameter(
        parameters, "self_review_required", True
    )
    self_review_required = True
    if not requested_self_review_required:
        warnings.append(
            "self_review_required=false is deprecated and ignored; PR readiness always requires self-review"
        )
    self_review_audit = parameters.get("self_review_audit")
    expected_head_for_review = str(orientation["head"])
    raw_expected_review_diff = parameters.get("expected_diff_sha256")
    expected_review_diff: str | None = None
    if raw_expected_review_diff is not None:
        if not isinstance(raw_expected_review_diff, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", raw_expected_review_diff):
            raise GripPreflightError("expected_diff_sha256 must be a 64 character hex SHA when provided")
        expected_review_diff = raw_expected_review_diff.lower()
    if self_review_required and expected_review_diff is None:
        _check(receipt, "self_review_diff_binding", "fail", "expected_diff_sha256 is required")
        blocking_reasons.append("self-review diff binding missing")
    elif expected_review_diff is not None:
        _check(receipt, "self_review_diff_binding", "pass", expected_review_diff)
    else:
        _check(receipt, "self_review_diff_binding", "skip", "self-review not required")
    if self_review_required and not self_review_audit:
        _check(receipt, "self_review_audit", "fail", "self-review required but no audit provided")
        blocking_reasons.append("self-review audit missing")
    elif self_review_audit is not None:
        evidence_errors = _self_review_audit_errors(
            self_review_audit,
            expected_head=expected_head_for_review,
            expected_diff_sha256=expected_review_diff,
        )
        if evidence_errors:
            _check(receipt, "self_review_audit", "fail", "; ".join(evidence_errors))
            blocking_reasons.append("self-review audit invalid")
        else:
            _check(receipt, "self_review_audit", "pass", "diff-bound self-review audit provided")
    else:
        _check(receipt, "self_review_audit", "skip", "not requested on this readiness probe")
    if parameters.get("external_review_required") is True:
        warnings.append("external_review_required is deprecated and ignored; use self_review_required")
    external_review_evidence = parameters.get("external_review_evidence")
    if external_review_evidence is not None:
        legacy_errors = _external_review_evidence_errors(
            external_review_evidence, expected_head=expected_head_for_review
        )
        status = "warn" if legacy_errors else "pass"
        detail = "; ".join(legacy_errors) if legacy_errors else "optional diagnostic evidence provided"
        _check(receipt, "external_review_evidence", status, detail)
        warnings.append("external review evidence is optional and never satisfies self-review")
    else:
        _check(receipt, "external_review_evidence", "skip", "optional and absent")
    ready = branch_is_work and upstream_set and clean_ok and not blocking_reasons
    verdict = "ready" if ready else "blocked"
    return {
        "ready": ready,
        "verdict": verdict,
        "blocking_reasons": blocking_reasons,
        "warnings": warnings,
        "orientation": orientation,
        "protected_branches": protected,
        "require_clean": clean_required,
        "required_checks": required_checks,
        "check_results": check_results,
        "unresolved_findings": unresolved_findings,
        "self_review_required": self_review_required,
        "expected_diff_sha256": expected_review_diff,
        "external_review_required": False,
    }


def _string_parameter(parameters: dict[str, Any], name: str) -> str:
    value = parameters.get(name)
    if not isinstance(value, str) or not value.strip():
        raise GripPreflightError(f"{name} parameter must be a non-empty string")
    return value.strip()


def _sha_parameter(parameters: dict[str, Any], name: str) -> str:
    value = _string_parameter(parameters, name)
    hex_digits = set("0123456789abcdef")
    if len(value) not in (40, 64) or any(char not in hex_digits for char in value.lower()):
        raise GripPreflightError(f"{name} parameter must be a 40 or 64 character hex SHA")
    return value


def _runtime_deploy_expected_head(parameters: dict[str, Any]) -> str:
    value = _sha_parameter(parameters, "expected_head")
    if len(value) != 40:
        raise GripPreflightError("expected_head parameter must be a 40 character Git commit SHA")
    return value.lower()


def _runtime_deploy_adapter(parameters: dict[str, Any]) -> str:
    adapter = _string_parameter(parameters, "adapter")
    if adapter not in RUNTIME_DEPLOY_ADAPTERS:
        raise GripPreflightError(
            f"adapter is not registered: {adapter}; expected one of {sorted(RUNTIME_DEPLOY_ADAPTERS)}"
        )
    return adapter


def _runtime_deploy_source_parameters(
    parameters: dict[str, Any],
) -> tuple[str | None, str | None]:
    source_repository = parameters.get("source_repository")
    source_owner = parameters.get("source_lease_owner_id")
    if (source_repository is None) != (source_owner is None):
        raise GripPreflightError(
            "source_repository and source_lease_owner_id must be provided together"
        )
    if source_repository is None:
        return None, None
    repository = _string_parameter(parameters, "source_repository")
    owner = _string_parameter(parameters, "source_lease_owner_id")
    if not Path(repository).expanduser().is_absolute():
        raise GripPreflightError("source_repository must be an absolute path")
    if re.fullmatch(r"[A-Za-z0-9._:@-]{1,128}", owner) is None:
        raise GripPreflightError("source_lease_owner_id is invalid")
    return repository, owner


def _runtime_deploy_delay_seconds(parameters: dict[str, Any]) -> int:
    value = parameters.get("delay_seconds", RUNTIME_DEPLOY_DEFAULT_DELAY_SECONDS)
    if isinstance(value, bool) or not isinstance(value, int):
        raise GripPreflightError("delay_seconds must be an integer when provided")
    if not RUNTIME_DEPLOY_MIN_DELAY_SECONDS <= value <= RUNTIME_DEPLOY_MAX_DELAY_SECONDS:
        raise GripPreflightError(
            f"delay_seconds must be between {RUNTIME_DEPLOY_MIN_DELAY_SECONDS} and {RUNTIME_DEPLOY_MAX_DELAY_SECONDS}"
        )
    return value



def _runtime_deploy_self_preflight(
    expected_head: str,
    source_repository: str | None = None,
    source_lease_owner_id: str | None = None,
) -> dict[str, Any]:
    import grabowski_self_deploy

    plan = grabowski_self_deploy._deployment_schedule_preflight(
        expected_head,
        source_repository,
        source_lease_owner_id,
    )
    source_identity = plan.get("source_identity")
    lease_evidence = (
        source_identity.get("lease_evidence")
        if isinstance(source_identity, dict)
        else None
    )
    lease = (
        lease_evidence.get("lease")
        if isinstance(lease_evidence, dict)
        else None
    )
    return {
        "adapter": RUNTIME_DEPLOY_ADAPTER_GRABOWSKI_SELF,
        "repository": plan.get("repository"),
        "runner": plan.get("runner"),
        "job_root": str(grabowski_self_deploy.DEPLOY_JOB_ROOT),
        "job_prefix": grabowski_self_deploy.DEPLOY_JOB_PREFIX,
        "expected_head": expected_head,
        "resolution_mode": plan["resolution_mode"],
        "source_kind": (
            source_identity.get("source_kind")
            if isinstance(source_identity, dict)
            else "scheduler-auto-source"
        ),
        "source_identity_sha256": plan.get("source_identity_sha256"),
        "source_lease_resource_key": (
            lease_evidence.get("resource_key")
            if isinstance(lease_evidence, dict)
            else None
        ),
        "source_lease_metadata_sha256": (
            lease.get("metadata_sha256") if isinstance(lease, dict) else None
        ),
        "origin_main_refresh_required": plan.get(
            "origin_main_refresh_required", False
        ),
        "canonical_state": plan.get("canonical_state"),
        "target": {
            "service": RUNTIME_DEPLOY_GRABOWSKI_SERVICE,
            "runtime_target": RUNTIME_DEPLOY_GRABOWSKI_TARGET,
        },
        "ready": plan.get("ready") is True,
    }

class RuntimeDeployPreEffectRefusal(RuntimeError):
    """The scheduler proved that no deploy registration effect began."""

    def __init__(
        self,
        message: str,
        *,
        local_mutation_evidence: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.local_mutation_evidence = (
            None
            if local_mutation_evidence is None
            else dict(local_mutation_evidence)
        )


def _runtime_deploy_self_schedule(
    expected_head: str,
    delay_seconds: int,
    source_repository: str | None = None,
    source_lease_owner_id: str | None = None,
) -> dict[str, Any]:
    import grabowski_self_deploy

    try:
        return grabowski_self_deploy.grabowski_runtime_deploy_schedule(
            expected_head,
            delay_seconds,
            source_repository,
            source_lease_owner_id,
        )
    except grabowski_self_deploy.DeploySchedulePreEffectRefusal as exc:
        raise RuntimeDeployPreEffectRefusal(
            str(exc),
            local_mutation_evidence=getattr(
                exc, "local_mutation_evidence", None
            ),
        ) from exc



def _runtime_deploy_self_schedule_source_preflight(
    schedule: Any,
    expected_head: str,
) -> dict[str, Any]:
    if not isinstance(schedule, dict):
        raise GripPreflightError("runtime deploy scheduler returned non-object")

    import grabowski_self_deploy

    if schedule.get("reused_across_source_identity") is True:
        raise GripPreflightError(
            "runtime deploy schedule reused a different source identity; "
            "Captain requires exact source readback"
        )
    source_identity = schedule.get("source_identity")
    expected_identity_sha256 = schedule.get("source_identity_sha256")
    if (
        not isinstance(source_identity, dict)
        or not isinstance(expected_identity_sha256, str)
        or not re.fullmatch(r"[0-9a-f]{64}", expected_identity_sha256)
        or source_identity.get("identity_sha256") != expected_identity_sha256
    ):
        raise GripPreflightError(
            "runtime deploy schedule source identity is missing or malformed"
        )
    source_kind = source_identity.get("source_kind")
    repository_text = source_identity.get("repository")
    if source_kind == "canonical-main":
        source_repository = None
        source_owner = None
    elif source_kind == "detached-worktree":
        if not isinstance(repository_text, str) or not repository_text.startswith("/"):
            raise GripPreflightError(
                "runtime deploy detached source repository is invalid"
            )
        lease_evidence = source_identity.get("lease_evidence")
        lease = (
            lease_evidence.get("lease")
            if isinstance(lease_evidence, dict)
            else None
        )
        source_owner = lease.get("owner_id") if isinstance(lease, dict) else None
        if not isinstance(source_owner, str) or not source_owner:
            raise GripPreflightError(
                "runtime deploy detached source lease owner is missing"
            )
        source_repository = repository_text
    else:
        raise GripPreflightError(
            "runtime deploy schedule source kind is not recognized"
        )

    repository, runner, observed_identity = (
        grabowski_self_deploy._deployment_source_preflight(
            expected_head,
            source_repository,
            source_owner,
        )
    )
    if observed_identity["identity_sha256"] != expected_identity_sha256:
        raise GripPreflightError(
            "runtime deploy schedule source identity drifted after scheduling"
        )
    effective_identity = schedule.get("effective_source_identity_sha256")
    if (
        effective_identity is not None
        and effective_identity != expected_identity_sha256
    ):
        raise GripPreflightError(
            "runtime deploy scheduled job is bound to another source identity"
        )
    return {
        "repository": str(repository),
        "runner": str(runner),
        "source_kind": observed_identity["source_kind"],
        "source_identity_sha256": observed_identity["identity_sha256"],
        "source_lease_resource_key": observed_identity["lease_evidence"].get(
            "resource_key"
        ),
        "source_lease_metadata_sha256": (
            (observed_identity["lease_evidence"].get("lease") or {}).get(
                "metadata_sha256"
            )
        ),
    }


def _runtime_deploy_self_expected_argv_sha256(
    preflight: dict[str, Any],
    expected_head: str,
    delay_seconds: int,
) -> str:
    import grabowski_self_deploy

    source_kind = str(preflight["source_kind"])
    source_identity_sha256 = str(preflight["source_identity_sha256"])
    command = grabowski_self_deploy._deploy_command(
        Path(str(preflight["repository"])),
        Path(str(preflight["runner"])),
        expected_head,
        delay_seconds,
        canonical_repository=grabowski_self_deploy.CANONICAL_REPOSITORY,
        source_kind=source_kind,
        source_identity_sha256=source_identity_sha256,
    )
    return grabowski_self_deploy._deploy_command_sha256(command)


def _bureau_pickup_module() -> Any:
    try:
        import grabowski_bureau_pickup
    except ImportError as exc:
        raise GripActionError("typed Bureau pickup adapter is unavailable") from exc

    return grabowski_bureau_pickup


def _bureau_pickup_error_output(
    exc: Any,
    *,
    receipt_status: str,
    blocked_reason: str,
) -> dict[str, Any]:
    output: dict[str, Any] = {
        "receipt_status": receipt_status,
        "error": exc.code,
        "error_detail": exc.as_dict(),
    }
    result = exc.details.get("result")
    if isinstance(result, dict):
        output["result"] = result
    if receipt_status == "blocked":
        output["decision"] = "blocked"
        output["blocked_reasons"] = [blocked_reason]
    return output


def _run_bureau_pickup_execute(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    request = parameters.get("request")
    if not isinstance(request, dict):
        _check(receipt, "typed-request", "fail", "request must be an object")
        raise GripPreflightError("request must be an object")
    _check(receipt, "typed-request", "pass", "typed pickup request")
    pickup = _bureau_pickup_module()
    try:
        output = pickup.grabowski_bureau_pickup_execute(request)
    except ValueError as exc:
        _check(receipt, "registry-root-bound", "fail", str(exc))
        raise GripPreflightError(str(exc)) from exc
    except pickup.BureauPickupError as exc:
        _check(receipt, "commit-outcome-explicit", "fail", exc.code)
        if exc.code == "claim-commit-not-applied":
            return _bureau_pickup_error_output(
                exc,
                receipt_status="failed",
                blocked_reason="claim_commit_not_applied",
            )
        return _bureau_pickup_error_output(
            exc,
            receipt_status="blocked",
            blocked_reason=(
                "claim_commit_recovery_required"
                if exc.code == "claim-commit-recovery-required"
                else "bureau_pickup_rejected"
            ),
        )
    status = output.get("status")
    journal = output.get("journal")
    run_id = output.get("run_id")
    closeout_only = status == "closeout-only"
    valid_status = status in {
        "claimed",
        "existing-assignment",
        "existing-terminal",
        "recovered",
        "closeout-only",
    }
    valid_journal = closeout_only or (isinstance(journal, str) and bool(journal))
    valid_run = closeout_only or (isinstance(run_id, str) and bool(run_id))
    _check(receipt, "registry-root-bound", "pass", "validated by typed pickup adapter")
    _check(
        receipt,
        "lease-journal-bound",
        "pass" if valid_journal and valid_run else "fail",
        str(journal or "missing"),
    )
    _check(
        receipt,
        "commit-outcome-explicit",
        "pass" if valid_status else "fail",
        str(status or "missing"),
    )
    if not (valid_status and valid_journal and valid_run):
        return {
            "receipt_status": "failed",
            "error": "bureau pickup adapter returned an incomplete success result",
            "adapter_output": output,
        }
    return {**output, "receipt_status": "passed"}


def _run_bureau_pickup_status(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    run_id = parameters.get("run_id")
    pickup = _bureau_pickup_module()
    try:
        output = pickup.grabowski_bureau_pickup_status(run_id)
    except ValueError as exc:
        _check(receipt, "run-id-bound", "fail", str(exc))
        raise GripPreflightError(str(exc)) from exc
    except pickup.BureauPickupError as exc:
        _check(receipt, "authoritative-status-read", "fail", exc.code)
        return _bureau_pickup_error_output(
            exc, receipt_status="blocked", blocked_reason="bureau_pickup_status_unavailable"
        )
    coordination = output.get("coordination")
    run_matches = output.get("run_id") == run_id and isinstance(run_id, str)
    coordination_valid = isinstance(coordination, dict) and isinstance(
        coordination.get("status"), str
    )
    lease_visible = coordination_valid and isinstance(coordination.get("lease"), dict)
    _check(
        receipt,
        "run-id-bound",
        "pass" if run_matches else "fail",
        str(output.get("run_id")),
    )
    _check(
        receipt,
        "authoritative-status-read",
        "pass" if coordination_valid else "fail",
        str(coordination.get("status") if isinstance(coordination, dict) else "missing"),
    )
    _check(
        receipt,
        "lease-state-visible",
        "pass" if lease_visible else "fail",
        "present" if lease_visible else "missing",
    )
    _check(receipt, "no-mutation", "pass", "read-only typed adapter")
    if not (run_matches and coordination_valid and lease_visible):
        return {
            "receipt_status": "blocked",
            "decision": "blocked",
            "blocked_reasons": ["bureau_pickup_status_incomplete"],
            "error": "typed Bureau pickup status omitted required authoritative fields",
            "adapter_output": output,
        }
    return {**output, "receipt_status": "passed"}


def _run_bureau_pickup_release(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    run_id = parameters.get("run_id")
    pickup = _bureau_pickup_module()
    try:
        if parameters.get("published_pr") is None:
            output = pickup.grabowski_bureau_pickup_release(run_id)
        else:
            output = pickup.grabowski_bureau_pickup_release(
                run_id, published_pr=parameters["published_pr"],
            )
    except ValueError as exc:
        _check(receipt, "run-id-bound", "fail", str(exc))
        raise GripPreflightError(str(exc)) from exc
    except pickup.BureauPickupError as exc:
        _check(receipt, "terminal-readback-bound", "fail", exc.code)
        return _bureau_pickup_error_output(
            exc,
            receipt_status="failed" if exc.code == "lease-release-incomplete" else "blocked",
            blocked_reason="bureau_pickup_release_rejected",
        )
    status = output.get("status")
    run_matches = output.get("run_id") == run_id and isinstance(run_id, str)
    owner_id = output.get("owner_id")
    resource_keys = output.get("resource_keys")
    release_valid = status in {"released", "already-released"}
    binding_valid = (
        isinstance(owner_id, str)
        and owner_id == f"bureau-run:{run_id}"
        and isinstance(resource_keys, list)
        and resource_keys == sorted(set(resource_keys))
    )
    _check(
        receipt,
        "run-id-bound",
        "pass" if run_matches else "fail",
        str(output.get("run_id")),
    )
    _check(
        receipt,
        "terminal-readback-bound",
        "pass" if release_valid else "fail",
        str(status or "missing"),
    )
    _check(
        receipt,
        "exact-owner-resources",
        "pass" if binding_valid else "fail",
        f"owner={owner_id}; resources={len(resource_keys) if isinstance(resource_keys, list) else 'invalid'}",
    )
    _check(
        receipt,
        "idempotent-release",
        "pass" if release_valid else "fail",
        str(status or "missing"),
    )
    if not (run_matches and release_valid and binding_valid):
        return {
            "receipt_status": "failed",
            "error": "bureau pickup release returned an invalid post-state",
            "adapter_output": output,
        }
    return {**output, "receipt_status": "passed"}


def _run_bureau_pickup_orphan_reconcile(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    request = parameters.get("request")
    if not isinstance(request, dict):
        _check(receipt, "typed-request", "fail", "request must be an object")
        raise GripPreflightError("request must be an object")
    _check(receipt, "typed-request", "pass", "typed orphan reconcile request")
    pickup = _bureau_pickup_module()
    try:
        output = pickup.grabowski_bureau_pickup_orphan_reconcile(request)
    except ValueError as exc:
        _check(receipt, "digest-cas-bound", "fail", str(exc))
        raise GripPreflightError(str(exc)) from exc
    except pickup.BureauPickupError as exc:
        _check(receipt, "digest-cas-bound", "fail", exc.code)
        return _bureau_pickup_error_output(
            exc,
            receipt_status="blocked",
            blocked_reason="bureau_pickup_orphan_reconcile_rejected",
        )

    run_id = request.get("run_id")
    status = output.get("status")
    run_matches = isinstance(run_id, str) and output.get("run_id") == run_id
    terminal = status in {"reconciled", "already-reconciled"}
    unknown = status == "outcome_unknown"
    digest_fields = (
        "expected_registry_binding_sha256",
        "expected_coordination_sha256",
        "expected_lease_sha256",
    )
    digest_bound = unknown or all(
        output.get(field) == request.get(field) for field in digest_fields
    )
    required_readback = output.get("required_readback")
    unknown_valid = (
        unknown
        and output.get("readback_required") is True
        and isinstance(required_readback, list)
        and f"bureau_run:{run_id}" in required_readback
    )
    reconcile_receipt = output.get("receipt")
    preserves = (
        reconcile_receipt.get("preserves")
        if isinstance(reconcile_receipt, dict)
        else None
    )
    preservation_valid = (
        terminal
        and isinstance(reconcile_receipt, dict)
        and reconcile_receipt.get("status") == "reconciled"
        and reconcile_receipt.get("run_id") == run_id
        and isinstance(preserves, list)
        and set(preserves)
        == {"dirty worktree content", "branch identity", "unrelated leases"}
    )
    if status == "reconciled":
        release = output.get("release")
        release_valid = isinstance(release, dict) and release.get("status") in {
            "released",
            "already-released",
        }
    elif status == "already-reconciled":
        release_valid = isinstance(reconcile_receipt, dict) and reconcile_receipt.get(
            "release_status"
        ) in {"released", "already-released"}
    else:
        release_valid = False
    terminal_valid = terminal and release_valid and preservation_valid

    _check(receipt, "run-id-bound", "pass" if run_matches else "fail", str(output.get("run_id")))
    _check(
        receipt,
        "digest-cas-bound",
        "pass" if digest_bound else "fail",
        str(request.get("expected_coordination_sha256") or "missing"),
    )
    _check(
        receipt,
        "terminal-or-readback-explicit",
        "pass" if terminal_valid or unknown_valid else "fail",
        str(status or "missing"),
    )
    _check(
        receipt,
        "terminal-preservation-or-readback",
        "pass" if preservation_valid or unknown_valid else "fail",
        "preserved"
        if preservation_valid
        else "readback-required"
        if unknown_valid
        else "missing",
    )
    if not run_matches or not digest_bound:
        return {
            "receipt_status": "failed",
            "error": "bureau pickup orphan reconcile returned an invalid binding",
            "adapter_output": output,
        }
    if unknown_valid:
        return {
            **output,
            "receipt_status": "blocked",
            "decision": "blocked",
            "blocked_reasons": ["bureau_pickup_orphan_reconcile_readback_required"],
        }
    if not terminal_valid:
        return {
            "receipt_status": "failed",
            "error": "bureau pickup orphan reconcile returned an invalid post-state",
            "adapter_output": output,
        }
    return {**output, "receipt_status": "passed"}


_BROWSER_SEMANTIC_OBSERVE_FIELDS = frozenset(
    {"worker_id", "timeout_seconds", "observation_filter", "include_catalog"}
)
_BROWSER_SEMANTIC_ACT_FIELDS = frozenset(
    {
        "worker_id",
        "snapshot_id",
        "action_kind",
        "element_id",
        "navigation_target",
        "text_value",
        "timeout_seconds",
        "observation_filter",
    }
)


def _browser_semantic_gateway_call(
    parameters: dict[str, Any], *, operation: str
) -> dict[str, Any]:
    allowed = (
        _BROWSER_SEMANTIC_OBSERVE_FIELDS
        if operation == "observe"
        else _BROWSER_SEMANTIC_ACT_FIELDS
    )
    unknown = sorted(set(parameters) - allowed)
    if unknown:
        raise GripPreflightError(
            "unknown browser semantic field(s): " + ", ".join(unknown)
        )
    workers = __import__("grabowski_workers")
    kwargs: dict[str, Any] = {}
    if "timeout_seconds" in parameters:
        kwargs["timeout_seconds"] = parameters["timeout_seconds"]
    if "observation_filter" in parameters:
        kwargs["observation_filter"] = parameters["observation_filter"]
    if operation == "observe" and "include_catalog" in parameters:
        kwargs["include_catalog"] = parameters["include_catalog"]
    if operation == "act":
        if "snapshot_id" in parameters:
            kwargs["snapshot_id"] = parameters["snapshot_id"]
        elif parameters["action_kind"] not in {"set_native_value", "verify_native_value"}:
            raise GripPreflightError("snapshot_id is required for this action")
        kwargs["action_kind"] = parameters["action_kind"]
        if "element_id" in parameters:
            kwargs["element_id"] = parameters["element_id"]
        if "navigation_target" in parameters:
            kwargs["navigation_target"] = parameters["navigation_target"]
        if "text_value" in parameters:
            kwargs["text_value"] = parameters["text_value"]
    output = workers.browser_semantic_gateway(
        parameters["worker_id"], operation, **kwargs
    )
    if not isinstance(output, dict):
        raise GripActionError("canonical browser semantic gateway returned a non-object")
    return output


def _run_browser_semantic_observe(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    try:
        output = _browser_semantic_gateway_call(parameters, operation="observe")
    except (TypeError, ValueError) as exc:
        _check(receipt, "canonical-semantic-gateway", "fail", str(exc))
        raise GripPreflightError(str(exc)) from exc
    except (OSError, PermissionError, RuntimeError) as exc:
        _check(receipt, "canonical-semantic-gateway", "fail", type(exc).__name__)
        raise GripActionError("canonical browser semantic observe failed") from exc
    _check(receipt, "canonical-semantic-gateway", "pass", "operation=observe")
    _check(receipt, "read-only-publication", "pass", "grip=read_only; operation=observe")
    audit = output.get("audit")
    audit_preserved = (
        isinstance(audit, dict)
        and isinstance(audit.get("outcome"), dict)
        and audit["outcome"].get("recorded") is True
    )
    _check(
        receipt,
        "semantic-receipt-preserved",
        "pass" if audit_preserved else "fail",
        str(output.get("result_code") or "missing"),
    )
    _check(
        receipt,
        "no-second-browser-contract",
        "pass",
        "delegates=browser_semantic_gateway",
    )
    return {
        **output,
        "receipt_status": (
            "passed" if output.get("ok") is True and audit_preserved else "failed"
        ),
    }


def _run_browser_semantic_act(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    try:
        output = _browser_semantic_gateway_call(parameters, operation="act")
    except (TypeError, ValueError) as exc:
        _check(receipt, "canonical-semantic-gateway", "fail", str(exc))
        raise GripPreflightError(str(exc)) from exc
    except (OSError, PermissionError, RuntimeError) as exc:
        _check(receipt, "canonical-semantic-gateway", "fail", type(exc).__name__)
        raise GripActionError("canonical browser semantic act failed") from exc
    retry_readback = output.get("retry_readback")
    retry_not_widened = (
        isinstance(retry_readback, dict)
        and retry_readback.get("retry_authorized") is False
    )
    audit = output.get("audit")
    audit_preserved = (
        isinstance(audit, dict)
        and isinstance(audit.get("outcome"), dict)
        and audit["outcome"].get("recorded") is True
    )
    _check(receipt, "canonical-semantic-gateway", "pass", "operation=act")
    _check(receipt, "mutation-envelope", "pass", "grip=mutating; operation=act")
    _check(
        receipt,
        "semantic-outcome-preserved",
        "pass" if output.get("result_code") and audit_preserved else "fail",
        str(output.get("result_code") or "missing"),
    )
    _check(
        receipt,
        "retry-authority-not-widened",
        "pass" if retry_not_widened else "fail",
        "retry_authorized=false" if retry_not_widened else "missing canonical retry prohibition",
    )
    return {
        **output,
        "receipt_status": (
            "passed"
            if output.get("ok") is True and retry_not_widened and audit_preserved
            else "failed"
        ),
    }


def _run_connector_snapshot_bind(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    try:
        output = grabowski_client_snapshot.bind_snapshot(parameters)
    except grabowski_client_snapshot.ClientSnapshotError as exc:
        _check(receipt, "client-declaration-bounded", "fail", str(exc))
        raise GripPreflightError(str(exc)) from exc
    except OSError as exc:
        _check(
            receipt,
            "private-receipt-persisted",
            "fail",
            type(exc).__name__,
        )
        raise GripActionError("client snapshot persistence failed") from exc
    _check(receipt, "client-declaration-bounded", "pass", output["client_declaration_sha256"])
    _check(
        receipt,
        "server-tool-contract-bound",
        "pass" if output["verified"] else "fail",
        output["state"],
    )
    _check(receipt, "release-bound", "pass" if output["verified"] else "fail", output["state"])
    _check(receipt, "private-receipt-persisted", "pass", output["receipt_sha256"])
    if not output["verified"]:
        output["receipt_status"] = "blocked"
        output["decision"] = "blocked"
        output["blocked_reasons"] = ["connector_snapshot_mismatch"]
    return output


def _reposkop_retirement_server_binding(parameters: dict[str, Any]) -> dict[str, Any]:
    allowed = set(REPOSKOP_RETIREMENT_PUBLIC_FIELDS) | {"_server_retirement_binding"}
    unknown = sorted(set(parameters) - allowed)
    if unknown:
        raise GripPreflightError(
            "unknown retirement surface grip field(s): " + ", ".join(unknown)
        )
    binding = parameters.get("_server_retirement_binding")
    if not isinstance(binding, dict) or set(binding) != REPOSKOP_RETIREMENT_SERVER_BINDING_FIELDS:
        raise GripPreflightError("server retirement binding is unavailable or malformed")
    if binding.get("schema_version") != 1:
        raise GripPreflightError("server retirement binding schema is unsupported")
    connector_id = binding.get("connector_id")
    surface_id = binding.get("surface_id")
    expected_surface = REPOSKOP_RETIREMENT_SURFACE_BY_CONNECTOR_ID.get(connector_id)
    if expected_surface is None or surface_id != expected_surface:
        raise GripPreflightError("server retirement surface/principal binding mismatch")
    if binding.get("client_scope_kind") != "connector_capability":
        raise GripPreflightError("server retirement client scope kind is invalid")
    for field in (
        "client_scope_sha256",
        "state_scope_sha256",
        "runtime_binding_sha256",
        "registered_names_sha256",
        "agent_instructions_sha256",
    ):
        if not _is_sha256_hex(binding.get(field)):
            raise GripPreflightError(f"server retirement {field} is invalid")
    if _normalize_40_sha(binding.get("repo_head")) is None:
        raise GripPreflightError("server retirement repo head is invalid")
    release_id = binding.get("release_id")
    if (
        not isinstance(release_id, str)
        or not release_id
        or release_id.strip() != release_id
        or len(release_id.encode("utf-8")) > 512
    ):
        raise GripPreflightError("server retirement release id is invalid")
    return dict(binding)


def _run_reposkop_retirement_surface_observe(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    binding = _reposkop_retirement_server_binding(parameters)
    _check(
        receipt,
        "server-principal-bound",
        "pass",
        f"{binding['connector_id']}:{binding['client_scope_sha256']}",
    )
    _check(receipt, "state-store-bound", "pass", str(binding["state_scope_sha256"]))
    _check(receipt, "runtime-bound", "pass", str(binding["runtime_binding_sha256"]))
    try:
        output = grabowski_client_snapshot.record_platform_retirement_surface_observation(
            request_id=parameters["request_id"],
            surface_id=str(binding["surface_id"]),
            observation_id=parameters["observation_id"],
            query=parameters["query"],
            matched_tool_names=parameters["matched_tool_names"],
            source_reference=parameters["source_reference"],
            server_binding=binding,
        )
    except grabowski_client_snapshot.ClientSnapshotError as exc:
        _check(receipt, "request-contract-bound", "fail", str(exc))
        raise GripPreflightError(str(exc)) from exc
    except OSError as exc:
        _check(
            receipt,
            "private-retirement-evidence-persisted",
            "fail",
            type(exc).__name__,
        )
        raise GripActionError("retirement surface evidence persistence failed") from exc

    state = output.get("state")
    request_matches = output.get("request_id") == parameters["request_id"]
    surface_matches = output.get("surface_id") == binding["surface_id"]
    _check(
        receipt,
        "request-contract-bound",
        "pass" if request_matches and surface_matches else "fail",
        str(output.get("observation_sha256") or "missing"),
    )
    raw_matches = parameters.get("matched_tool_names")
    if not isinstance(raw_matches, list):
        raise GripPreflightError("matched_tool_names must be a list")
    effective_matches = raw_matches
    if output.get("replay_superseded") is True:
        projected_matches = output.get("matched_tool_names")
        if not isinstance(projected_matches, list):
            raise GripActionError(
                "superseded retirement replay lacks projected matched tool names"
            )
        effective_matches = projected_matches
    expected_state = (
        "retirement_surface_blocked"
        if effective_matches
        else "retirement_surface_converged"
    )
    state_matches_query = state == expected_state
    _check(
        receipt,
        "surface-query-complete",
        "pass" if state_matches_query else "fail",
        f"matched={len(effective_matches)} state={state}",
    )
    nonclaims = output.get("does_not_establish")
    generic_not_promoted = (
        isinstance(nonclaims, list)
        and "platform_converged" in nonclaims
        and output.get("generic_platform_publication_unchanged") is True
    )
    _check(
        receipt,
        "generic-publication-not-promoted",
        "pass" if generic_not_promoted else "fail",
        str(output.get("generic_platform_publication_state") or "missing"),
    )
    observation_sha = output.get("observation_sha256")
    persisted = _is_sha256_hex(observation_sha)
    if state == "retirement_surface_converged":
        persisted = persisted and _is_sha256_hex(output.get("resolution_sha256"))
    _check(
        receipt,
        "private-retirement-evidence-persisted",
        "pass" if persisted else "fail",
        str(observation_sha or "missing"),
    )
    if not all((request_matches, surface_matches, state_matches_query, generic_not_promoted, persisted)):
        raise GripActionError("retirement surface observation violated its fail-closed grip contract")
    result = {
        **output,
        "server_binding_sha256": sha256_json(binding),
    }
    if state == "retirement_surface_blocked":
        result["receipt_status"] = "blocked"
        result["decision"] = "blocked"
        result["blocked_reasons"] = ["reposkop_tool_discovery_match_present"]
    return result


def _n8n_provider_parameters(
    parameters: dict[str, Any],
    *,
    apply: bool,
) -> dict[str, Any]:
    allowed = {
        "provider_profile",
        "secret_path",
        "expected_secret_sha256",
    }
    if apply:
        allowed.update({"expected_version_id", "expected_response_sha256"})
    else:
        allowed.add("expected_state")
    unknown = sorted(set(parameters) - allowed)
    if unknown:
        raise GripPreflightError(
            "unknown n8n provider grip field(s): " + ", ".join(unknown)
        )
    profile = parameters.get("provider_profile")
    secret_path = parameters.get("secret_path")
    secret_sha = parameters.get("expected_secret_sha256")
    if not isinstance(profile, str) or not profile:
        raise GripPreflightError("provider_profile must be non-empty text")
    if not isinstance(secret_path, str) or not secret_path.startswith("/"):
        raise GripPreflightError("secret_path must be an absolute path")
    if not isinstance(secret_sha, str) or re.fullmatch(r"[0-9a-f]{64}", secret_sha) is None:
        raise GripPreflightError("expected_secret_sha256 must be a lowercase SHA-256 digest")
    if apply:
        if not isinstance(parameters.get("expected_version_id"), str) or not parameters["expected_version_id"]:
            raise GripPreflightError("expected_version_id must be non-empty text")
        expected_response = parameters.get("expected_response_sha256")
        if not isinstance(expected_response, str) or re.fullmatch(r"[0-9a-f]{64}", expected_response) is None:
            raise GripPreflightError("expected_response_sha256 must be a lowercase SHA-256 digest")
    elif parameters.get("expected_state") not in {"isolated", "final"}:
        raise GripPreflightError("expected_state must be isolated or final")
    return dict(parameters)


def _run_n8n_workflow_edge_verify(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
    provider_dispatcher: N8nProviderDispatcher | None = None,
) -> dict[str, Any]:
    del spec, runner
    request = _n8n_provider_parameters(parameters, apply=False)
    if provider_dispatcher is None:
        _check(receipt, "provider-readback", "fail", "dispatcher-unavailable")
        raise GripActionError("n8n provider dispatcher is unavailable")
    _check(receipt, "provider-profile-bound", "pass", request["provider_profile"])
    _check(receipt, "secret-hash-bound", "pass", request["expected_secret_sha256"])
    try:
        output = provider_dispatcher("verify", request)
    except (OSError, PermissionError, RuntimeError, TypeError, ValueError) as exc:
        _check(receipt, "provider-readback", "fail", type(exc).__name__)
        raise GripActionError("n8n provider verify failed") from exc
    if not isinstance(output, dict) or output.get("ok") is not True:
        _check(receipt, "provider-readback", "fail", "invalid-output")
        raise GripActionError("n8n provider verify returned invalid output")
    observed = output.get("observed")
    state_valid = isinstance(observed, dict) and observed.get("state") == request["expected_state"]
    no_mutation = output.get("providerMutationPerformed") is False
    _check(receipt, "provider-readback", "pass", str(observed.get("responseSha256")) if isinstance(observed, dict) else "missing")
    _check(receipt, "semantic-state-bound", "pass" if state_valid else "fail", request["expected_state"])
    _check(receipt, "no-provider-mutation", "pass" if no_mutation else "fail", "read-only")
    if not state_valid or not no_mutation:
        return {
            "receipt_status": "failed",
            "error": "n8n provider verify violated its published contract",
        }
    return output


def _run_n8n_workflow_edge_apply(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
    provider_dispatcher: N8nProviderDispatcher | None = None,
) -> dict[str, Any]:
    del spec, runner
    request = _n8n_provider_parameters(parameters, apply=True)
    if provider_dispatcher is None:
        _check(receipt, "single-edge-only", "fail", "dispatcher-unavailable")
        raise GripActionError("n8n provider dispatcher is unavailable")
    _check(receipt, "provider-profile-bound", "pass", request["provider_profile"])
    _check(receipt, "secret-hash-bound", "pass", request["expected_secret_sha256"])
    _check(
        receipt,
        "revision-precondition-bound",
        "pass",
        f"version={request['expected_version_id']} response={request['expected_response_sha256']}",
    )
    try:
        output = provider_dispatcher("apply", request)
    except (OSError, PermissionError, RuntimeError, TypeError, ValueError) as exc:
        _check(receipt, "single-edge-only", "fail", type(exc).__name__)
        raise GripActionError("n8n provider apply failed; provider readback is required before retry") from exc
    if not isinstance(output, dict) or output.get("ok") is not True:
        _check(receipt, "single-edge-only", "fail", "invalid-output")
        raise GripActionError("n8n provider apply returned invalid output")
    effect = output.get("effect")
    pre = output.get("pre")
    prewrite = output.get("preWrite")
    post = output.get("post")
    concurrency_contract = output.get("concurrencyContract")
    concurrency_valid = concurrency_contract == "exact-preconditions-revalidated-before-put-no-atomic-provider-cas"
    effect_valid = isinstance(effect, dict) and effect.get("kind") == "n8n-workflow-single-edge-add"
    pre_valid = isinstance(pre, dict) and pre.get("state") == "isolated" and pre.get("versionId") == request["expected_version_id"] and pre.get("responseSha256") == request["expected_response_sha256"]
    prewrite_valid = isinstance(prewrite, dict) and prewrite.get("state") == "isolated" and prewrite.get("versionId") == request["expected_version_id"] and prewrite.get("responseSha256") == request["expected_response_sha256"]
    post_valid = isinstance(post, dict) and post.get("state") == "final" and post.get("versionId") != request["expected_version_id"]
    mutation_valid = output.get("providerMutationPerformed") is True
    _check(receipt, "provider-prewrite-revalidated", "pass" if prewrite_valid else "fail", str(prewrite.get("responseSha256")) if isinstance(prewrite, dict) else "missing")
    _check(receipt, "provider-concurrency-contract-explicit", "pass" if concurrency_valid else "fail", str(concurrency_contract or "missing"))
    _check(receipt, "single-edge-only", "pass" if effect_valid else "fail", "exact-single-edge")
    _check(receipt, "provider-post-readback", "pass" if post_valid else "fail", str(post.get("responseSha256")) if isinstance(post, dict) else "missing")
    _check(receipt, "receipt-bound-effect", "pass" if mutation_valid and pre_valid and prewrite_valid and post_valid and concurrency_valid else "fail", "pre/prewrite/post/concurrency-bound")
    if not effect_valid or not pre_valid or not prewrite_valid or not post_valid or not mutation_valid or not concurrency_valid:
        return {
            "receipt_status": "failed",
            "error": "n8n provider apply violated its published contract",
        }
    return output


def _secret_pty_parameters(parameters: dict[str, Any]) -> dict[str, Any]:
    allowed = {"source_path", "expected_source_sha256"}
    unknown = sorted(set(parameters) - allowed)
    if unknown:
        raise GripPreflightError(
            "unknown secret PTY grip field(s): " + ", ".join(unknown)
        )
    source_path = parameters.get("source_path")
    source_sha = parameters.get("expected_source_sha256")
    if not isinstance(source_path, str) or not source_path.startswith("/"):
        raise GripPreflightError("source_path must be an absolute path")
    if (
        not isinstance(source_sha, str)
        or re.fullmatch(r"[0-9a-f]{64}", source_sha) is None
    ):
        raise GripPreflightError(
            "expected_source_sha256 must be a lowercase SHA-256 digest"
        )
    return {
        "source_path": source_path,
        "expected_source_sha256": source_sha,
    }


def _run_secret_pty_getpass_probe(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
    secret_pty_dispatcher: SecretPtyDispatcher | None = None,
) -> dict[str, Any]:
    del spec, runner
    request = _secret_pty_parameters(parameters)
    if secret_pty_dispatcher is None:
        _check(receipt, "broker-contract-bound", "fail", "dispatcher-unavailable")
        raise GripActionError("secret PTY dispatcher is unavailable")
    _check(
        receipt,
        "secret-hash-bound",
        "pass",
        request["expected_source_sha256"],
    )
    try:
        output = secret_pty_dispatcher(request)
    except (OSError, PermissionError, RuntimeError, TypeError, ValueError) as exc:
        _check(receipt, "broker-contract-bound", "fail", type(exc).__name__)
        raise GripActionError(
            "secret PTY probe failed; rootbroker audit and host lease readback are required before retry"
        ) from exc
    if not isinstance(output, dict):
        _check(receipt, "broker-contract-bound", "fail", "invalid-output")
        raise GripActionError("secret PTY dispatcher returned invalid output")

    broker = output.get("broker")
    broker_ok = (
        isinstance(broker, dict)
        and broker.get("mode") == "secret-pty"
        and broker.get("outcome") == "COMPLETED"
        and broker.get("returncode") == 0
        and broker.get("timed_out") is False
        and broker.get("retry_safe") is False
        and broker.get("readback_required") is False
        and broker.get("prompt_count") == broker.get("expected_prompt_count") == 2
        and broker.get("failure_reason_present") is False
        and output.get("broker_client_returncode") == 0
        and output.get("broker_client_timed_out") is False
    )
    lease_bound = output.get("lease_bound") is True
    redacted = output.get("secret_output_redacted") is True
    temporary_clean = output.get("temporary_authority_cleaned") is True
    lease_released = output.get("host_lease_released") is True
    retry_locked = (
        output.get("retry_safe") is False
        and isinstance(broker, dict)
        and broker.get("retry_safe") is False
    )
    contract_sha = output.get("action_contract_sha256")

    _check(receipt, "broker-contract-bound",
           "pass" if isinstance(contract_sha, str) and len(contract_sha) == 64 else "fail",
           str(contract_sha or "missing"))
    _check(receipt, "exclusive-host-lease-bound",
           "pass" if lease_bound else "fail",
           str(output.get("lease_binding_sha256") or "missing"))
    _check(receipt, "double-getpass-complete",
           "pass" if broker_ok else "fail",
           f"prompts={broker.get('prompt_count')}/{broker.get('expected_prompt_count')}" if isinstance(broker, dict) else "missing")
    _check(receipt, "secret-output-redacted",
           "pass" if redacted else "fail",
           f"redaction_count={output.get('redaction_count')}")
    _check(receipt, "temporary-authority-cleaned",
           "pass" if temporary_clean else "fail",
           str(output.get("temporary_artifact_count") or 0))
    _check(receipt, "host-lease-released",
           "pass" if lease_released else "fail",
           str(output.get("lease_owner_id") or "missing"))
    _check(receipt, "retry-locked",
           "pass" if retry_locked else "fail",
           "retry_safe=false" if retry_locked else "retry contract violated")
    if not all((
        broker_ok,
        lease_bound,
        redacted,
        temporary_clean,
        lease_released,
        retry_locked,
    )):
        return {
            "receipt_status": "failed",
            "error": "secret PTY probe violated its fail-closed completion or cleanup contract",
            "retry_safe": False,
            "secret_output_redacted": redacted,
            "temporary_authority_cleaned": temporary_clean,
            "host_lease_released": lease_released,
        }
    return output


def _run_grip_result_readback(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    if set(parameters) != {"receipt_sha256"}:
        raise GripPreflightError(
            "grip-result-readback accepts exactly receipt_sha256"
        )
    receipt_sha256 = parameters.get("receipt_sha256")
    if (
        not isinstance(receipt_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", receipt_sha256) is None
    ):
        raise GripPreflightError(
            "receipt_sha256 must be a lowercase SHA-256 digest"
        )
    try:
        result = read_grip_result_readback(receipt_sha256)
    except GripPreflightError:
        raise
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise GripPreflightError(
            "durable grip result readback failed integrity validation: "
            + type(exc).__name__
        ) from exc
    _check(receipt, "receipt-sha-bound", "pass", receipt_sha256)
    _check(
        receipt,
        "durable-result-integrity",
        "pass",
        str(result["readback_sha256"]),
    )
    _check(
        receipt,
        "no-retry-authority",
        "pass",
        "readback-only; original grip is not executed",
    )
    return result

def _run_transport_roundtrip(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
    target_dispatcher: TransportTargetDispatcher | None = None,
) -> dict[str, Any]:
    del spec, runner
    allowed = {
        "action",
        "challenge_receipt_sha256",
        "target_tool_name",
        "target_arguments",
        "_server_transport_client_scope",
        "_server_transport_runtime_binding",
    }
    unknown = sorted(set(parameters) - allowed)
    if unknown:
        raise GripPreflightError(
            "unknown transport roundtrip field(s): " + ", ".join(unknown)
        )
    action = parameters.get("action")
    client_scope = parameters.get("_server_transport_client_scope")
    runtime_binding = parameters.get("_server_transport_runtime_binding")
    if action not in {"begin", "ack", "execute"}:
        raise GripPreflightError("action must be begin, ack or execute")
    try:
        scope = grabowski_transport_roundtrip.validate_client_scope(client_scope)
        binding = grabowski_transport_roundtrip.validate_runtime_binding(
            runtime_binding
        )
        if action == "begin":
            if parameters.get("challenge_receipt_sha256") is not None:
                raise GripPreflightError(
                    "action=begin must not include challenge_receipt_sha256"
                )
            target_tool_name = parameters.get("target_tool_name")
            target_arguments = parameters.get("target_arguments")
            if not isinstance(target_tool_name, str):
                raise GripPreflightError(
                    "action=begin requires target_tool_name as text"
                )
            if not isinstance(target_arguments, dict):
                raise GripPreflightError(
                    "action=begin requires target_arguments as an object"
                )
            output = grabowski_transport_roundtrip.begin(
                client_scope=scope,
                runtime_binding=binding,
                mutation_intent={
                    "tool_name": target_tool_name,
                    "arguments_sha256": grabowski_transport_roundtrip.canonical_arguments_sha256(
                        target_arguments
                    ),
                },
            )
        elif action == "ack":
            if "target_tool_name" in parameters or "target_arguments" in parameters:
                raise GripPreflightError(
                    "action=ack must not include target_tool_name or target_arguments"
                )
            challenge_receipt_sha256 = parameters.get(
                "challenge_receipt_sha256"
            )
            if not isinstance(challenge_receipt_sha256, str):
                raise GripPreflightError(
                    "action=ack requires challenge_receipt_sha256"
                )
            output = grabowski_transport_roundtrip.acknowledge(
                client_scope=scope,
                challenge_receipt_sha256=challenge_receipt_sha256,
                runtime_binding=binding,
            )
        else:
            challenge_receipt_sha256 = parameters.get(
                "challenge_receipt_sha256"
            )
            target_tool_name = parameters.get("target_tool_name")
            target_arguments = parameters.get("target_arguments")
            if not isinstance(challenge_receipt_sha256, str):
                raise GripPreflightError(
                    "action=execute requires challenge_receipt_sha256"
                )
            if not isinstance(target_tool_name, str):
                raise GripPreflightError(
                    "action=execute requires target_tool_name as text"
                )
            if not isinstance(target_arguments, dict):
                raise GripPreflightError(
                    "action=execute requires target_arguments as an object"
                )
            if (
                target_tool_name == "grip_run"
                and target_arguments.get("name") == "transport-roundtrip"
            ):
                raise GripPreflightError(
                    "atomic transport execution cannot recursively target itself"
                )
            if target_dispatcher is None:
                raise GripPreflightError(
                    "action=execute is available only through the registered MCP adapter"
                )
            arguments_sha256 = (
                grabowski_transport_roundtrip.canonical_arguments_sha256(
                    target_arguments
                )
            )
            reservation = grabowski_transport_roundtrip.reserve_execution(
                client_scope=scope,
                challenge_receipt_sha256=challenge_receipt_sha256,
                runtime_binding=binding,
                tool_name=target_tool_name,
                arguments_sha256=arguments_sha256,
            )
            try:
                dispatched = target_dispatcher(
                    target_tool_name, target_arguments, challenge_receipt_sha256
                )
            except Exception as exc:
                revoked = grabowski_transport_roundtrip.revoke_execution_reservation(
                    client_scope=scope,
                    challenge_receipt_sha256=challenge_receipt_sha256,
                    runtime_binding=binding,
                )
                detail = (
                    "target dispatch failed before transport consumption"
                    if revoked
                    else "target dispatch failed after or during transport consumption"
                )
                raise GripActionError(
                    f"{detail}: {type(exc).__name__}: {exc}"
                ) from exc
            execution = dispatched.get("execution")
            if not isinstance(execution, dict):
                grabowski_transport_roundtrip.revoke_execution_reservation(
                    client_scope=scope,
                    challenge_receipt_sha256=challenge_receipt_sha256,
                    runtime_binding=binding,
                )
                raise GripActionError(
                    "atomic target dispatcher returned no execution evidence"
                )
            consumed = execution.get("consumption_receipt_sha256")
            target_error = dispatched.get("target_error")
            if consumed is None:
                grabowski_transport_roundtrip.revoke_execution_reservation(
                    client_scope=scope,
                    challenge_receipt_sha256=challenge_receipt_sha256,
                    runtime_binding=binding,
                )
                raise GripActionError(
                    "target returned without consuming the reserved transport capability"
                )
            output = {
                **reservation,
                "state": "executed" if target_error is None else "target_failed",
                "atomic_execution_ready": False,
                "mutation_gate_open": False,
                "verification_receipt_sha256": execution.get(
                    "verification_receipt_sha256"
                ),
                "consumption_receipt_sha256": consumed,
                "target_result": dispatched.get("target_result"),
                "target_error": target_error,
                "application_result_observed": target_error is None,
                "receipt_status": "passed" if target_error is None else "failed",
                "does_not_establish": [
                    "authenticated client identity",
                    "absence of response loss after target execution",
                    "retry authority after an ambiguous target result",
                ],
            }
    except grabowski_transport_roundtrip.TransportRoundtripError as exc:
        _check(receipt, "response-roundtrip", "fail", str(exc))
        raise GripPreflightError(str(exc)) from exc
    except OSError as exc:
        _check(
            receipt,
            "response-roundtrip",
            "fail",
            f"state-operation-error:{type(exc).__name__}",
        )
        raise GripActionError("transport roundtrip state operation failed") from exc
    _check(
        receipt,
        "client-scope-bound",
        "pass",
        f"{output['client_scope_kind']}:{output['client_scope_sha256']}",
    )
    _check(
        receipt,
        "runtime-contract-bound",
        "pass",
        output["runtime_binding_sha256"],
    )
    response_pass = bool(
        output.get("mutation_gate_open")
        or output.get("atomic_execution_ready")
        or output.get("consumption_receipt_sha256")
    )
    _check(
        receipt,
        "response-roundtrip",
        "pass" if response_pass else "skip",
        output["state"],
    )
    _check(
        receipt,
        "exact-target-bound",
        "pass" if output.get("mutation_intent_bound") else "fail",
        f"{output.get('target_tool_name')}:{output.get('target_arguments_sha256')}",
    )
    receipt_hash = (
        output.get("consumption_receipt_sha256")
        or output.get("verification_receipt_sha256")
        or output.get("challenge_receipt_sha256")
    )
    _check(
        receipt,
        "private-receipt-persisted",
        "pass",
        str(receipt_hash),
    )
    return output

def _run_convergence_assess(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    try:
        output = grabowski_convergence.assess(parameters, runner)
    except grabowski_convergence.ConvergenceInputError as exc:
        _check(receipt, "protocol-identity-bound", "fail", str(exc))
        raise GripPreflightError(str(exc)) from exc
    except grabowski_convergence.ConvergenceExecutionError as exc:
        _check(receipt, "deterministic-assessment", "fail", str(exc))
        raise GripActionError(str(exc)) from exc
    _check(receipt, "protocol-identity-bound", "pass", output["protocol_head"])
    _check(receipt, "request-hash-bound", "pass", output["request_sha256"])
    assessment = output["assessment"]
    _check(
        receipt,
        "deterministic-assessment",
        "pass",
        f"assessment_id={assessment['assessment_id']}; status={assessment['status']}",
    )
    closure_allowed = output["closure_allowed"] is True
    _check(
        receipt,
        "terminal-closure-gate",
        "pass" if closure_allowed else "fail",
        assessment["status"],
    )
    return {**output, "receipt_status": "passed" if closure_allowed else "blocked"}


_GATE_EVIDENCE_CATEGORIES = (
    "leases",
    "dirty_state",
    "running_work",
    "receipt",
    "acceptance",
    "post_state_readback",
)
_GATE_EVIDENCE_STATES = frozenset({"satisfied", "missing", "not_required", "unknown"})
_CONVERGENCE_RECORD_KEYS = frozenset({
    "record_id",
    "observed_state",
    "failure_evidence",
    "expected_evidence",
    "blocking_evidence",
    "superseding_evidence",
    "resolution_evidence",
})
_CONVERGENCE_SIGNAL_FIELDS = (
    ("failure_evidence", "defect"),
    ("expected_evidence", "expected"),
    ("blocking_evidence", "blocked"),
    ("superseding_evidence", "superseded"),
    ("resolution_evidence", "resolved"),
)


def _bounded_contract_text(value: Any, *, field: str, maximum: int = 512) -> str:
    if not isinstance(value, str):
        raise GripPreflightError(f"{field} must be a string")
    normalized = value.strip()
    if not normalized or len(normalized) > maximum or "\x00" in normalized:
        raise GripPreflightError(f"{field} must be non-empty and at most {maximum} characters")
    return normalized


def _strict_contract_object(
    value: Any,
    *,
    field: str,
    required: frozenset[str],
    optional: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise GripPreflightError(f"{field} must be an object")
    keys = set(value)
    missing = sorted(required - keys)
    extra = sorted(keys - required - optional)
    if missing or extra:
        raise GripPreflightError(f"{field} has invalid keys: missing={missing}; extra={extra}")
    return dict(value)


def _gate_identity_object(parameters: dict[str, Any], field: str) -> dict[str, Any]:
    value = parameters[field]
    if not isinstance(value, dict) or not value or len(value) > 16:
        raise GripPreflightError(f"{field} must be a non-empty object with at most 16 fields")
    normalized: dict[str, Any] = {}
    for key, item in sorted(value.items()):
        normalized_key = _bounded_contract_text(key, field=f"{field} key", maximum=64)
        if isinstance(item, str):
            normalized[normalized_key] = _bounded_contract_text(
                item, field=f"{field}.{key}", maximum=512
            )
        elif isinstance(item, bool):
            normalized[normalized_key] = item
        elif isinstance(item, int):
            if not -(2**63) <= item < 2**63:
                raise GripPreflightError(f"{field}.{key} integer is outside the signed 64-bit range")
            normalized[normalized_key] = item
        else:
            raise GripPreflightError(
                f"{field}.{key} must be a string, integer, or boolean scalar"
            )
    return normalized


def _run_gate_evidence_preflight(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    gate_owner = _bounded_contract_text(parameters["gate_owner"], field="gate_owner", maximum=256)
    policy_boundary = _bounded_contract_text(parameters["policy_boundary"], field="policy_boundary")
    target = _gate_identity_object(parameters, "target")
    scope = _gate_identity_object(parameters, "scope")
    expected_identity = _gate_identity_object(parameters, "expected_identity")
    evidence = _strict_contract_object(
        parameters["evidence"],
        field="evidence",
        required=frozenset(_GATE_EVIDENCE_CATEGORIES),
    )
    normalized_evidence: list[dict[str, str]] = []
    missing: list[str] = []
    for category in _GATE_EVIDENCE_CATEGORIES:
        item = _strict_contract_object(
            evidence[category],
            field=f"evidence.{category}",
            required=frozenset({"status", "reference"}),
        )
        status = _bounded_contract_text(item["status"], field=f"evidence.{category}.status", maximum=32)
        if status not in _GATE_EVIDENCE_STATES:
            raise GripPreflightError(f"evidence.{category}.status is invalid")
        reference = _bounded_contract_text(
            item["reference"], field=f"evidence.{category}.reference", maximum=1024
        )
        normalized_evidence.append({
            "category": category,
            "status": status,
            "reference_sha256": hashlib.sha256(reference.encode("utf-8")).hexdigest(),
        })
        if status in {"missing", "unknown"}:
            missing.append(category)

    attempt = _strict_contract_object(
        parameters["attempt"],
        field="attempt",
        required=frozenset({"prior_attempt", "evidence_changed", "change_reference"}),
    )
    prior_attempt = attempt["prior_attempt"]
    evidence_changed = attempt["evidence_changed"]
    if not isinstance(prior_attempt, bool) or not isinstance(evidence_changed, bool):
        raise GripPreflightError("attempt prior_attempt and evidence_changed must be booleans")
    if evidence_changed and not prior_attempt:
        raise GripPreflightError(
            "attempt.evidence_changed must be false when prior_attempt is false"
        )
    change_reference = attempt["change_reference"]
    if evidence_changed:
        change_reference = _bounded_contract_text(
            change_reference, field="attempt.change_reference", maximum=1024
        )
        change_reference_sha256: str | None = hashlib.sha256(change_reference.encode("utf-8")).hexdigest()
    else:
        if change_reference is not None and change_reference != "":
            raise GripPreflightError("attempt.change_reference must be empty when evidence_changed is false")
        change_reference_sha256 = None
    unchanged_retry = prior_attempt and not evidence_changed
    ready = not missing and not unchanged_retry

    _check(receipt, "typed-gate-input", "pass", sha256_json({
        "gate_owner": gate_owner,
        "policy_boundary": policy_boundary,
        "target": target,
        "scope": scope,
        "expected_identity": expected_identity,
    }))
    _check(
        receipt,
        "required-evidence-visible",
        "pass" if not missing else "fail",
        "complete" if not missing else ",".join(missing),
    )
    _check(
        receipt,
        "changed-retry-bound",
        "pass" if not unchanged_retry else "fail",
        "first_attempt_or_evidence_changed" if not unchanged_retry else "unchanged_retry_rejected",
    )
    _check(receipt, "no-policy-authority", "pass", "evidence_preparation_only")

    blocked_reasons = [f"missing_evidence:{item}" for item in missing]
    if unchanged_retry:
        blocked_reasons.append("unchanged_retry_rejected")
    return {
        "schema_version": 1,
        "authority": "evidence_preparation_only",
        "decision": "evidence_prepared" if ready else "blocked",
        "ready_for_gate_evaluation": ready,
        "gate_owner": gate_owner,
        "policy_boundary": policy_boundary,
        "target_sha256": sha256_json(target),
        "scope_sha256": sha256_json(scope),
        "expected_identity_sha256": sha256_json(expected_identity),
        "evidence": normalized_evidence,
        "missing_evidence": missing,
        "attempt": {
            "prior_attempt": prior_attempt,
            "evidence_changed": evidence_changed,
            "change_reference_sha256": change_reference_sha256,
        },
        "blocked_reasons": blocked_reasons,
        "preparation_steps": [
            "run the narrow read-only preflight for each missing or unknown evidence category",
            "collect only named evidence references and bind them to the same target identity",
            "re-read leases, dirty state and running work immediately before any effect",
            "define a post-state readback bound to the same target identity",
        ],
        "retry_policy": "no unchanged retry; retry only after a named evidence or target-state change",
        "does_not_establish": [
            "execution_authority",
            "policy_bypass",
            "safe_mutation_retry",
            "root_cause",
            "gate_pass",
        ],
        "receipt_status": "passed" if ready else "blocked",
    }


def _optional_evidence_reference(value: Any, *, field: str) -> str | None:
    if value is None:
        return None
    return _bounded_contract_text(value, field=field, maximum=1024)


def _classify_convergence_signals(signals: set[str]) -> tuple[str, str]:
    if not signals:
        return "unknown", "no decisive evidence reference was supplied"
    if "resolved" in signals:
        if "superseded" in signals:
            return "conflicted", "both resolved and superseded terminal evidence are present"
        return "resolved", "resolution evidence closes earlier nonterminal signals"
    if "superseded" in signals:
        if "expected" in signals:
            return "conflicted", "expected and superseded evidence express different meanings"
        return "superseded", "a replacing issue, pull request or receipt is evidenced"
    if "expected" in signals and "blocked" in signals:
        return "conflicted", "expected-red and policy-block evidence are both present"
    if "expected" in signals:
        return "expected", "expected-red evidence explains any accompanying failure signal"
    if "blocked" in signals:
        return "blocked", "policy or environmental gate evidence explains any accompanying failure signal"
    return "defect", "failure evidence remains without a stronger explanatory or terminal signal"


def _run_convergence_state_classify(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    records = parameters["records"]
    if not isinstance(records, list) or len(records) > 100:
        raise GripPreflightError("records must contain between 0 and 100 objects")
    seen: set[str] = set()
    classified: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    for index, raw in enumerate(records):
        record = _strict_contract_object(
            raw,
            field=f"records[{index}]",
            required=_CONVERGENCE_RECORD_KEYS,
        )
        record_id = _bounded_contract_text(record["record_id"], field=f"records[{index}].record_id", maximum=256)
        if record_id in seen:
            raise GripPreflightError(f"duplicate record_id: {record_id}")
        seen.add(record_id)
        observed_state = _bounded_contract_text(
            record["observed_state"], field=f"records[{index}].observed_state", maximum=128
        )
        signals: set[str] = set()
        evidence_digests: dict[str, str] = {}
        for field, signal in _CONVERGENCE_SIGNAL_FIELDS:
            reference = _optional_evidence_reference(record[field], field=f"records[{index}].{field}")
            if reference is not None:
                signals.add(signal)
                evidence_digests[field] = hashlib.sha256(reference.encode("utf-8")).hexdigest()
        classification, reason = _classify_convergence_signals(signals)
        counts[classification] += 1
        classified.append({
            "record_id": record_id,
            "observed_state": observed_state,
            "classification": classification,
            "reason": reason,
            "signals": sorted(signals),
            "evidence_sha256s": dict(sorted(evidence_digests.items())),
            "requires_decision": classification in {"unknown", "conflicted", "defect", "blocked"},
        })

    conflicted = counts["conflicted"]
    _check(receipt, "bounded-records", "pass", f"count={len(classified)}")
    _check(receipt, "evidence-only-classification", "pass", sha256_json(classified))
    _check(
        receipt,
        "contradictions-visible",
        "pass",
        f"conflicted={conflicted}",
    )
    _check(receipt, "no-history-mutation", "pass", "read_only_projection")
    return {
        "schema_version": 1,
        "authority": "read_only_evidence_projection",
        "records": classified,
        "counts": {key: counts.get(key, 0) for key in (
            "defect", "expected", "blocked", "superseded", "resolved", "unknown", "conflicted"
        )},
        "decision_required_count": sum(
            1 for item in classified if item["requires_decision"]
        ),
        "does_not_establish": [
            "task_completion",
            "history_rewrite",
            "automatic_closeout",
            "root_cause",
            "priority_change",
        ],
        "receipt_status": "passed",
    }


def _run_runtime_deploy_check(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    adapter = _runtime_deploy_adapter(parameters)
    expected_head = _runtime_deploy_expected_head(parameters)
    source_repository, source_lease_owner_id = _runtime_deploy_source_parameters(parameters)
    _check(receipt, "registered-adapter", "pass", adapter)
    _check(receipt, "expected-head-bound", "pass", expected_head)
    try:
        if adapter == RUNTIME_DEPLOY_ADAPTER_GRABOWSKI_SELF:
            preflight = (
                _runtime_deploy_self_preflight(expected_head)
                if source_repository is None
                else _runtime_deploy_self_preflight(
                    expected_head,
                    source_repository,
                    source_lease_owner_id,
                )
            )
        else:  # pragma: no cover - guarded by the adapter registry
            raise GripPreflightError(f"no runtime deploy preflight implementation for adapter: {adapter}")
    except (GripPreflightError, OSError, RuntimeError, ValueError) as exc:
        _check(receipt, "deploy-preflight-readonly", "fail", str(exc))
        return {
            "adapter": adapter,
            "expected_head": expected_head,
            "source_repository": source_repository,
            "source_lease_owner_id": source_lease_owner_id,
            "ready": False,
            "receipt_status": "blocked",
            "blocking_reasons": [str(exc)],
            "mutation_attempted": False,
            "non_claims": [
                "does not schedule or execute a deployment",
                "does not establish CI, review or production correctness",
            ],
        }
    _check(receipt, "deploy-preflight-readonly", "pass", "registered adapter preflight passed without mutation")
    return {
        **preflight,
        "receipt_status": "passed",
        "blocking_reasons": [],
        "mutation_attempted": False,
        "non_claims": [
            "does not schedule or execute a deployment",
            "does not establish CI, review or production correctness",
        ],
    }


def _short_branch_name(parameters: dict[str, Any], name: str) -> str:
    branch = _string_parameter(parameters, name)
    if branch.startswith("refs/"):
        raise GripPreflightError(f"{name} parameter must be a short branch name, not a ref")
    if ":" in branch or branch.startswith("-"):
        raise GripPreflightError(f"{name} parameter must be a safe short branch name")
    return branch



def _run_work_acquire(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    try:
        work_acquire = __import__("grabowski_work_acquire")
        output = work_acquire.grabowski_work_acquire(**parameters)
    except (TypeError, ValueError) as exc:
        _check(receipt, "work_acquire_preflight", "fail", str(exc))
        raise GripPreflightError(str(exc)) from exc
    except (OSError, RuntimeError) as exc:
        _check(receipt, "work_acquire_action", "fail", str(exc))
        raise GripActionError(str(exc)) from exc

    state = str(output.get("state") or "unknown")
    decision = str(output.get("decision") or "unknown")
    ready = state == "ready" and decision in {
        "EXECUTE",
        "AUTO_PREPARE_AND_EXECUTE",
        "ISOLATE_AND_EXECUTE",
    }
    _check(receipt, "source_and_controller_bound", "pass" if isinstance(output.get("inputs"), dict) else "fail", state)
    _check(receipt, "lease_and_worktree_bound", "pass" if ready and output.get("lease_receipt") and output.get("worktree_receipt") else ("skip" if not ready else "fail"), state)
    _check(receipt, "decision_explicit", "pass" if decision != "unknown" else "fail", decision)
    _check(receipt, "single_writer_authority_visible", "pass" if ready and isinstance(output.get("authority"), dict) else ("skip" if not ready else "fail"), state)
    _check(receipt, "durable_lane_receipt", "pass" if output.get("durable_receipt_path") else "fail", str(output.get("durable_receipt_path") or "missing"))
    return {**output, "receipt_status": "passed" if ready else "blocked"}


def _run_worktree_ensure(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec
    import grabowski_friction
    import grabowski_resources

    try:
        output = grabowski_worktree_ensure.ensure_worktree(
            parameters,
            runner,
            grabowski_resources.inspect_resource,
            record_friction=grabowski_friction.record_friction_event,
            resolve_friction=grabowski_friction.resolve_friction,
        )
    except grabowski_worktree_ensure.WorktreeEnsurePreflight as exc:
        _check(receipt, "worktree_ensure_preflight", "fail", str(exc))
        raise GripPreflightError(str(exc)) from exc
    except grabowski_worktree_ensure.WorktreeEnsureAction as exc:
        _check(receipt, "worktree_ensure_action", "fail", str(exc))
        raise GripActionError(str(exc)) from exc

    result_state = str(output.get("result_state") or "UNKNOWN")
    _check(
        receipt,
        "worktree_ensure_result",
        "pass" if result_state in {"CREATED", "ALREADY_CORRECT"} else "fail",
        result_state,
    )
    _check(
        receipt,
        "durable_receipt",
        "pass" if output.get("durable_receipt_sha256") else "fail",
        str(output.get("durable_receipt_path") or "missing"),
    )
    return output

def _lookup_default_branch(
    repo: Path,
    github_runner: GithubRunner,
) -> dict[str, Any]:
    result = github_runner(repo, ["repo", "view", "--json", "defaultBranchRef"])
    if int(result.get("returncode", 1)) != 0:
        return {
            "status": "unavailable",
            "reason": _truncate_reason(
                result.get("stderr")
                or result.get("stdout")
                or "default branch lookup unavailable"
            ),
        }
    raw = str(result.get("stdout", "")).strip()
    try:
        parsed = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        return {
            "status": "unavailable",
            "reason": "default branch lookup returned invalid JSON",
        }
    default_ref = parsed.get("defaultBranchRef") if isinstance(parsed, dict) else None
    name = default_ref.get("name") if isinstance(default_ref, dict) else None
    if not isinstance(name, str) or not name:
        return {
            "status": "unavailable",
            "reason": "default branch lookup returned no branch name",
        }
    return {"status": "available", "name": name}


def _lookup_merged_pr_for_checkout(
    repo: Path,
    *,
    branch: str,
    head: str,
    default_branch: str,
    github_runner: GithubRunner,
) -> dict[str, Any]:
    result = github_runner(
        repo,
        [
            "pr",
            "list",
            "--head",
            branch,
            "--state",
            "merged",
            "--limit",
            "20",
            "--json",
            "number,url,state,baseRefName,headRefName,headRefOid,mergedAt",
        ],
    )
    if int(result.get("returncode", 1)) != 0:
        return {
            "status": "unavailable",
            "reason": _truncate_reason(
                result.get("stderr") or result.get("stdout") or "merged PR lookup unavailable"
            ),
        }
    raw = str(result.get("stdout", "")).strip()
    try:
        parsed = json.loads(raw) if raw else []
    except json.JSONDecodeError:
        return {"status": "unavailable", "reason": "merged PR lookup returned invalid JSON"}
    if not isinstance(parsed, list):
        return {"status": "unavailable", "reason": "merged PR lookup returned non-list JSON"}
    exact = [
        item
        for item in parsed
        if isinstance(item, dict)
        and item.get("state") == "MERGED"
        and item.get("headRefName") == branch
        and item.get("headRefOid") == head
        and item.get("baseRefName") == default_branch
        and isinstance(item.get("number"), int)
        and isinstance(item.get("url"), str)
        and isinstance(item.get("mergedAt"), str)
        and item.get("mergedAt")
    ]
    if len(exact) == 1:
        item = exact[0]
        return {
            "status": "exact_merged",
            "number": item["number"],
            "url": item["url"],
            "base_ref": item.get("baseRefName"),
            "head_ref": branch,
            "head_oid": head,
            "merged_at": item["mergedAt"],
        }
    if len(exact) > 1:
        return {
            "status": "ambiguous",
            "reason": "multiple merged PRs match the exact branch and head",
            "numbers": sorted(item["number"] for item in exact),
        }
    return {
        "status": "not_terminal",
        "reason": (
            "no merged PR matches the checkout branch, exact checkout head, "
            "and repository default branch"
        ),
    }


def _worktree_hygiene_owner(
    item: dict[str, Any],
    *,
    now: int,
) -> tuple[str | None, bool]:
    lifecycle = item.get("lifecycle") if isinstance(item.get("lifecycle"), dict) else {}
    owners: set[str] = set()
    retention = lifecycle.get("retention")
    if (
        isinstance(retention, dict)
        and isinstance(retention.get("owner_id"), str)
        and isinstance(retention.get("retention_until_unix"), int)
        and retention["retention_until_unix"] > now
    ):
        owners.add(retention["owner_id"])
    for key in ("binding", "latest_archive"):
        record = lifecycle.get(key)
        if isinstance(record, dict) and isinstance(record.get("owner_id"), str):
            owners.add(record["owner_id"])
    if len(owners) > 1:
        return None, True
    return (next(iter(owners)) if owners else None), False


def _run_worktree_hygiene_reconcile(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
    github_runner: GithubRunner,
) -> dict[str, Any]:
    del spec, runner
    import grabowski_checkouts

    repo = _repo_path(parameters)
    owner_id = _string_parameter(parameters, "owner_id")
    confirmation = _string_parameter(parameters, "confirmation")
    apply_cleanup = parameters.get("apply_cleanup")
    if not isinstance(apply_cleanup, bool):
        raise GripPreflightError("apply_cleanup must be boolean")
    if confirmation != WORKTREE_HYGIENE_CONFIRMATION:
        raise GripPreflightError(
            f"confirmation must be exactly {WORKTREE_HYGIENE_CONFIRMATION!r}"
        )
    max_actions = parameters.get("max_actions", WORKTREE_HYGIENE_MAX_ACTIONS)
    max_candidates = parameters.get("max_candidates", WORKTREE_HYGIENE_MAX_CANDIDATES)
    scan_epoch = parameters.get("scan_epoch")
    if type(max_candidates) is not int or not 1 <= max_candidates <= WORKTREE_HYGIENE_MAX_CANDIDATES:
        raise GripPreflightError("max_candidates must be within the existing candidate bound")
    if scan_epoch is not None and (type(scan_epoch) is not int or scan_epoch < 0):
        raise GripPreflightError("scan_epoch must be a non-negative integer")
    archive_new_candidates = parameters.get("archive_new_candidates", True)
    include_terminal_owners = parameters.get("include_terminal_owners", False)
    if not isinstance(include_terminal_owners, bool):
        raise GripPreflightError("include_terminal_owners must be boolean")
    if not isinstance(archive_new_candidates, bool):
        raise GripPreflightError("archive_new_candidates must be boolean")
    allowed_checkout_roots_raw = parameters.get("allowed_checkout_roots")
    allowed_checkout_roots: tuple[Path, ...] = ()
    if allowed_checkout_roots_raw is not None:
        if (
            not isinstance(allowed_checkout_roots_raw, list)
            or not 1 <= len(allowed_checkout_roots_raw) <= 16
            or not all(isinstance(item, str) and item for item in allowed_checkout_roots_raw)
        ):
            raise GripPreflightError(
                "allowed_checkout_roots must contain between 1 and 16 paths"
            )
        roots: list[Path] = []
        for raw in allowed_checkout_roots_raw:
            root = Path(raw).expanduser().resolve(strict=True)
            if not root.is_dir():
                raise GripPreflightError("allowed checkout root must be a directory")
            roots.append(root)
        allowed_checkout_roots = tuple(roots)
    if (
        isinstance(max_actions, bool)
        or not isinstance(max_actions, int)
        or not 1 <= max_actions <= WORKTREE_HYGIENE_MAX_ACTIONS
    ):
        raise GripPreflightError(
            f"max_actions must be an integer between 1 and {WORKTREE_HYGIENE_MAX_ACTIONS}"
        )

    inventory = grabowski_checkouts.checkout_inventory(
        repo, include_processes=True, include_tasks=True, include_resources=True
    )
    candidates: list[dict[str, Any]] = []
    ownership_conflicts: list[str] = []
    foreign_owned_count = 0
    adopted_unowned_count = 0
    now = int(time.time())
    for item in inventory.get("worktrees", []):
        if not isinstance(item, dict):
            continue
        observed_owner, conflict = _worktree_hygiene_owner(item, now=now)
        if conflict:
            ownership_conflicts.append(str(item.get("path")))
            continue
        if observed_owner == owner_id:
            candidates.append({**item, "_hygiene_owner_mode": "owned"})
            continue
        if (
            include_terminal_owners
            and observed_owner is not None
            and item.get("lifecycle_state") in {"completed_retained", "cleanup_candidate"}
        ):
            candidates.append({**item, "_hygiene_owner_mode": "bound_terminal",
                               "_hygiene_owner_id": observed_owner})
            continue
        if observed_owner is None and item.get("lifecycle_state") == "unclassified_clean":
            candidates.append({**item, "_hygiene_owner_mode": "adopt_unowned_after_terminal_proof"})
            continue
        if observed_owner is not None:
            foreign_owned_count += 1
    # Exclude paths outside the authorized maintenance scope before spending
    # the rotating candidate budget. The effect loop still checks fresh paths.
    outside_scope: list[dict[str, Any]] = []
    if allowed_checkout_roots:
        in_scope = []
        for item in candidates:
            path = str(item.get("path"))
            try:
                checkout_path = Path(path).expanduser().resolve(strict=False)
            except (OSError, RuntimeError, ValueError):
                # Unobservable paths retain the existing per-candidate failure path.
                in_scope.append(item)
                continue
            if any(
                checkout_path == root or checkout_path.is_relative_to(root)
                for root in allowed_checkout_roots
            ):
                in_scope.append(item)
            else:
                outside_scope.append({
                    "path": path, "reason": "outside_allowed_checkout_roots",
                    "state": str(item.get("lifecycle_state")),
                })
        candidates = in_scope
    candidates.sort(key=lambda item: (
        0 if include_terminal_owners and item.get("lifecycle_state") == "cleanup_candidate" else 1,
        str(item.get("path")),
    ))

    # The periodic caller rotates each cohort independently, even if failed
    # candidates consume the entire budget. Alternate the first cohort so
    # newly completed checkouts cannot displace cleanup indefinitely (or vice
    # versa). The existing effect loop and shared bounds remain authoritative.
    if scan_epoch is not None and len(candidates) > 1:
        import math

        def rotate(items: list[dict[str, Any]], epoch: int) -> list[dict[str, Any]]:
            if len(items) < 2:
                return items
            stride = min(max_candidates, len(items) - 1)
            while math.gcd(stride, len(items)) != 1:
                stride -= 1
            offset = (epoch * stride) % len(items)
            return items[offset:] + items[:offset]

        if include_terminal_owners and archive_new_candidates:
            cleanup = [item for item in candidates if item.get("lifecycle_state") == "cleanup_candidate"]
            other = [item for item in candidates if item.get("lifecycle_state") != "cleanup_candidate"]
            if cleanup and other:
                cleanup = rotate(cleanup, scan_epoch // 2)
                other = rotate(other, scan_epoch // 2)
                candidates = cleanup + other if scan_epoch % 2 == 0 else other + cleanup
            else:
                candidates = rotate(candidates, scan_epoch)
        else:
            candidates = rotate(candidates, scan_epoch)
    deferred = candidates[max_candidates:]
    candidates = candidates[:max_candidates]

    archived: list[dict[str, Any]] = []
    cleanup_plans: list[dict[str, Any]] = []
    cleaned: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = outside_scope + [
        {"path": str(item.get("path")), "reason": "candidate_budget_deferred",
         "state": str(item.get("lifecycle_state"))}
        for item in deferred
    ]
    github_queries = 0
    candidate_pr_queries = 0
    candidate_attempts = 0
    default_branch: str | None = None
    default_branch_error: dict[str, Any] | None = None
    actions = 0
    errors: list[dict[str, str]] = []

    # Lazy, invocation-local batch: only bounded selected lane events, no
    # audit scan if all candidates fail the cheap identity checks. Effects
    # still revalidate their exact source against the current audit chain.
    audit_lookup: Callable[[dict[str, Any]], str | None] | None = None
    audit_lookup_error: str | None = None

    def batch_audit_lookup(event: dict[str, Any]) -> str | None:
        nonlocal audit_lookup, audit_lookup_error
        if audit_lookup_error is not None:
            raise RuntimeError(audit_lookup_error)
        if audit_lookup is None:
            import grabowski_work_acquire as work_acquire

            events = [event]
            for pending in candidates:
                lifecycle = pending.get("lifecycle")
                binding = lifecycle.get("binding") if isinstance(lifecycle, dict) else None
                source = binding.get("source") if isinstance(binding, dict) else None
                if not isinstance(source, dict) or source.get("kind") != "work_lane":
                    continue
                source_id = source.get("id")
                if not isinstance(source_id, str) or re.fullmatch(r"[0-9a-f]{32}", source_id) is None:
                    continue
                if source_id == event.get("lane_id"):
                    continue
                try:
                    lane = work_acquire._read_state(work_acquire._state_root() / f"{source_id}.json")
                    if not isinstance(lane, dict) or lane.get("lane_id") != source_id:
                        continue
                    assessment = work_acquire._terminal_closeout_assessment(lane)
                    if assessment is not None:
                        events.append(work_acquire._terminal_closeout_audit_event(lane, assessment))
                except (ValueError, RuntimeError, OSError, KeyError, TypeError):
                    # Prefetch is not admission. The individual candidate
                    # still validates its own live source and fails closed.
                    continue
            try:
                audit_lookup = work_acquire._terminal_closeout_audit_lookup(events)
            except (ValueError, RuntimeError, OSError) as exc:
                audit_lookup_error = f"verified hygiene audit batch unavailable: {exc}"
                raise RuntimeError(audit_lookup_error) from exc
        return audit_lookup(event)

    def refresh_effect_source(binding: dict[str, Any], evidence: dict[str, Any]) -> None:
        if audit_lookup is None:
            return
        import grabowski_checkout_terminal_sources as terminal_sources

        fresh = terminal_sources.source_terminal_evidence(binding)
        if (
            fresh.get("evidence_sha256") != evidence.get("evidence_sha256")
            or fresh.get("lane_receipt_sha256") != evidence.get("lane_receipt_sha256")
        ):
            raise RuntimeError("terminal source changed after hygiene batch observation")

    for item in candidates:
        try:
            path = str(item.get("path"))
            state = str(item.get("lifecycle_state"))
            owner_mode = str(item.get("_hygiene_owner_mode"))
            candidate_owner = str(item.get("_hygiene_owner_id") or owner_id)
            physical_parameters: dict[str, Any] = {}
            head = item.get("head")
            branch = item.get("branch")
            lifecycle = item.get("lifecycle") if isinstance(item.get("lifecycle"), dict) else {}
            archive = lifecycle.get("latest_archive") if isinstance(lifecycle.get("latest_archive"), dict) else None

            if actions >= max_actions:
                skipped.append({"path": path, "reason": "max_actions_reached", "state": state})
                continue
            candidate_attempts += 1
            checkout_path = Path(path).expanduser().resolve(strict=False)
            if allowed_checkout_roots and not any(
                checkout_path == root or checkout_path.is_relative_to(root)
                for root in allowed_checkout_roots
            ):
                skipped.append({"path": path, "reason": "outside_allowed_checkout_roots", "state": state})
                continue
            if item.get("is_main"):
                skipped.append({"path": path, "reason": "main_worktree", "state": state})
                continue
            if item.get("status", {}).get("dirty") is not False:
                skipped.append({"path": path, "reason": "dirty_or_unobservable", "state": state})
                continue
            if item.get("coordination", {}).get("blocking"):
                skipped.append({"path": path, "reason": "active_coordination", "state": state})
                continue

            binding = lifecycle.get("binding")
            source = binding.get("source") if isinstance(binding, dict) else None
            is_work_lane = isinstance(source, dict) and source.get("kind") == "work_lane"
            terminal_owner_scope = include_terminal_owners and state in {
                "completed_retained", "cleanup_candidate"
            } and (owner_mode == "bound_terminal" or is_work_lane)
            if include_terminal_owners and state == "completed_retained" and not is_work_lane:
                skipped.append({"path": path, "reason": "unsupported_terminal_owner_source", "state": state})
                continue
            if terminal_owner_scope:
                if not is_work_lane:
                    skipped.append({"path": path, "reason": "unsupported_terminal_owner_source", "state": state})
                    continue
                # Explicit live retention wins; do not spend source/PR probes on
                # work that is not yet eligible for retirement.
                retention = lifecycle.get("retention")
                until = retention.get("retention_until_unix") if isinstance(retention, dict) else None
                if owner_mode == "bound_terminal" and isinstance(until, int) and until > now:
                    skipped.append({"path": path, "reason": "active_retention_not_elapsed", "state": state})
                    continue
                try:
                    if not isinstance(binding, dict) or (
                        binding.get("owner_id") != candidate_owner
                        or binding.get("expected_head") != head
                        or binding.get("expected_branch") != branch
                        or binding.get("checkout_path") != path
                        or binding.get("checkout_key") != item.get("checkout_key")
                        or binding.get("phase") != ("archived" if state == "cleanup_candidate" else "completed_retained")
                    ):
                        raise RuntimeError("terminal owner binding differs from checkout")
                    consistency = grabowski_checkouts._binding_consistency(item, lifecycle, exists=True)
                    if consistency["consistent"] is not True:
                        raise RuntimeError("terminal lifecycle binding is inconsistent")
                    import grabowski_checkout_terminal_sources as terminal_sources
                    import grabowski_work_acquire as work_acquire

                    if item.get("coordination", {}).get("blocking") is not False:
                        raise RuntimeError("coordination state unavailable")
                    source_id = source.get("id")
                    if not isinstance(source_id, str) or re.fullmatch(r"[0-9a-f]{32}", source_id) is None:
                        raise RuntimeError("invalid terminal work lane source")
                    lane = work_acquire._read_state(work_acquire._state_root() / f"{source_id}.json")
                    if not isinstance(lane, dict) or lane.get("lane_id") != source_id:
                        raise RuntimeError("terminal source receipt missing or mismatched")
                    original = lane.get("worktree_receipt", {}).get("lifecycle", {})
                    # Historical false/missing opt-ins and explicit keep decisions
                    # are normal exclusions, not a broken periodic operation.
                    if not isinstance(original, dict) or original.get("automatic_cleanup_authorized") is not True:
                        skipped.append({"path": path, "reason": "source_automatic_cleanup_not_authorized", "state": state})
                        continue
                    # A successor may retain the historical lifecycle source
                    # through terminal reuse or a distinct new child checkout.
                    # Never inherit cleanup permission from the parent. Require
                    # an exact protected successor receipt in either case.
                    checkout_fields = ("checkout_key", "checkout_path", "expected_branch")
                    same_checkout = all(
                        original.get(key) == binding.get(key) for key in checkout_fields
                    )
                    distinct_checkout = all(
                        isinstance(original.get(key), str) and original[key]
                        and original[key] != binding.get(key) for key in checkout_fields
                    )
                    if (
                        state == "completed_retained"
                        and original.get("owner_id") == f"lane:{source_id}"
                        and original.get("owner_id") != candidate_owner
                        and isinstance(candidate_owner, str)
                        and re.fullmatch(r"lane:[0-9a-f]{32}", candidate_owner)
                        and (same_checkout or distinct_checkout)
                    ):
                        successor_id = candidate_owner.removeprefix("lane:")
                        successor = work_acquire._read_state(
                            work_acquire._state_root() / f"{successor_id}.json"
                        )
                        if isinstance(successor, dict) and successor.get("lane_id") == successor_id:
                            successor_inputs = successor.get("inputs", {})
                            current = successor.get("worktree_receipt", {}).get("lifecycle", {})
                            prior_identity = original.get("identity", {})
                            current_identity = current.get("identity", {})
                            if (
                                successor_inputs.get("lease_owner_id") == candidate_owner
                                and successor_inputs.get("target_path") == path
                                and successor_inputs.get("branch") == branch
                                and successor_inputs.get("source") == source
                                and current.get("source") == source
                                and current.get("owner_id") == candidate_owner
                                and all(current.get(key) == binding.get(key) for key in
                                        ("checkout_key", "checkout_path", "expected_branch"))
                                and current.get("automatic_cleanup_authorized") is False
                                and current_identity.get("state") == "active"
                                and current_identity.get("checkout_key") == item.get("checkout_key")
                                and prior_identity.get("checkout_key") == original.get("checkout_key")
                                and isinstance(prior_identity.get("generation_id"), str)
                                and isinstance(current_identity.get("generation_id"), str)
                                and current_identity.get("generation_id") != prior_identity.get("generation_id")
                                and (
                                    (
                                        same_checkout
                                        and current_identity.get("action") == "terminal_reuse"
                                        and current_identity.get("prior_generation_id") == prior_identity.get("generation_id")
                                    )
                                    or (
                                        distinct_checkout
                                        and current_identity.get("action") == "new"
                                        and current_identity.get("prior_generation_id") is None
                                    )
                                )
                            ):
                                import grabowski_physical_checkout as physical_checkout

                                successor_physical = current.get("physical_checkout")
                                if (
                                    not isinstance(successor_physical, dict)
                                    or successor_physical.get("root", {}).get("path") != path
                                ):
                                    raise RuntimeError("protected successor physical receipt differs")
                                physical_checkout.verify_physical_checkout_identity(
                                    successor_physical, allow_historical_device_remap=True
                                )
                                skipped.append({"path": path, "reason": "successor_automatic_cleanup_not_authorized", "state": state})
                                continue
                    physical = original.get("physical_checkout")
                    if (
                        original.get("owner_id") != candidate_owner
                        or original.get("checkout_key") != item.get("checkout_key")
                        or original.get("checkout_path") != path
                        or original.get("expected_branch") != branch
                        or not isinstance(physical, dict)
                    ):
                        raise RuntimeError("original physical receipt binding differs")
                    # The source receipt is historical; a reboot or mount namespace
                    # may renumber devices without replacing the filesystem objects.
                    # Bind the original root before probing and only accept the
                    # existing witness-backed coherent remap contract. Archive and
                    # cleanup still perform their own exact live effect checks.
                    root = physical.get("root")
                    if not isinstance(root, dict) or root.get("path") != path:
                        raise RuntimeError("original physical receipt root differs")
                    import grabowski_physical_checkout as physical_checkout

                    try:
                        fresh_physical = physical_checkout.verify_physical_checkout_identity(
                            physical, allow_historical_device_remap=True
                        )
                    except physical_checkout.HistoricalDeviceRemapUnproven:
                        # No witness means no effect authority. Keep this
                        # historical checkout protected without degrading the
                        # periodic hygiene cycle or probing its source audit.
                        skipped.append({
                            "path": path,
                            "reason": "legacy_physical_continuity_unproven",
                            "state": state,
                        })
                        continue
                    # Preserve the original witness for exact-device effects.
                    # Only a verified remap needs the fresh exact-device preimage.
                    physical_parameters = {"expected_physical_identity": (
                        physical if fresh_physical["physical_identity_sha256"]
                        == physical["physical_identity_sha256"] else fresh_physical
                    )}
                    # Source-terminal verification searches the historical audit
                    # chain. Reject invalid original bindings and physical
                    # identities first, without relaxing any effect precondition.
                    source_terminal = (
                        terminal_sources.source_terminal_evidence(
                            binding, _audit_lookup_fn=batch_audit_lookup
                        )
                        if len(candidates) > 1
                        else terminal_sources.source_terminal_evidence(binding)
                    )
                    if lane.get("receipt_sha256") != source_terminal.get("lane_receipt_sha256"):
                        raise RuntimeError("terminal source receipt changed")
                    # Operator opt-in never overrides the original source permission.
                    # A signed closeout alone can still describe ongoing PR work.
                    reason = None
                    normal_skip = False
                    terminal_state = source_terminal.get("terminal_state")
                    if terminal_state in {"pr_opened", "pr_updated"}:
                        if candidate_pr_queries >= WORKTREE_HYGIENE_MAX_CANDIDATES:
                            reason = "github_query_bound_reached"
                            normal_skip = True
                        else:
                            if default_branch is None and default_branch_error is None:
                                default_evidence = _lookup_default_branch(repo, github_runner)
                                github_queries += 1
                                if default_evidence.get("status") == "available":
                                    default_branch = str(default_evidence["name"])
                                else:
                                    default_branch_error = default_evidence
                            if default_branch is None:
                                reason = "default_branch_not_proven"
                            else:
                                merged = _lookup_merged_pr_for_checkout(
                                    repo, branch=branch, head=head,
                                    default_branch=default_branch, github_runner=github_runner,
                                )
                                github_queries += 1
                                candidate_pr_queries += 1
                                if merged.get("status") != "exact_merged":
                                    reason = "terminal_owner_exact_merge_not_proven"
                                    normal_skip = merged.get("status") == "not_terminal"
                                else:
                                    source_terminal = {**source_terminal, "merged_pr": merged}
                    elif terminal_state not in {"pr_merged", "deployed", "no_change_proven"}:
                        reason = "terminal_owner_work_not_final"
                        normal_skip = terminal_state in {"successor_handoff", "blocked_with_durable_followup"}
                    if reason is not None:
                        skipped.append({"path": path, "reason": reason, "state": state})
                        if not normal_skip:
                            errors.append({"path": path, "error": reason})
                        continue
                except (ValueError, RuntimeError, PermissionError, OSError) as exc:
                    errors.append({"path": path, "error": str(exc)})
                    continue

            # Archive only preserves refs; the native cleanup plan and effect
            # own review-source protection. No duplicate scan or proof here.
            if include_terminal_owners and ((state == "cleanup_candidate" and archived)
                    or (state != "cleanup_candidate" and cleanup_plans)):
                skipped.append({"path": path, "reason": "separate_archive_cleanup_invocations", "state": state})
                continue

            if state == "cleanup_candidate" and archive is not None:
                retention = (
                    lifecycle.get("retention")
                    if isinstance(lifecycle.get("retention"), dict)
                    else None
                )
                retention_until_unix = (
                    retention.get("retention_until_unix")
                    if isinstance(retention, dict)
                    else None
                )
                if (
                    isinstance(retention_until_unix, int)
                    and retention_until_unix > now
                ):
                    skipped.append({
                        "path": path,
                        "reason": "active_retention_not_elapsed",
                        "state": state,
                        "retention_until_unix": retention_until_unix,
                    })
                    continue
                if terminal_owner_scope:
                    try:
                        refresh_effect_source(binding, source_terminal)
                    except (ValueError, RuntimeError, OSError) as exc:
                        errors.append({"path": path, "error": str(exc)})
                        continue
                dry = grabowski_checkouts.grabowski_checkout_cleanup(
                    repo=str(repo),
                    checkout_path=path,
                    owner_id=candidate_owner,
                    dry_run=True,
                    archive_id=archive.get("archive_id"),
                    expected_head=head,
                    expected_branch=branch,
                    **physical_parameters,
                )
                plan = dry["plan"]
                blockers = plan.get("cleanup_blockers") or []
                if plan["safe_to_apply"] is not True and blockers == ["review_source_dependency"]:
                    skipped.append({"path": path, "reason": "review_source_dependency", "state": state})
                elif include_terminal_owners and plan["safe_to_apply"] is not True:
                    errors.append({"path": path, "error": "cleanup plan is not safe to apply"})
                actions += 1
                cleanup_plans.append({
                    "path": path,
                    "plan_id": dry["dry_run_record"]["plan_id"],
                    "plan_sha256": plan["plan_sha256"],
                    "safe_to_apply": plan["safe_to_apply"],
                })
                if apply_cleanup and plan["safe_to_apply"] is True:
                    if actions >= max_actions:
                        skipped.append({
                            "path": path,
                            "reason": "cleanup_apply_deferred_by_action_bound",
                            "state": state,
                        })
                        continue
                    applied = grabowski_checkouts.grabowski_checkout_cleanup(
                        repo=str(repo),
                        checkout_path=path,
                        owner_id=candidate_owner,
                        dry_run=False,
                        plan_id=dry["dry_run_record"]["plan_id"],
                        expected_plan_sha256=plan["plan_sha256"],
                        confirmation="remove-linked-checkout",
                        **physical_parameters,
                    )
                    cleaned.append({
                        "path": path,
                        "archive_id": plan["archive_id"],
                        "plan_id": dry["dry_run_record"]["plan_id"],
                        "plan_sha256": plan["plan_sha256"],
                        "applied_at_unix": applied["applied_at_unix"],
                    })
                    actions += 1
                continue

            if state not in ({"retained", "unclassified_clean", "completed_retained"} if include_terminal_owners else {"retained", "unclassified_clean"}):
                skipped.append({"path": path, "reason": "state_not_archive_candidate", "state": state})
                continue
            if not archive_new_candidates:
                skipped.append({
                    "path": path,
                    "reason": "new_archive_disabled",
                    "state": state,
                })
                continue
            if not isinstance(branch, str) or not branch or not isinstance(head, str):
                skipped.append({"path": path, "reason": "branch_or_head_unavailable", "state": state})
                continue
            if physical_parameters:
                terminal = source_terminal
            else:
                if candidate_pr_queries >= WORKTREE_HYGIENE_MAX_CANDIDATES:
                    skipped.append({
                        "path": path,
                        "reason": "github_query_bound_reached",
                        "state": state,
                    })
                    continue
                if default_branch is None and default_branch_error is None:
                    default_branch_evidence = _lookup_default_branch(repo, github_runner)
                    github_queries += 1
                    if default_branch_evidence.get("status") == "available":
                        default_branch = str(default_branch_evidence["name"])
                    else:
                        default_branch_error = default_branch_evidence
                if default_branch is None:
                    skipped.append({
                        "path": path,
                        "reason": "default_branch_not_proven",
                        "state": state,
                        "terminal_evidence": default_branch_error,
                    })
                    continue
                candidate_pr_queries += 1
                github_queries += 1
                terminal = _lookup_merged_pr_for_checkout(
                    repo,
                    branch=branch,
                    head=head,
                    default_branch=default_branch,
                    github_runner=github_runner,
                )
                if terminal.get("status") != "exact_merged":
                    skipped.append({
                        "path": path,
                        "reason": "terminality_not_proven",
                        "state": state,
                        "terminal_evidence": terminal,
                    })
                    continue
            if terminal_owner_scope:
                try:
                    refresh_effect_source(binding, source_terminal)
                except (ValueError, RuntimeError, OSError) as exc:
                    errors.append({"path": path, "error": str(exc)})
                    continue
            if owner_mode == "adopt_unowned_after_terminal_proof":
                adopted_unowned_count += 1
            retention = lifecycle.get("retention") if isinstance(lifecycle.get("retention"), dict) else {}
            existing_until = retention.get("retention_until_unix")
            archive_now = int(time.time())
            retention_until = (
                existing_until
                if isinstance(existing_until, int) and existing_until > archive_now
                else archive_now + WORKTREE_HYGIENE_ARCHIVE_HANDOFF_SECONDS
            )
            result = grabowski_checkouts.grabowski_checkout_archive(
                repo=str(repo),
                checkout_path=path,
                owner_id=candidate_owner,
                purpose=(
                    "terminal worktree hygiene: exact merged PR "
                    f"{terminal.get('number', terminal.get('evidence_sha256'))} head {head}"
                ),
                retention_until_unix=retention_until,
                expected_head=head,
                expected_branch=branch,
                **physical_parameters,
            )
            archive_record = result.get("archive") if isinstance(result, dict) else None
            if not isinstance(archive_record, dict):
                raise GripActionError("checkout archive returned no structured archive record")
            archive_created_at = archive_record.get("created_at_unix")
            archive_retention_until = archive_record.get("retention_until_unix")
            if (
                isinstance(archive_created_at, bool)
                or not isinstance(archive_created_at, int)
                or isinstance(archive_retention_until, bool)
                or not isinstance(archive_retention_until, int)
            ):
                raise GripActionError(
                    "checkout archive receipt lacks bounded cleanup timing evidence"
                )
            cleanup_available_at = max(
                archive_created_at
                + grabowski_checkouts.CHECKOUT_CLEANUP_GRACE_SECONDS,
                archive_retention_until,
            )
            archived.append({
                "path": path,
                "archive_id": archive_record["archive_id"],
                "head": head,
                "branch": branch,
                "merged_pr": terminal,
                "ownership_mode": owner_mode,
                "cleanup_not_before_unix": cleanup_available_at,
                "cleanup_available_at_unix": cleanup_available_at,
            })
            actions += 1
        except (ValueError, RuntimeError, PermissionError, OSError, KeyError, TypeError) as exc:
            errors.append({"path": str(item.get("path")), "error": str(exc), "action_failed": "true"})
            break  # Unknown mutation outcome: stop this invocation; never retry here.


    _check(
        receipt,
        "owner_bound",
        "pass",
        (
            f"candidates={len(candidates)} adopted_unowned={adopted_unowned_count} "
            f"foreign_owned={foreign_owned_count} conflicts={len(ownership_conflicts)}"
        ),
    )
    _check(receipt, "bounded_actions", "pass", f"actions={actions} max={max_actions}")
    _check(receipt, "candidate_errors", "fail" if errors else "pass", f"errors={len(errors)}")
    _check(
        receipt,
        "fail_closed_skips",
        "pass",
        f"skipped={len(skipped)} ownership_conflicts={len(ownership_conflicts)}",
    )
    return {
        "receipt_status": ("failed" if any(e.get("action_failed") for e in errors) else "blocked" if errors else "passed"),
        "errors": errors,
        "include_terminal_owners": include_terminal_owners,
        "owner_id": owner_id,
        "repository": str(repo),
        "apply_cleanup": apply_cleanup,
        "archive_new_candidates": archive_new_candidates,
        "allowed_checkout_roots": [str(path) for path in allowed_checkout_roots],
        "actions": actions,
        "github_queries": github_queries,
        "candidate_pr_queries": candidate_pr_queries,
        "candidate_attempts": candidate_attempts,
        "candidate_budget": max_candidates,
        "candidate_budget_deferred": len(deferred),
        "default_branch": default_branch,
        "archived": archived,
        "cleanup_plans": cleanup_plans,
        "cleaned": cleaned,
        "skipped": skipped,
        "ownership_conflicts": sorted(ownership_conflicts),
        "adopted_unowned_count": adopted_unowned_count,
        "foreign_owned_count": foreign_owned_count,
        "inventory_sha256": inventory.get("inventory_sha256"),
        "does_not_establish": [
            "permission_to_delete_branches",
            "terminality_without_exact_merged_pr_or_existing_archive",
            "cleanup_without_matching_recovery_archive_or_fresh_dry_run",
            "owner_takeover",
        ],
    }


def _run_checkout_binding_terminal_preview(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    import grabowski_checkouts

    checkout_key = _string_parameter(parameters, "checkout_key")
    try:
        output = grabowski_checkouts.grabowski_checkout_binding_terminal_preview(
            checkout_key
        )
    except (ValueError, PermissionError, RuntimeError, OSError) as exc:
        raise GripPreflightError(str(exc)) from exc
    if output.get("checkout_key") != checkout_key:
        raise GripActionError("checkout terminal preview identity mismatch")
    _check(receipt, "checkout-key-bound", "pass", checkout_key)
    _check(
        receipt,
        "preview-effect-gated",
        "pass",
        f"status={output.get('status')} safe_to_apply={output.get('safe_to_apply')}",
    )
    if output.get("status") == "already_applied":
        _check(
            receipt,
            "terminal-evidence-visible",
            "skip",
            "terminal reconciliation is already applied and exposes its existing receipt",
        )
        _check(receipt, "coordination-visible", "skip", "already applied")
        _check(receipt, "preview-digest-bound", "skip", "already applied")
        return {**output, "receipt_status": "passed"}
    source_evidence = output.get("source_evidence")
    if not isinstance(source_evidence, dict) or not _is_sha256_hex(
        source_evidence.get("evidence_sha256")
    ):
        raise GripActionError("checkout terminal preview lacks source evidence digest")
    coordination = output.get("coordination")
    if not isinstance(coordination, dict) or not isinstance(
        coordination.get("blocking"), bool
    ):
        raise GripActionError("checkout terminal preview lacks coordination state")
    preview_sha256 = output.get("preview_sha256")
    preview_created_at_unix = output.get("preview_created_at_unix")
    if not _is_sha256_hex(preview_sha256) or type(preview_created_at_unix) is not int:
        raise GripActionError("checkout terminal preview lacks exact digest/time binding")
    _check(
        receipt,
        "terminal-evidence-visible",
        "pass",
        str(source_evidence["evidence_sha256"]),
    )
    _check(
        receipt,
        "coordination-visible",
        "pass",
        f"blocking={str(coordination['blocking']).lower()}",
    )
    _check(
        receipt,
        "preview-digest-bound",
        "pass",
        f"{preview_sha256}@{preview_created_at_unix}",
    )
    return {**output, "receipt_status": "passed"}


def _run_checkout_binding_terminal_apply(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    import grabowski_checkouts

    checkout_key = _string_parameter(parameters, "checkout_key")
    owner_id = _string_parameter(parameters, "owner_id")
    expected_preview_sha256 = _string_parameter(
        parameters, "expected_preview_sha256"
    )
    confirmation = _string_parameter(parameters, "confirmation")
    preview_created_at_unix = parameters.get("preview_created_at_unix")
    if type(preview_created_at_unix) is not int or preview_created_at_unix < 0:
        raise GripPreflightError(
            "preview_created_at_unix must be a non-negative integer"
        )
    try:
        output = grabowski_checkouts.grabowski_checkout_binding_terminal_apply(
            checkout_key,
            owner_id,
            expected_preview_sha256,
            preview_created_at_unix,
            confirmation,
        )
    except (ValueError, PermissionError) as exc:
        raise GripPreflightError(str(exc)) from exc
    except RuntimeError as exc:
        try:
            readback = grabowski_checkouts.grabowski_checkout_binding_terminal_preview(
                checkout_key
            )
        except (ValueError, PermissionError, RuntimeError, OSError):
            readback = None
        readback_receipts: list[dict[str, Any]] = []
        if isinstance(readback, dict) and readback.get("checkout_key") == checkout_key:
            if readback.get("status") == "already_applied" and isinstance(
                readback.get("existing_receipt"), dict
            ):
                existing = readback["existing_receipt"]
                readback_receipts.append(existing)
                nested_predecessor = existing.get(
                    "supersedes_reconciliation_receipt"
                )
                if isinstance(nested_predecessor, dict):
                    readback_receipts.append(nested_predecessor)
            predecessor = readback.get("supersedes_reconciliation_receipt")
            if isinstance(predecessor, dict):
                readback_receipts.append(predecessor)
        existing_receipt = next(
            (
                candidate
                for candidate in readback_receipts
                if candidate.get("checkout_key") == checkout_key
                and candidate.get("owner_id") == owner_id
                and candidate.get("preview_sha256") == expected_preview_sha256
                and candidate.get("preview_created_at_unix") == preview_created_at_unix
            ),
            None,
        )
        recovered = existing_receipt is not None
        if recovered:
            output = {
                "schema_version": 1,
                "kind": "checkout_terminal_reconciliation_result",
                "status": "already_applied",
                "idempotent_replay": True,
                "receipt": existing_receipt,
                "readback_recovered": True,
                "apply_error_type": type(exc).__name__,
            }
        else:
            _check(receipt, "checkout-key-bound", "pass", checkout_key)
            _check(
                receipt,
                "preview-cas-bound",
                "pass",
                f"{expected_preview_sha256}@{preview_created_at_unix}",
            )
            _check(
                receipt,
                "terminal-source-revalidated",
                "skip",
                "post-error terminal state is not proven",
            )
            _check(
                receipt,
                "lifecycle-only-effect",
                "skip",
                "mutation outcome is unknown",
            )
            _check(
                receipt,
                "active-capacity-transition",
                "skip",
                "mutation outcome is unknown",
            )
            _check(
                receipt,
                "durable-receipt",
                "skip",
                "no matching terminal receipt observed",
            )
            return {
                "schema_version": 1,
                "kind": "checkout_terminal_reconciliation_grip_outcome",
                "status": "outcome_unknown",
                "checkout_key": checkout_key,
                "effect_started": True,
                "readback_required": True,
                "required_readback": [
                    f"checkout_binding_terminal_preview:{checkout_key}"
                ],
                "readback_status": (
                    readback.get("status") if isinstance(readback, dict) else "unavailable"
                ),
                "apply_error_type": type(exc).__name__,
                "receipt_status": "blocked",
                "decision": "blocked",
                "blocked_reasons": [
                    "checkout_binding_terminal_apply_readback_required"
                ],
                "does_not_establish": [
                    "mutation absence",
                    "successful terminal transition",
                    "retry authority",
                ],
            }
    terminal_receipt = output.get("receipt")
    if not isinstance(terminal_receipt, dict):
        raise GripActionError("checkout terminal apply returned no durable receipt")
    if (
        terminal_receipt.get("checkout_key") != checkout_key
        or terminal_receipt.get("owner_id") != owner_id
    ):
        raise GripActionError("checkout terminal apply receipt identity mismatch")
    if (
        terminal_receipt.get("preview_sha256") != expected_preview_sha256
        or terminal_receipt.get("preview_created_at_unix") != preview_created_at_unix
    ):
        raise GripActionError("checkout terminal apply receipt preview binding mismatch")
    source_evidence_sha256 = terminal_receipt.get("source_evidence_sha256")
    if not _is_sha256_hex(source_evidence_sha256):
        raise GripActionError("checkout terminal apply lacks source evidence digest")
    effects = terminal_receipt.get("effects")
    binding_before = terminal_receipt.get("binding_before")
    binding_after = terminal_receipt.get("binding_after")
    if not isinstance(binding_before, dict) or not isinstance(binding_after, dict):
        raise GripActionError("checkout terminal apply lacks lifecycle before/after state")
    reconciliation_mode = terminal_receipt.get("reconciliation_mode")
    if reconciliation_mode is None and binding_after.get("phase") == "externally_terminal_missing":
        # Preserve schema-1 missing-checkout receipts written before the present
        # reconciliation mode was added.
        reconciliation_mode = "missing_external"
    if reconciliation_mode == "missing_external":
        allowed_effects = (
            ["lifecycle_phase_transition"],
            ["lifecycle_phase_transition", "terminal_head_rebind"],
        )
        if binding_after.get("phase") != "externally_terminal_missing":
            raise GripActionError("missing checkout terminal apply post-state is invalid")
        if terminal_receipt.get("checkout_preserved") not in (None, False):
            raise GripActionError("missing checkout terminal apply preservation claim is invalid")
    elif reconciliation_mode == "present_retained":
        allowed_effects = (
            ["lifecycle_phase_transition", "active_capacity_release"],
            [
                "lifecycle_phase_transition",
                "active_capacity_release",
                "terminal_head_rebind",
            ],
            [
                "lifecycle_phase_transition",
                "active_capacity_release",
                "thread_focus_retention_head_catchup",
            ],
        )
        if binding_after.get("phase") != "completed_retained":
            raise GripActionError("present checkout terminal apply post-state is invalid")
        if terminal_receipt.get("checkout_preserved") is not True:
            raise GripActionError("present checkout terminal apply must preserve checkout")
    else:
        raise GripActionError("checkout terminal apply reconciliation mode is invalid")
    recovery = terminal_receipt.get("legacy_retention_recovery")
    recovery_effect = "legacy_missing_retention_recovered"
    if isinstance(effects, list) and recovery_effect in effects:
        retention_after = terminal_receipt.get("retention_after")
        source = binding_before.get("source")
        evidence = terminal_receipt.get("source_evidence")
        lanes = evidence.get("work_lanes") if isinstance(evidence, dict) else None
        lane = lanes[0] if isinstance(lanes, list) and len(lanes) == 1 else None
        applied_at = terminal_receipt.get("applied_at_unix")
        until = binding_before.get("retention_until_unix")
        fields = (
            "checkout_key", "repo_common_dir", "repo_path", "checkout_path",
            "owner_id", "purpose", "retention_until_unix", "expected_head",
            "expected_branch",
        )
        null_digest = grabowski_checkouts._sha256_json(None)
        if (
            reconciliation_mode != "present_retained"
            or binding_before.get("phase") != "active"
            or binding_before.get("checkout_key") != checkout_key
            or binding_before.get("owner_id") != owner_id
            or not isinstance(source, dict)
            or source.get("kind") != "thread_focus"
            or not isinstance(source.get("id"), str)
            or not isinstance(recovery, dict)
            or recovery.get("kind") != "interrupted_exact_review_retention"
            or not isinstance(recovery.get("lane_id"), str)
            or re.fullmatch(r"[0-9a-f]{32}", recovery["lane_id"]) is None
            or owner_id != "lane:" + recovery["lane_id"]
            or not _is_sha256_hex(recovery.get("lane_receipt_sha256"))
            or not _is_sha256_hex(recovery.get("assessment_sha256"))
            or "retention_before" not in terminal_receipt
            or terminal_receipt["retention_before"] is not None
            or terminal_receipt.get("retention_before_sha256") != null_digest
            or terminal_receipt.get("retention_sha256") != null_digest
            or not isinstance(retention_after, dict)
            or any(k not in binding_before or k not in retention_after
                   or retention_after[k] != binding_before[k]
                   or binding_after.get(k) != binding_before[k] for k in fields)
            or binding_after.get("source") != source
            or binding_after.get("artifact_class") != binding_before.get("artifact_class")
            or type(applied_at) is not int
            or type(until) is not int
            or not 0 < until <= applied_at
            or retention_after.get("created_at_unix") != applied_at
            or retention_after.get("updated_at_unix") != applied_at
            or terminal_receipt.get("retention_after_sha256")
            != grabowski_checkouts._sha256_json(retention_after)
            or terminal_receipt.get("binding_before_sha256")
            != grabowski_checkouts._sha256_json(binding_before)
            or terminal_receipt.get("binding_after_sha256")
            != grabowski_checkouts._sha256_json(binding_after)
            or not isinstance(evidence, dict)
            or evidence.get("evidence_sha256") != source_evidence_sha256
            or evidence.get("kind") != "thread_focus"
            or evidence.get("source_id") != source["id"]
            or evidence.get("terminal_state") != "completed_without_current_obligation"
            or evidence.get("completion_basis") != "terminal_work_lanes"
            or not isinstance(lane, dict)
            or lane.get("lane_id") != recovery["lane_id"]
            or lane.get("terminal_state") != "no_change_proven"
            or lane.get("terminal_head_sha") != binding_before.get("expected_head")
            or lane.get("assessment_sha256") != recovery["assessment_sha256"]
            or not _is_sha256_hex(lane.get("terminal_closeout_audit_record_sha256"))
            or terminal_receipt.get("branch_head_rebind") is not None
            or terminal_receipt.get("identity_catchup") is not None
        ):
            raise GripActionError("checkout terminal legacy retention recovery receipt is inconsistent")
        allowed_effects = (
            ["lifecycle_phase_transition", "active_capacity_release", recovery_effect],
        )
    elif recovery is not None:
        raise GripActionError("checkout terminal legacy retention recovery claim lacks its bounded effect")
    snapshot = terminal_receipt.get("review_evidence_snapshot")
    if snapshot is not None:
        import grabowski_checkout_terminal_reconciliation as reconciliation

        manifest = terminal_receipt.get("review_evidence_manifest")
        source = binding_before.get("source")
        if (
            reconciliation_mode != "present_retained"
            or not isinstance(source, dict)
            or source.get("kind") != "thread_focus"
            or not isinstance(manifest, dict)
            or manifest.get("eligible") is not True
        ):
            raise GripActionError("checkout terminal review snapshot is outside admitted scope")
        try:
            expected_snapshot = reconciliation._review_snapshot_identity(
                checkout_key, expected_preview_sha256, manifest
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise GripActionError("checkout terminal review snapshot is invalid") from exc
        if snapshot != expected_snapshot:
            raise GripActionError("checkout terminal review snapshot binding mismatch")
        allowed_effects = tuple(
            item + ["review_evidence_snapshot_retained"] for item in allowed_effects
        )
    if effects not in allowed_effects:
        raise GripActionError("checkout terminal apply exceeded bounded lifecycle effects")
    if "terminal_head_rebind" in effects:
        rebind = terminal_receipt.get("branch_head_rebind")
        retention_before = terminal_receipt.get("retention_before")
        retention_after = terminal_receipt.get("retention_after")
        if (
            not isinstance(rebind, dict)
            or rebind.get("relation") != "descendant"
            or rebind.get("from_head") != binding_before.get("expected_head")
            or rebind.get("to_head") != binding_after.get("expected_head")
            or not isinstance(retention_before, dict)
            or not isinstance(retention_after, dict)
            or retention_before.get("expected_head") != rebind.get("from_head")
            or retention_after.get("expected_head") != rebind.get("to_head")
            or retention_before.get("owner_id") != retention_after.get("owner_id")
            or retention_before.get("expected_branch") != retention_after.get("expected_branch")
        ):
            raise GripActionError("checkout terminal head rebind receipt is inconsistent")
    identity_catchup = terminal_receipt.get("identity_catchup")
    if "thread_focus_retention_head_catchup" in effects:
        retention_before = terminal_receipt.get("retention_before")
        retention_after = terminal_receipt.get("retention_after")
        binding_source = binding_before.get("source")
        if (
            not isinstance(identity_catchup, dict)
            or identity_catchup.get("kind")
            != "thread_focus_retention_head_catchup"
            or not isinstance(binding_source, dict)
            or binding_source.get("kind") != "thread_focus"
            or not isinstance(retention_before, dict)
            or not isinstance(retention_after, dict)
            or identity_catchup.get("binding_expected_head")
            != binding_before.get("expected_head")
            or identity_catchup.get("retention_expected_head")
            != retention_before.get("expected_head")
            or binding_after.get("expected_head")
            != identity_catchup.get("retention_expected_head")
            or binding_before.get("expected_head")
            == binding_after.get("expected_head")
            or retention_after.get("expected_head")
            != retention_before.get("expected_head")
            or retention_before.get("owner_id") != retention_after.get("owner_id")
            or retention_before.get("expected_branch")
            != retention_after.get("expected_branch")
            or terminal_receipt.get("branch_head_rebind") is not None
        ):
            raise GripActionError(
                "checkout terminal retention head catch-up receipt is inconsistent"
            )
    elif identity_catchup is not None:
        raise GripActionError(
            "checkout terminal identity catch-up claim lacks its bounded effect"
        )
    receipt_sha256 = terminal_receipt.get("receipt_sha256")
    if not _is_sha256_hex(receipt_sha256):
        raise GripActionError("checkout terminal apply lacks durable receipt digest")
    active_binding_released = (
        binding_before.get("phase") == "active"
        and binding_after.get("phase")
        in {"externally_terminal_missing", "completed_retained"}
    )
    _check(receipt, "checkout-key-bound", "pass", checkout_key)
    _check(
        receipt,
        "preview-cas-bound",
        "pass",
        f"{expected_preview_sha256}@{preview_created_at_unix}",
    )
    _check(
        receipt,
        "terminal-source-revalidated",
        "pass",
        str(source_evidence_sha256),
    )
    _check(receipt, "lifecycle-only-effect", "pass", ",".join(effects))
    _check(
        receipt,
        "active-capacity-transition",
        "pass" if active_binding_released else "skip",
        f"{binding_before.get('phase')}->{binding_after.get('phase')}",
    )
    _check(receipt, "durable-receipt", "pass", str(receipt_sha256))
    return {
        **output,
        "capacity_effect": {
            "from_phase": binding_before.get("phase"),
            "to_phase": binding_after.get("phase"),
            "active_binding_released": active_binding_released,
        },
        "receipt_status": "passed",
    }


def _run_checkout_binding_identity_rebind_preview(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    import grabowski_checkouts

    checkout_key = _string_parameter(parameters, "checkout_key")
    try:
        output = grabowski_checkouts.grabowski_checkout_binding_identity_rebind_preview(
            checkout_key
        )
    except (ValueError, PermissionError, RuntimeError, OSError) as exc:
        raise GripPreflightError(str(exc)) from exc
    checkout = output.get("checkout")
    coordination = output.get("coordination")
    remote = output.get("remote")
    lineage = output.get("head_lineage")
    target = output.get("target_identity")
    snapshot = output.get("snapshot_sha256")
    observed = output.get("observed_at_unix")
    confirmation = output.get("confirmation")
    mode = output.get("rebind_mode")
    drift = output.get("allowed_drift_reasons")
    if (
        output.get("kind") != "checkout_binding_identity_rebind_preview"
        or not isinstance(checkout, dict)
        or checkout.get("checkout_key") != checkout_key
    ):
        raise GripActionError("checkout identity rebind preview identity mismatch")
    branch_drift = [
        "binding-expected-branch-mismatch",
        "retention-expected-branch-mismatch",
    ]
    repo_path_drift = {
        "binding-repo-path-mismatch",
        "retention-repo-path-mismatch",
    }
    mode_bound = (
        mode == "branch_rename" and drift == branch_drift
    ) or (
        mode == "repo_path_canonicalization"
        and isinstance(drift, list)
        and bool(drift)
        and set(drift).issubset(repo_path_drift)
    )
    if not mode_bound:
        raise GripActionError(
            "checkout identity rebind preview exceeded one supported identity drift mode"
        )
    if (
        checkout.get("dirty") is not False
        or not isinstance(coordination, dict)
        or coordination.get("blocking") is not False
    ):
        raise GripActionError("checkout identity rebind preview is not clean and uncoordinated")
    if (
        not isinstance(remote, dict)
        or remote.get("remote_secured") is not True
        or not isinstance(lineage, dict)
        or lineage.get("recorded_head_is_ancestor") is not True
    ):
        raise GripActionError("checkout identity rebind preview lacks remote and identity proof")
    if (
        not isinstance(target, dict)
        or target.get("repo_path") != checkout.get("repo_path")
        or target.get("expected_head") != checkout.get("head")
        or target.get("expected_branch") != checkout.get("branch")
        or not _is_sha256_hex(snapshot)
        or type(observed) is not int
        or not isinstance(confirmation, str)
        or not confirmation.endswith(str(snapshot))
    ):
        raise GripActionError("checkout identity rebind preview lacks exact snapshot binding")
    _check(receipt, "checkout-key-bound", "pass", checkout_key)
    _check(
        receipt,
        "identity-drift-mode-bound",
        "pass",
        f"{mode}:{','.join(drift)}",
    )
    _check(receipt, "clean-uncoordinated", "pass", "clean=true blocking=false")
    _check(
        receipt,
        "remote-and-identity-proven",
        "pass",
        f"{mode}:{lineage.get('recorded_head')}",
    )
    _check(receipt, "snapshot-bound", "pass", f"{snapshot}@{observed}")
    return {**output, "receipt_status": "passed"}


def _run_checkout_binding_identity_rebind_apply(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    import grabowski_checkouts

    checkout_key = _string_parameter(parameters, "checkout_key")
    owner_id = _string_parameter(parameters, "owner_id")
    expected_snapshot = _string_parameter(parameters, "expected_snapshot_sha256")
    confirmation = _string_parameter(parameters, "confirmation")
    observed = parameters.get("preview_created_at_unix")
    if not _is_sha256_hex(expected_snapshot):
        raise GripPreflightError("expected_snapshot_sha256 must be a SHA-256 digest")
    if type(observed) is not int or observed < 0:
        raise GripPreflightError("preview_created_at_unix must be a non-negative integer")
    try:
        output = grabowski_checkouts.grabowski_checkout_binding_identity_rebind_apply(
            checkout_key, owner_id, expected_snapshot, observed, confirmation
        )
    except (ValueError, PermissionError) as exc:
        raise GripPreflightError(str(exc)) from exc
    except RuntimeError as exc:
        lifecycle = grabowski_checkouts._lifecycle_bindings([checkout_key]).get(checkout_key)
        retention = grabowski_checkouts._retention_records([checkout_key]).get(checkout_key)
        identity_rows_agree = (
            isinstance(lifecycle, dict)
            and isinstance(retention, dict)
            and lifecycle.get("owner_id") == owner_id
            and retention.get("owner_id") == owner_id
            and lifecycle.get("repo_path") == retention.get("repo_path")
            and lifecycle.get("expected_head") == retention.get("expected_head")
            and lifecycle.get("expected_branch") == retention.get("expected_branch")
        )
        _check(receipt, "checkout-key-bound", "pass", checkout_key)
        _check(receipt, "snapshot-cas-bound", "pass", expected_snapshot)
        _check(receipt, "retention-live-revalidated", "skip", "apply outcome requires authoritative readback")
        _check(receipt, "identity-only-effect", "skip", "apply outcome requires authoritative readback")
        _check(
            receipt,
            "target-identity-converged",
            "skip",
            f"identity_rows_agree={str(identity_rows_agree).lower()}",
        )
        return {
            "schema_version": 1,
            "kind": "checkout_binding_identity_rebind_grip_outcome",
            "status": "outcome_unknown",
            "checkout_key": checkout_key,
            "effect_started": True,
            "readback_required": True,
            "identity_rows_agree": identity_rows_agree,
            "apply_error_type": type(exc).__name__,
            "receipt_status": "blocked",
            "decision": "blocked",
            "blocked_reasons": ["checkout_binding_identity_rebind_readback_required"],
            "does_not_establish": [
                "target identity",
                "audit completion",
                "retry authority",
                "archive or cleanup authority",
            ],
        }
    before = output.get("before")
    after = output.get("after")
    audit = output.get("audit")
    target = output.get("target_identity")
    mode = output.get("rebind_mode")
    if (
        output.get("kind") != "checkout_binding_identity_rebind_result"
        or output.get("status") != "applied"
        or output.get("snapshot_sha256") != expected_snapshot
        or mode not in {"branch_rename", "repo_path_canonicalization"}
        or not isinstance(target, dict)
    ):
        raise GripActionError("checkout identity rebind apply returned an invalid result")
    if not isinstance(before, dict) or not isinstance(after, dict) or not isinstance(audit, dict):
        raise GripActionError("checkout identity rebind apply lacks before/after/audit evidence")
    before_lifecycle = before.get("lifecycle")
    before_retention = before.get("retention")
    after_lifecycle = after.get("lifecycle")
    after_retention = after.get("retention")
    if (
        not isinstance(before_lifecycle, dict)
        or not isinstance(before_retention, dict)
        or not isinstance(after_lifecycle, dict)
        or not isinstance(after_retention, dict)
        or before_lifecycle.get("owner_id") != owner_id
        or before_retention.get("owner_id") != owner_id
        or before_lifecycle.get("expected_head") != before_retention.get("expected_head")
        or before_lifecycle.get("expected_branch") != before_retention.get("expected_branch")
        or after_lifecycle.get("owner_id") != owner_id
        or after_retention.get("owner_id") != owner_id
        or after_lifecycle.get("repo_path") != after_retention.get("repo_path")
        or after_lifecycle.get("repo_path") != target.get("repo_path")
        or after_lifecycle.get("expected_head") != after_retention.get("expected_head")
        or after_lifecycle.get("expected_head") != target.get("expected_head")
        or after_lifecycle.get("expected_branch") != after_retention.get("expected_branch")
        or after_lifecycle.get("expected_branch") != target.get("expected_branch")
        or after_lifecycle.get("phase") != before_lifecycle.get("phase")
    ):
        raise GripActionError("checkout identity rebind apply did not converge one bounded identity update")
    if mode == "branch_rename":
        if (
            after_lifecycle.get("expected_head") == before_lifecycle.get("expected_head")
            or after_lifecycle.get("expected_branch") == before_lifecycle.get("expected_branch")
            or audit.get("effects")
            != [
                "lifecycle_expected_identity_update",
                "retention_expected_identity_update",
            ]
        ):
            raise GripActionError("checkout branch identity rebind exceeded its bounded effect")
    else:
        if (
            after_lifecycle.get("expected_head") != before_lifecycle.get("expected_head")
            or after_retention.get("expected_head") != before_retention.get("expected_head")
            or after_lifecycle.get("expected_branch") != before_lifecycle.get("expected_branch")
            or after_retention.get("expected_branch") != before_retention.get("expected_branch")
            or (
                before_lifecycle.get("repo_path") == target.get("repo_path")
                and before_retention.get("repo_path") == target.get("repo_path")
            )
        ):
            raise GripActionError("checkout repo-path identity rebind exceeded its bounded effect")
        expected_effects = []
        if before_lifecycle.get("repo_path") != target.get("repo_path"):
            expected_effects.append("lifecycle_repo_path_update")
        if before_retention.get("repo_path") != target.get("repo_path"):
            expected_effects.append("retention_repo_path_update")
        if not expected_effects or audit.get("effects") != expected_effects:
            raise GripActionError("checkout repo-path identity rebind effect list is not exact")
    _check(receipt, "checkout-key-bound", "pass", checkout_key)
    _check(receipt, "snapshot-cas-bound", "pass", expected_snapshot)
    _check(
        receipt,
        "retention-live-revalidated",
        "pass",
        str(after_retention.get("retention_until_unix")),
    )
    _check(receipt, "identity-only-effect", "pass", f"{mode}:{','.join(audit['effects'])}")
    _check(
        receipt,
        "target-identity-converged",
        "pass",
        f"{mode}:{after_lifecycle.get('repo_path')}:{after_lifecycle.get('expected_branch')}@{after_lifecycle.get('expected_head')}",
    )
    return {**output, "receipt_status": "passed"}


def _owner_handoff_parameters(parameters: dict[str, Any]) -> dict[str, Any]:
    expected_head = _sha_parameter(parameters, "expected_head").lower()
    if len(expected_head) != 40:
        raise GripPreflightError("expected_head must be a 40 character Git commit SHA")
    expected_branch = parameters.get("expected_branch")
    if expected_branch is not None:
        if not isinstance(expected_branch, str) or not expected_branch.strip():
            raise GripPreflightError("expected_branch must be null or a non-empty string")
        expected_branch = expected_branch.strip()
    return {
        "repo": _string_parameter(parameters, "repo"),
        "checkout_path": _string_parameter(parameters, "checkout_path"),
        "source_lifecycle_owner_id": _string_parameter(parameters, "source_lifecycle_owner_id"),
        "source_retention_owner_id": _string_parameter(parameters, "source_retention_owner_id"),
        "target_owner_id": _string_parameter(parameters, "target_owner_id"),
        "expected_head": expected_head,
        "expected_branch": expected_branch,
    }


def _run_checkout_owner_handoff_preview(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    import grabowski_checkouts

    args = _owner_handoff_parameters(parameters)
    try:
        output = grabowski_checkouts.checkout_owner_handoff_preview(**args)
    except (ValueError, PermissionError, RuntimeError, OSError) as exc:
        raise GripPreflightError(str(exc)) from exc
    checkout = output.get("checkout")
    owners = output.get("owners")
    coordination = output.get("coordination")
    snapshot_sha256 = output.get("snapshot_sha256")
    if (
        not isinstance(checkout, dict)
        or checkout.get("checkout_path") != args["checkout_path"]
        or checkout.get("head") != args["expected_head"]
        or not isinstance(owners, dict)
        or owners.get("target_owner_id") != args["target_owner_id"]
    ):
        raise GripActionError("checkout owner handoff preview identity mismatch")
    if output.get("allowed_drift_reasons") != ["binding-retention-owner-mismatch"]:
        raise GripActionError("checkout owner handoff preview exceeded owner-only drift")
    if (
        checkout.get("dirty") is not False
        or not isinstance(coordination, dict)
        or coordination.get("blocking") is not False
    ):
        raise GripActionError("checkout owner handoff preview is not clean and uncoordinated")
    if not _is_sha256_hex(snapshot_sha256) or type(output.get("observed_at_unix")) is not int:
        raise GripActionError("checkout owner handoff preview lacks exact snapshot binding")
    _check(receipt, "exact-checkout-bound", "pass", str(checkout["checkout_key"]))
    _check(receipt, "owner-drift-only", "pass", "binding-retention-owner-mismatch")
    _check(receipt, "clean-uncoordinated", "pass", "clean=true blocking=false")
    _check(receipt, "snapshot-bound", "pass", str(snapshot_sha256))
    return {**output, "receipt_status": "passed"}


def _run_checkout_owner_handoff_apply(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    import grabowski_checkouts

    args = _owner_handoff_parameters(parameters)
    expected_snapshot_sha256 = _string_parameter(parameters, "expected_snapshot_sha256")
    confirmation = _string_parameter(parameters, "confirmation")
    observed_at = parameters.get("preview_created_at_unix")
    if not _is_sha256_hex(expected_snapshot_sha256):
        raise GripPreflightError("expected_snapshot_sha256 must be a SHA-256 digest")
    if type(observed_at) is not int or observed_at < 0:
        raise GripPreflightError("preview_created_at_unix must be a non-negative integer")
    try:
        output = grabowski_checkouts.checkout_owner_handoff_apply(
            **args,
            expected_snapshot_sha256=expected_snapshot_sha256,
            preview_created_at_unix=observed_at,
            confirmation=confirmation,
        )
    except (ValueError, PermissionError) as exc:
        raise GripPreflightError(str(exc)) from exc
    except RuntimeError as exc:
        _check(receipt, "exact-checkout-bound", "pass", args["checkout_path"])
        _check(receipt, "snapshot-cas-bound", "pass", expected_snapshot_sha256)
        _check(receipt, "owner-drift-only", "skip", "post-error state requires readback")
        _check(receipt, "ownership-converged", "skip", "post-error state requires readback")
        _check(receipt, "no-cleanup-effect", "skip", "post-error state requires readback")
        return {
            "schema_version": 1,
            "kind": "checkout_owner_handoff_grip_outcome",
            "status": "outcome_unknown",
            "effect_started": True,
            "readback_required": True,
            "required_readback": [f"checkout_binding_reconciliation:{args['repo']}"],
            "apply_error_type": type(exc).__name__,
            "receipt_status": "blocked",
            "decision": "blocked",
            "blocked_reasons": ["checkout_owner_handoff_readback_required"],
            "does_not_establish": ["mutation absence", "ownership convergence", "retry authority"],
        }
    before = output.get("before")
    after = output.get("after")
    if not isinstance(before, dict) or not isinstance(after, dict):
        raise GripActionError("checkout owner handoff lacks before/after state")
    before_lifecycle = before.get("lifecycle")
    before_retention = before.get("retention")
    after_lifecycle = after.get("lifecycle")
    after_retention = after.get("retention")
    target = args["target_owner_id"]
    if (
        not isinstance(before_lifecycle, dict)
        or not isinstance(before_retention, dict)
        or before_lifecycle.get("owner_id") == before_retention.get("owner_id")
        or not isinstance(after_lifecycle, dict)
        or not isinstance(after_retention, dict)
        or after_lifecycle.get("owner_id") != target
        or after_retention.get("owner_id") != target
    ):
        raise GripActionError("checkout owner handoff did not converge exact ownership")
    audit = output.get("audit")
    if (
        not isinstance(audit, dict)
        or audit.get("effects") != ["lifecycle_owner_update"]
    ):
        raise GripActionError("checkout owner handoff exceeded lifecycle-owner-only effect")
    _check(receipt, "exact-checkout-bound", "pass", args["checkout_path"])
    _check(receipt, "snapshot-cas-bound", "pass", expected_snapshot_sha256)
    _check(receipt, "owner-drift-only", "pass", "binding-retention-owner-mismatch")
    _check(receipt, "ownership-converged", "pass", target)
    _check(receipt, "no-cleanup-effect", "pass", "owner fields only")
    return {**output, "receipt_status": "passed"}


def _run_post_merge_sync(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    target = _string_parameter(parameters, "target_branch")
    dry_run = parameters.get("dry_run", True)
    if dry_run is not True:
        _check(receipt, "dry_run_only", "fail", "post-merge-sync foundation grip is dry-run only")
        raise GripPreflightError("post-merge-sync is dry-run only in GRIP-001")
    _check(receipt, "dry_run_only", "pass", "no mutation will be executed")
    physical_identity = _physical_checkout_identity(parameters)
    orientation = _run_repo_orient(spec, parameters, receipt, runner)
    commands = [
        ["git", "fetch", "origin"],
        ["git", "switch", target],
        ["git", "pull", "--ff-only"],
    ]
    return {
        "dry_run": True,
        "orientation": orientation,
        "target_branch": target,
        "expected_physical_identity_sha256": physical_identity[
            "physical_identity_sha256"
        ],
        "planned_commands": commands,
    }


def _run_post_merge_sync_apply(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    import grabowski_post_merge_sync_apply as sync_apply

    lifecycle = parameters.get("lifecycle")
    if "lifecycle" in parameters and (
        lifecycle != sync_apply.OPERATOR_ENTRY_LIFECYCLE
        or set(parameters) - (set(spec.required_parameters) | {"remote", "lifecycle"})
    ):
        raise GripPreflightError("unsupported or ambiguous source-sync lifecycle")

    expected_physical_identity_sha256 = _string_parameter(
        parameters, "expected_physical_identity_sha256"
    )
    if (
        re.fullmatch(r"[0-9a-f]{64}", expected_physical_identity_sha256)
        is None
    ):
        _check(
            receipt,
            "physical-checkout-bound",
            "fail",
            "expected physical identity digest is invalid",
        )
        raise GripPreflightError(
            "expected_physical_identity_sha256 must be a lowercase SHA-256 digest"
        )
    try:
        physical_identity = _physical_checkout_identity(parameters)
    except GripPreflightError as exc:
        _check(
            receipt,
            "physical-checkout-bound",
            "fail",
            str(exc),
        )
        raise
    if (
        physical_identity.get("physical_identity_sha256")
        != expected_physical_identity_sha256
    ):
        _check(
            receipt,
            "physical-checkout-bound",
            "fail",
            "repository physical identity differs from the bound intent",
        )
        raise GripPreflightError(
            "repository physical identity does not match expected_physical_identity_sha256"
        )

    repo = _repo_path(parameters)
    target_branch = _short_branch_name(parameters, "target_branch")
    expected_local_head = _sha_parameter(
        parameters, "expected_local_head"
    ).lower()
    expected_remote_head = _sha_parameter(
        parameters, "expected_remote_head"
    ).lower()
    confirmation = _string_parameter(parameters, "confirmation")
    remote = parameters.get("remote", "origin")
    if (
        not isinstance(remote, str)
        or remote in {"", ".", ".."}
        or REMOTE_NAME_RE.fullmatch(remote) is None
    ):
        raise GripPreflightError("remote must be one configured remote name")

    remote_target = _validate_remote_materialization_target(
        repo, remote, receipt, runner
    )

    if lifecycle is not None:
        try:
            sync_apply.validate_operator_entry_lifecycle(
                repo=repo, target_branch=target_branch, remote=remote, remote_target=remote_target,
            )
        except sync_apply.PostMergeSyncApplyError as exc:
            raise GripPreflightError(str(exc)) from exc

    def remote_head_reader(stage: str, effect_started: bool) -> str:
        return _remote_materialization_head(
            repo,
            remote_target,
            target_branch,
            receipt,
            runner,
            f"post_merge_sync_remote_{stage}",
            expected_remote_head,
            effect_started=effect_started,
        )

    try:
        output = sync_apply.apply(
            repo=repo,
            target_branch=target_branch,
            expected_local_head=expected_local_head,
            expected_remote_head=expected_remote_head,
            expected_physical_identity_sha256=expected_physical_identity_sha256,
            remote=remote,
            remote_target=remote_target,
            confirmation=confirmation,
            runner=runner,
            remote_head_reader=remote_head_reader,
            pinned_target_factory=_remote_materialization_pinned_target,
        )
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise GripPreflightError(str(exc)) from exc

    state = str(output.get("state") or "unknown")
    physical_bad = (
        state in {
            "invalid_physical_checkout_identity",
            "physical_checkout_identity_unreadable",
            "physical_checkout_identity_mismatch",
            "physical_checkout_identity_drift_before_replay_success",
            "physical_checkout_identity_drift_after_lease",
            "physical_checkout_identity_drift_final",
            "bound_checkout_release_failed",
        }
        or output.get("bound_checkout_release_failed") is True
    )
    _check(
        receipt,
        "physical-checkout-bound",
        "fail"
        if physical_bad
        else (
            "pass"
            if output.get("physical_identity_verified") is True
            else "skip"
        ),
        state,
    )
    before_snapshot = state in {
        "invalid_physical_checkout_identity",
        "physical_checkout_identity_unreadable",
        "physical_checkout_identity_mismatch",
        "unsupported_target_branch",
        "confirmation_mismatch",
        "invalid_bound_heads",
        "invalid_remote",
    }
    blocked_canonical = state in {
        "unsupported_target_branch",
        "canonical_checkout_mismatch",
    }
    canonical_status = (
        "fail"
        if blocked_canonical
        else ("skip" if before_snapshot else "pass")
    )
    _check(
        receipt,
        "protected-canonical-checkout",
        canonical_status,
        state,
    )
    blocked_preimage = state in {
        "dirty_checkout",
        "local_head_mismatch",
        "upstream_mismatch",
        "local_preimage_commit_unreadable",
        "preimage_drift_after_lease",
        "lease_preimage_drift",
    }
    preimage_status = (
        "fail"
        if blocked_preimage
        else (
            "pass"
            if output.get("preimage_verified") is True
            else "skip"
        )
    )
    _check(
        receipt,
        "clean-exact-preimage",
        preimage_status,
        state,
    )
    remote_bad = state in {
        "remote_read_failed",
        "remote_head_mismatch",
        "remote_read_failed_after_lease",
        "remote_head_drift_after_lease",
        "effect_confirmed_remote_drift",
        "effect_confirmed_remote_unreadable",
    }
    remote_bound_observed = output.get("remote_head_bound_observed")
    if remote_bound_observed is None:
        # Compatibility for older/mocked outputs. The acceptance gate proves
        # one exact bound observation; it does not claim a later external
        # remote remained unchanged after subsequent local verification.
        remote_bound_observed = output.get("remote_head_verified")
    remote_status = (
        "fail"
        if remote_bad
        else (
            "pass"
            if remote_bound_observed is True
            else "skip"
        )
    )
    _check(
        receipt,
        "remote-head-bound",
        remote_status,
        str(output.get("remote_head") or expected_remote_head),
    )
    fast_forward_status = (
        "fail"
        if state == "non_fast_forward"
        else (
            "pass"
            if output.get("fast_forward_verified") is True
            else "skip"
        )
    )
    _check(
        receipt,
        "fast-forward-only",
        fast_forward_status,
        state,
    )
    serialization_attempted = bool(output.get("resource_keys"))
    serialization_status = (
        "pass"
        if output.get("serialization_verified") is True
        else ("fail" if serialization_attempted else "skip")
    )
    _check(
        receipt,
        "worktree-common-dir-branch-serialized",
        serialization_status,
        state,
    )
    branch_cas = output.get("branch_cas_started") is True
    final_verified = output.get("post_state_verified") is True
    _check(
        receipt,
        "branch-ref-cas",
        "pass"
        if branch_cas and final_verified
        else ("skip" if not branch_cas else "fail"),
        state,
    )
    _check(
        receipt,
        "post-state-verified",
        "pass"
        if final_verified
        else ("skip" if not output.get("effect_started") else "fail"),
        state,
    )
    fail_closed = (
        state != "outcome_unknown"
        or (
            output.get("retry_authorized") is False
            and output.get("readback_required") is True
        )
    )
    _check(
        receipt,
        "outcome-unknown-fail-closed",
        "pass" if fail_closed else "fail",
        f"state={state}; retry_authorized={output.get('retry_authorized')}",
    )
    if lifecycle is not None:
        git_status = output.get("receipt_status")
        output["git_sync_receipt_status"] = git_status
        output["git_sync_state"] = state
        output["git_sync_effect_started"] = output.get("effect_started") is True
        output["git_sync_post_state_verified"] = final_verified
        if git_status == "passed" and final_verified:
            projection = sync_apply.converge_operator_entry(
                repo=repo, expected_remote_head=expected_remote_head,
                expected_physical_identity_sha256=expected_physical_identity_sha256,
                remote_target=remote_target, runner=runner, remote_head_reader=remote_head_reader,
            )
            output["operator_entry_lifecycle"] = projection
            output["receipt_status"] = projection["status"]
            output["effect_started"] = (
                output["git_sync_effect_started"] or projection.get("effect_started") is True
            )
            output["post_state_verified"] = (
                projection["status"] == "passed" and projection.get("post_state_verified") is True
            )
            if projection["status"] != "passed":
                output["state"] = (
                    "outcome_unknown" if projection["state"] == "outcome_unknown"
                    else "operator_entry_lifecycle_blocked"
                )
                output["retry_authorized"] = False
                output["readback_required"] = (
                    projection.get("readback_required") is True
                    or projection.get("lease_cleanup_required") is True
                )
                output["next_action"] = (
                    "read back the installed projections and exact lease state; "
                    "use a fresh explicit lifecycle intent only after reconciliation"
                )
            _check(receipt, "operator-entry-lifecycle", "pass" if projection["status"] == "passed" else "fail", projection["state"])
        else:
            output["operator_entry_lifecycle"] = {"status": "blocked", "state": "git_sync_not_verified", "effect_started": False}
            _check(receipt, "operator-entry-lifecycle", "skip", "Git synchronization not verified")
    return output


def _reject_branch_publish_configuration(
    repo: Path,
    remote: str,
    receipt: Receipt,
    runner: CommandRunner,
) -> None:
    escaped_remote = re.escape(remote)
    pattern = (
        rf"^(remote\.{escaped_remote}\.(push|pushurl|mirror|receivepack)"
        rf"|push\.(pushoption|followtags|gpgsign|recursesubmodules))$"
    )
    result = _git_optional(repo, runner, ["config", "--get-regexp", pattern])
    returncode = int(result.get("returncode", 1))
    stdout = str(result.get("stdout", "")).strip()
    if returncode == 1 and not stdout:
        _check(receipt, "push_configuration", "pass", "no semantic push configuration")
        return
    if returncode != 0:
        _check(receipt, "push_configuration", "fail", "git config query failed")
        raise GripPreflightError("branch-publish could not verify Git push configuration")
    if stdout:
        _check(receipt, "push_configuration", "fail", "semantic push configuration present")
        raise GripPreflightError(
            "branch-publish refuses repository or user configuration that can alter push semantics"
        )
    _check(receipt, "push_configuration", "pass", "no semantic push configuration")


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


def _validate_branch_publish_remote_target(
    repo: Path,
    remote: str,
    receipt: Receipt,
    runner: CommandRunner,
) -> None:
    configured = _git_optional(repo, runner, ["config", "--get-all", f"remote.{remote}.url"])
    configured_urls = (
        str(configured.get("stdout", "")).splitlines()
        if int(configured.get("returncode", 1)) == 0
        else []
    )
    if len(configured_urls) != 1:
        _check(receipt, "push_remote_target", "fail", "configured_url_count_not_one")
        raise GripPreflightError(
            "branch-publish requires exactly one configured URL for the selected remote"
        )
    effective = _git_optional(repo, runner, ["remote", "get-url", "--push", "--all", remote])
    effective_urls = (
        str(effective.get("stdout", "")).splitlines()
        if int(effective.get("returncode", 1)) == 0
        else []
    )
    if len(effective_urls) != 1:
        _check(receipt, "push_remote_target", "fail", "effective_url_count_not_one")
        raise GripPreflightError(
            "branch-publish requires exactly one effective URL for the selected remote"
        )
    configured_identity = _remote_target_identity(configured_urls[0])
    effective_identity = _remote_target_identity(effective_urls[0])
    if configured_identity is None or effective_identity is None:
        _check(receipt, "push_remote_target", "fail", "unsupported_network_target")
        raise GripPreflightError("branch-publish requires a supported network target")
    if not effective_identity[3]:
        _check(receipt, "push_remote_target", "fail", "effective_target_not_ssh")
        raise GripPreflightError("branch-publish requires one effective SSH remote target")
    same_repository = effective_identity[:2] == configured_identity[:2]
    configured_ssh_user = configured_identity[2] if configured_identity[3] else ""
    effective_ssh_user = effective_identity[2]
    same_user_contract = (
        effective_ssh_user == configured_ssh_user
        if configured_identity[3]
        else effective_ssh_user in {"", "git"}
    )
    if not same_repository or not same_user_contract:
        _check(receipt, "push_remote_target", "fail", "url_rewrite_changed_identity")
        raise GripPreflightError(
            "branch-publish refuses URL rewrite configuration that changes the push target"
        )
    detail = "identity_preserving_ssh_rewrite" if effective_urls[0] != configured_urls[0] else "single_ssh_target"
    _check(receipt, "push_remote_target", "pass", detail)


def _run_branch_publish(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    branch = _short_branch_name(parameters, "branch")
    expected_head = _sha_parameter(parameters, "expected_head")
    remote = parameters.get("remote", "origin")
    if not isinstance(remote, str) or not remote.strip():
        raise GripPreflightError("remote parameter must be a non-empty string")
    remote = remote.strip()
    if remote in {".", ".."} or not REMOTE_NAME_RE.fullmatch(remote):
        raise GripPreflightError("remote parameter must be a configured remote name")
    protected = parameters.get("protected_branches", ["main", "master"])
    if not isinstance(protected, list) or not all(isinstance(item, str) for item in protected):
        raise GripPreflightError("protected_branches must be a list of strings")
    effective_protected = INTRINSIC_PROTECTED_BRANCHES | set(protected)
    if branch in effective_protected:
        _check(receipt, "protected_branch", "fail", f"branch={branch}")
        raise GripPreflightError("branch-publish refuses protected branches")
    _check(receipt, "protected_branch", "pass", f"branch={branch}")
    repo = _repo_path(parameters)
    _reject_branch_publish_configuration(repo, remote, receipt, runner)
    _validate_branch_publish_remote_target(repo, remote, receipt, runner)
    orientation = _run_repo_orient(spec, parameters, receipt, runner)
    if orientation["branch"] != branch:
        _check(
            receipt,
            "publish_branch",
            "fail",
            f"actual={orientation['branch']} target={branch}",
        )
        raise GripPreflightError(
            f"branch mismatch: actual={orientation['branch']} target={branch}"
        )
    _check(receipt, "publish_branch", "pass", branch)
    if orientation["head"] != expected_head:
        _check(
            receipt,
            "expected_head",
            "fail",
            f"actual={orientation['head']} expected={expected_head}",
        )
        raise GripPreflightError(
            f"expected_head mismatch: actual={orientation['head']} expected={expected_head}"
        )
    _check(receipt, "expected_head", "pass", expected_head)
    allow_dirty = bool(parameters.get("allow_dirty", False))
    if orientation["dirty"] and not allow_dirty:
        _check(receipt, "clean_worktree", "fail", "dirty worktree")
        raise GripPreflightError("branch-publish requires a clean worktree unless allow_dirty=true")
    _check(receipt, "clean_worktree", "pass" if not orientation["dirty"] else "warn", "clean" if not orientation["dirty"] else "allow_dirty=true")
    def publish(*, managed: bool = False, skip_push: bool = False) -> dict[str, Any]:
        ref = f"refs/heads/{branch}"
        push = {} if skip_push else _git(
            repo=Path(orientation["root"]),
            runner=runner,
            argv=[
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
                "push",
                "--set-upstream",
                remote,
                f"{expected_head if managed else 'HEAD'}:refs/heads/{branch}",
            ],
        )
        remote_result = _git(repo=Path(orientation["root"]), runner=runner, argv=["ls-remote", remote, ref])
        remote_line = str(remote_result.get("stdout", "")).splitlines()[0] if remote_result.get("stdout") else ""
        remote_head = remote_line.split()[0] if remote_line.split() else ""
        if remote_head != expected_head:
            _check(receipt, "remote_head", "fail", f"actual={remote_head} expected={expected_head}")
            raise GripActionError("remote head did not match expected_head after push")
        _check(receipt, "remote_head", "pass", remote_head)
        if managed:
            # A raw object refspec binds the actual push to the journaled commit.
            # Git cannot infer a local branch to track from that refspec. Restore
            # native upstream configuration only after exact remote/head readback.
            local_head = _git(Path(orientation["root"]), runner, ["rev-parse", "--verify", "HEAD"])
            local_branch = _git(Path(orientation["root"]), runner, ["symbolic-ref", "--short", "HEAD"])
            if (str(local_head.get("stdout", "")).strip() != expected_head
                    or str(local_branch.get("stdout", "")).strip() != branch):
                raise GripActionError("managed publication local head changed before upstream configuration")
            for key, value in ((f"branch.{branch}.remote", remote), (f"branch.{branch}.merge", ref)):
                configured = _git_optional(Path(orientation["root"]), runner, ["config", "--get-all", key])
                if (int(configured.get("returncode", 1)) != 0
                        or str(configured.get("stdout", "")).splitlines() != [value]):
                    _git(Path(orientation["root"]), runner, ["config", "--local", "--replace-all", key, value])
        upstream_result = _git_optional(
            repo=Path(orientation["root"]),
            runner=runner,
            argv=["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"],
        )
        upstream = (
            str(upstream_result.get("stdout", "")).strip()
            if int(upstream_result.get("returncode", 1)) == 0
            else ""
        )
        expected_upstream = f"{remote}/{branch}"
        if not upstream:
            # git push --set-upstream writes branch.* configuration even when the
            # remote-tracking ref has not been locally fetched yet. The remote SHA
            # has already been checked against expected_head above, so fall back
            # only to exact local branch.remote + branch.merge config identities.
            configured_remote = _git_optional(
                repo=Path(orientation["root"]),
                runner=runner,
                argv=["config", "--get-all", f"branch.{branch}.remote"],
            )
            configured_merge = _git_optional(
                repo=Path(orientation["root"]),
                runner=runner,
                argv=["config", "--get-all", f"branch.{branch}.merge"],
            )
            remote_values = str(configured_remote.get("stdout", "")).splitlines()
            merge_values = str(configured_merge.get("stdout", "")).splitlines()
            if (
                int(configured_remote.get("returncode", 1)) == 0
                and int(configured_merge.get("returncode", 1)) == 0
                and remote_values == [remote]
                and merge_values == [ref]
            ):
                upstream = expected_upstream
        if upstream != expected_upstream:
            _check(
                receipt,
                "upstream",
                "fail",
                "upstream_readback_failed"
                if not upstream
                else f"actual={upstream} expected={expected_upstream}",
            )
            raise GripActionError("branch-publish did not establish expected upstream")
        _check(receipt, "upstream", "pass", upstream)
        return {
            "branch": branch,
            "head": expected_head,
            "remote": remote,
            "ref": ref,
            "remote_head": remote_head,
            "upstream": upstream,
            "push_stdout": push.get("stdout", ""),
            "push_stderr": push.get("stderr", ""),
        }

    from grabowski_work_acquire import serialize_controller_branch_publication
    return serialize_controller_branch_publication(
        Path(orientation["root"]), branch, expected_head, remote, publish,
    )


def _open_pr_from_stdout(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, list):
        raise GripActionError("unexpected PR lookup output")
    if len(value) > 1:
        raise GripActionError("multiple open PRs found for branch")
    if not value:
        return None
    item = value[0]
    if not isinstance(item, dict):
        raise GripActionError("unexpected PR lookup item")
    return item



def _validate_remote_materialization_target(
    repo: Path,
    remote: str,
    receipt: Receipt,
    runner: CommandRunner,
) -> str:
    configured = _git_optional(
        repo, runner, ["config", "--get-all", f"remote.{remote}.url"]
    )
    configured_urls = (
        str(configured.get("stdout", "")).splitlines()
        if int(configured.get("returncode", 1)) == 0
        else []
    )
    effective = _git_optional(repo, runner, ["remote", "get-url", "--all", remote])
    effective_urls = (
        str(effective.get("stdout", "")).splitlines()
        if int(effective.get("returncode", 1)) == 0
        else []
    )
    if len(configured_urls) != 1 or len(effective_urls) != 1:
        _check(receipt, "fetch_remote_target", "fail", "remote_url_count_not_one")
        raise GripPreflightError(
            "remote-head-materialize requires exactly one configured and effective remote URL"
        )
    rewrite_config = _git_optional(
        repo,
        runner,
        ["config", "--get-regexp", r"^url\..*\.insteadof$"],
    )
    rewrite_returncode = int(rewrite_config.get("returncode", 1))
    if rewrite_returncode not in {0, 1}:
        _check(receipt, "fetch_remote_target", "fail", "url_rewrite_query_failed")
        raise GripPreflightError(
            "remote-head-materialize could not verify URL rewrite configuration"
        )
    effective_url = effective_urls[0]
    if rewrite_returncode == 0:
        for line in str(rewrite_config.get("stdout", "")).splitlines():
            parts = line.split(maxsplit=1)
            if len(parts) != 2 or not parts[1]:
                _check(
                    receipt,
                    "fetch_remote_target",
                    "fail",
                    "malformed_url_rewrite_configuration",
                )
                raise GripPreflightError(
                    "remote-head-materialize found malformed URL rewrite configuration"
                )
            if effective_url.startswith(parts[1]):
                _check(
                    receipt,
                    "fetch_remote_target",
                    "fail",
                    "chained_url_rewrite",
                )
                raise GripPreflightError(
                    "remote-head-materialize refuses a chained URL rewrite of the validated network target"
                )
    configured_identity = _remote_target_identity(configured_urls[0])
    effective_identity = _remote_target_identity(effective_urls[0])
    if configured_identity is None or effective_identity is None:
        _check(receipt, "fetch_remote_target", "fail", "unsupported_network_target")
        raise GripPreflightError(
            "remote-head-materialize requires one supported network remote target"
        )
    if not effective_identity[3]:
        _check(receipt, "fetch_remote_target", "fail", "effective_target_not_ssh")
        raise GripPreflightError(
            "remote-head-materialize requires one effective SSH remote target"
        )
    same_repository = effective_identity[:2] == configured_identity[:2]
    if configured_identity[3] and effective_identity[3]:
        same_user = effective_identity[2] == configured_identity[2]
    elif effective_identity[3]:
        same_user = effective_identity[2] in {"", "git"}
    else:
        same_user = True
    if not same_repository or not same_user:
        _check(receipt, "fetch_remote_target", "fail", "url_rewrite_changed_identity")
        raise GripPreflightError(
            "remote-head-materialize refuses URL rewriting that changes remote identity"
        )
    _check(
        receipt,
        "fetch_remote_target",
        "pass",
        "identity_preserving_rewrite"
        if configured_urls[0] != effective_urls[0]
        else "single_network_target",
    )
    return effective_urls[0]


def _remote_materialization_pinned_target(remote_target: str) -> tuple[str, str]:
    pinned = f"grabowski-pinned-{os.urandom(16).hex()}:"
    return pinned, f"url.{remote_target}.insteadOf={pinned}"


def _remote_materialization_head(
    repo: Path,
    remote: str,
    branch: str,
    receipt: Receipt,
    runner: CommandRunner,
    check_id: str,
    expected_head: str,
    *,
    effect_started: bool = False,
) -> str:
    ref = f"refs/heads/{branch}"
    failure = GripActionError if effect_started else GripPreflightError
    try:
        pinned_remote, pin_config = _remote_materialization_pinned_target(remote)
        result = _git_optional(
            repo,
            runner,
            [
                "-c",
                pin_config,
                "ls-remote",
                "--exit-code",
                pinned_remote,
                ref,
            ],
        )
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        _check(receipt, check_id, "fail", f"read_error={type(exc).__name__}")
        raise failure(
            "remote-head-materialize could not read the advertised remote branch"
        ) from exc
    try:
        returncode = int(result.get("returncode", 1)) if isinstance(result, dict) else 1
    except (TypeError, ValueError):
        returncode = 1
    if not isinstance(result, dict) or returncode != 0:
        _check(receipt, check_id, "fail", "remote_read_failed")
        raise failure(
            "remote-head-materialize could not read the advertised remote branch"
        )
    lines = [
        line for line in str(result.get("stdout", "")).splitlines() if line.strip()
    ]
    if len(lines) != 1:
        _check(receipt, check_id, "fail", f"match_count={len(lines)}")
        raise failure(
            "remote-head-materialize requires exactly one advertised remote branch"
        )
    parts = lines[0].split()
    head = parts[0].lower() if parts else ""
    advertised_ref = parts[1] if len(parts) > 1 else ""
    if (
        len(head) != len(expected_head)
        or re.fullmatch(r"[0-9a-f]+", head) is None
        or advertised_ref != ref
    ):
        _check(receipt, check_id, "fail", "malformed_remote_readback")
        raise failure(
            "remote-head-materialize could not bind the advertised remote head"
        )
    _check(receipt, check_id, "pass", head)
    return head


def _run_remote_head_materialize(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    import sqlite3
    from contextlib import contextmanager

    import grabowski_resources as resources
    import grabowski_work_acquire as work_acquire

    del spec
    repo = _repo_path(parameters)
    lane_id = _string_parameter(parameters, "lane_id")
    if re.fullmatch(r"[0-9a-f]{32}", lane_id) is None:
        raise GripPreflightError(
            "lane_id must be a 32-character lowercase hex Work Lane id"
        )
    expected_local_head = _sha_parameter(parameters, "expected_local_head").lower()
    expected_remote_head = _sha_parameter(parameters, "expected_remote_head").lower()
    if len(expected_local_head) != len(expected_remote_head):
        raise GripPreflightError(
            "remote-head-materialize bound heads must use one Git object format"
        )
    remote_branch = _short_branch_name(parameters, "remote_branch")
    protected_source = remote_branch in INTRINSIC_PROTECTED_BRANCHES
    source_role = parameters.get("source_role")
    if "source_role" in parameters and (
        source_role != "protected-base-object-only" or not protected_source
    ):
        raise GripPreflightError(
            "source_role must be protected-base-object-only for main/master only"
        )
    if protected_source and source_role != "protected-base-object-only":
        raise GripPreflightError(
            "remote-head-materialize refuses protected remote branches"
        )
    remote = parameters.get("remote", "origin")
    if (
        not isinstance(remote, str)
        or remote in {"", ".", ".."}
        or REMOTE_NAME_RE.fullmatch(remote) is None
    ):
        raise GripPreflightError("remote must be one configured remote name")

    try:
        lane = work_acquire._stored_lane_inputs(lane_id)
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        _check(receipt, "lane_binding", "fail", type(exc).__name__)
        raise GripPreflightError(
            "remote-head-materialize could not verify the durable Work Lane"
        ) from exc
    lane_path = Path(str(lane.get("target_path", ""))).expanduser().resolve(
        strict=False
    )
    lane_branch = str(lane.get("branch", ""))
    lane_owner = str(lane.get("lease_owner_id", ""))
    if (
        lane_path != repo
        or not lane_branch
        or lane_owner != f"lane:{lane_id}"
    ):
        _check(receipt, "lane_binding", "fail", "lane_identity_mismatch")
        raise GripPreflightError(
            "remote-head-materialize target does not match the Work Lane"
        )
    _check(receipt, "lane_binding", "pass", f"{lane_id}:{lane_branch}")
    if protected_source:
        if lane_branch in INTRINSIC_PROTECTED_BRANCHES:
            raise GripPreflightError(
                "protected base object import requires a non-protected writer lane"
            )
        _check(receipt, "protected_source_object_only", "pass", remote_branch)

    resource_keys = lane.get("resource_keys")
    if (
        not isinstance(resource_keys, list)
        or not resource_keys
        or not all(isinstance(item, str) and item for item in resource_keys)
    ):
        raise GripPreflightError(
            "remote-head-materialize requires the exact Work Lane resource set"
        )
    def lane_lease_snapshots(
        check_id: str, *, effect_started: bool = False
    ) -> list[dict[str, Any]]:
        message = (
            "remote-head-materialize requires every Work Lane resource lease "
            "to be live, lane-owned and readable"
        )
        try:
            live = resources.inspect_resources(resource_keys)
        except (
            OSError,
            PermissionError,
            RuntimeError,
            TypeError,
            ValueError,
            sqlite3.Error,
        ) as exc:
            _check(receipt, check_id, "fail", type(exc).__name__)
            if effect_started:
                raise GripActionError(message) from exc
            raise GripPreflightError(message) from exc
        if (
            not isinstance(live, dict)
            or not all(isinstance(key, str) for key in live)
            or not all(isinstance(value, dict) for value in live.values())
        ):
            _check(receipt, check_id, "fail", "invalid_resource_snapshot")
            if effect_started:
                raise GripActionError(message)
            raise GripPreflightError(message)
        missing = sorted(set(resource_keys) - set(live))
        foreign = sorted(
            key
            for key, value in live.items()
            if value.get("owner_id") != lane_owner
        )
        if missing or foreign:
            _check(
                receipt,
                check_id,
                "fail",
                f"missing={len(missing)} foreign={len(foreign)}",
            )
            if effect_started:
                raise GripActionError(message)
            raise GripPreflightError(message)
        _check(receipt, check_id, "pass", f"count={len(resource_keys)}")
        return [live[key] for key in sorted(resource_keys)]

    def validate_locked_lane(
        lane_receipt_path: Path,
        check_id: str,
        *,
        effect_started: bool = False,
    ) -> None:
        try:
            locked_record = work_acquire._read_state(lane_receipt_path)
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            _check(receipt, check_id, "fail", f"read_error={type(exc).__name__}")
            message = (
                "remote-head-materialize could not verify the durable Work Lane "
                "during locked materialization validation"
            )
            if effect_started:
                raise GripActionError(message) from exc
            raise GripPreflightError(message) from exc
        locked_inputs = (
            locked_record.get("inputs")
            if isinstance(locked_record, dict)
            else None
        )
        lane_inactive = (
            not isinstance(locked_record, dict)
            or locked_record.get("lane_id") != lane_id
            or locked_record.get("state") != "ready"
            or locked_inputs != lane
            or locked_record.get("terminal_closeout") is not None
            or locked_record.get("terminal_closeout_pending") is not None
        )
        if lane_inactive:
            _check(receipt, check_id, "fail", "lane_state_changed")
            message = (
                "remote-head-materialize Work Lane changed during "
                "materialization validation"
            )
            if effect_started:
                raise GripActionError(message)
            raise GripPreflightError(message)
        _check(receipt, check_id, "pass", "ready")

    @contextmanager
    def locked_lane(check_id: str, *, effect_started: bool = False):
        try:
            with work_acquire._lane_lock(lane_id) as lane_receipt_path:
                yield lane_receipt_path
        except (GripPreflightError, GripActionError):
            raise
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            _check(receipt, check_id, "fail", f"lock_error={type(exc).__name__}")
            message = (
                "remote-head-materialize could not acquire or release the "
                "durable Work Lane lock"
            )
            if effect_started:
                raise GripActionError(message) from exc
            raise GripPreflightError(message) from exc

    def read_orientation(
        check_id: str, *, effect_started: bool = False
    ) -> dict[str, Any]:
        message = "remote-head-materialize could not inspect the writer checkout"
        try:
            return _orient(repo, runner)
        except (
            GripPreflightError,
            GripActionError,
            KeyError,
            OSError,
            RuntimeError,
            TypeError,
            ValueError,
        ) as exc:
            _check(receipt, check_id, "fail", type(exc).__name__)
            if effect_started:
                raise GripActionError(message) from exc
            raise GripPreflightError(message) from exc

    with locked_lane("lane_lock_before_import") as lane_receipt_path:
        validate_locked_lane(lane_receipt_path, "lane_active_before_import")
        lane_lease_snapshots("lane_leases")

    remote_target = _validate_remote_materialization_target(
        repo, remote, receipt, runner
    )
    shallow = _git_optional(repo, runner, ["rev-parse", "--is-shallow-repository"])
    if (
        int(shallow.get("returncode", 1)) != 0
        or str(shallow.get("stdout", "")).strip() != "false"
    ):
        _check(receipt, "non_shallow_repository", "fail", "shallow_or_unknown")
        raise GripPreflightError(
            "remote-head-materialize requires a non-shallow repository"
        )
    _check(receipt, "non_shallow_repository", "pass", "false")
    orientation = read_orientation("writer_checkout_read")
    if orientation["branch"] != lane_branch or orientation["dirty"]:
        _check(receipt, "writer_checkout", "fail", "branch_or_cleanliness_mismatch")
        raise GripPreflightError(
            "remote-head-materialize requires the clean attached Work Lane branch"
        )
    if orientation["head"] not in {expected_local_head, expected_remote_head}:
        _check(receipt, "local_head", "fail", str(orientation["head"]))
        raise GripPreflightError(
            "remote-head-materialize local head does not match a bound head"
        )
    _check(receipt, "writer_checkout", "pass", lane_branch)
    _check(receipt, "local_head", "pass", str(orientation["head"]))

    remote_before = _remote_materialization_head(
        repo,
        remote_target,
        remote_branch,
        receipt,
        runner,
        "remote_head_before",
        expected_remote_head,
    )
    if remote_before != expected_remote_head:
        raise GripPreflightError(
            "remote-head-materialize expected_remote_head is stale"
        )
    ancestry_args = [
        "--no-replace-objects",
        "merge-base",
        "--is-ancestor",
        expected_local_head,
        expected_remote_head,
    ]
    if orientation["head"] == expected_remote_head:
        ancestry = _git_optional(
            repo,
            runner,
            ancestry_args,
        )
        if int(ancestry.get("returncode", 1)) != 0:
            _check(receipt, "fast_forward", "fail", "not_ancestor")
            raise GripPreflightError(
                "remote-head-materialize refuses a non-fast-forward update"
            )
        _check(receipt, "fast_forward", "pass", "ancestor")
        with locked_lane("lane_lock_replay") as lane_receipt_path:
            validate_locked_lane(lane_receipt_path, "lane_active_replay")

            remote_after = _remote_materialization_head(
                repo,
                remote_target,
                remote_branch,
                receipt,
                runner,
                "remote_head_after",
                expected_remote_head,
            )
            if remote_after != expected_remote_head:
                raise GripPreflightError(
                    "remote branch advanced during materialization readback"
                )
            final = read_orientation("lane_preserved_replay_read")
            if (
                final["branch"] != lane_branch
                or final["head"] != expected_remote_head
                or final["dirty"]
            ):
                _check(receipt, "lane_preserved", "fail", "writer_changed")
                raise GripPreflightError(
                    "remote-head-materialize writer lane changed during replay validation"
                )
            _check(receipt, "lane_preserved", "pass", expected_remote_head)
            lane_lease_snapshots("lane_leases_replay")

        _check(receipt, "object_import", "skip", "already_materialized")
        _check(receipt, "post_state", "pass", expected_remote_head)
        return {
            "action": "unchanged",
            "idempotent_replay": True,
            "lane_id": lane_id,
            "lane_owner_id": lane_owner,
            "branch": lane_branch,
            "remote": remote,
            "remote_branch": remote_branch,
            **({"source_role": source_role} if protected_source else {}),
            "old_head": expected_remote_head,
            "new_head": expected_remote_head,
            "imported_head": expected_remote_head,
            "lane_preserved": True,
            "next_action": None,
        }

    try:
        fetch_remote, fetch_pin_config = _remote_materialization_pinned_target(
            remote_target
        )
    except OSError as exc:
        _check(receipt, "object_import", "fail", "pin_generation_failed")
        raise GripPreflightError(
            "remote-head-materialize could not bind the validated network target"
        ) from exc
    fetch = _git(
        repo,
        runner,
        [
            "-c",
            fetch_pin_config,
            "-c",
            "protocol.ext.allow=never",
            "-c",
            "fetch.writeCommitGraph=false",
            "-c",
            "gc.auto=0",
            "-c",
            "maintenance.auto=false",
            "fetch",
            "--no-tags",
            "--no-write-fetch-head",
            "--no-recurse-submodules",
            "--no-prune",
            "--refmap=",
            "--upload-pack=git-upload-pack",
            fetch_remote,
            expected_remote_head,
        ],
    )
    _check(
        receipt,
        "object_import",
        "pass",
        str(fetch.get("argv_sha256") or "exact_remote_head"),
    )
    commit = _git_optional(
        repo,
        runner,
        ["rev-parse", "--verify", f"{expected_remote_head}^{{commit}}"],
    )
    if (
        int(commit.get("returncode", 1)) != 0
        or str(commit.get("stdout", "")).strip().lower()
        != expected_remote_head
    ):
        raise GripActionError(
            "remote-head-materialize exact remote commit was not materialized"
        )
    if (
        _remote_materialization_head(
            repo,
            remote_target,
            remote_branch,
            receipt,
            runner,
            "remote_head_after_import",
            expected_remote_head,
            effect_started=True,
        )
        != expected_remote_head
    ):
        raise GripActionError(
            "remote branch advanced during exact-head object import"
        )
    ancestry = _git_optional(
        repo,
        runner,
        ancestry_args,
    )
    if int(ancestry.get("returncode", 1)) != 0:
        _check(receipt, "fast_forward", "fail", "not_ancestor")
        raise GripActionError(
            "remote-head-materialize refuses a non-fast-forward update"
        )
    _check(receipt, "fast_forward", "pass", "ancestor")

    with locked_lane(
        "lane_lock_after_import", effect_started=True
    ) as lane_receipt_path:
        validate_locked_lane(
            lane_receipt_path,
            "lane_active_after_import",
            effect_started=True,
        )

        remote_after = _remote_materialization_head(
            repo,
            remote_target,
            remote_branch,
            receipt,
            runner,
            "remote_head_after",
            expected_remote_head,
            effect_started=True,
        )
        if remote_after != expected_remote_head:
            raise GripActionError(
                "remote branch advanced after exact-head object import"
            )

        final = read_orientation(
            "lane_preserved_after_import_read", effect_started=True
        )
        if (
            final["branch"] != lane_branch
            or final["head"] != expected_local_head
            or final["dirty"]
        ):
            _check(receipt, "lane_preserved", "fail", "writer_changed")
            raise GripActionError(
                "remote-head-materialize writer lane changed during exact-head object import"
            )
        _check(receipt, "lane_preserved", "pass", expected_local_head)
        lane_lease_snapshots("lane_leases_after_import", effect_started=True)

    _check(receipt, "post_state", "pass", expected_local_head)
    return {
        "action": "object_imported",
        "idempotent_replay": False,
        "lane_id": lane_id,
        "lane_owner_id": lane_owner,
        "branch": lane_branch,
        "remote": remote,
        "remote_branch": remote_branch,
        **({"source_role": source_role} if protected_source else {}),
        "old_head": expected_local_head,
        "new_head": expected_local_head,
        "imported_head": expected_remote_head,
        "lane_preserved": True,
        "next_action": "acquire_successor_lane_at_imported_head",
        "does_not_establish": [
            "successor Work Lane acquisition",
            "existing writer branch advancement",
        ],
    }


_PR_BASE_CONVERGE_SHA_RE = re.compile(r"[0-9a-f]{40}\Z")
_PR_BASE_CONVERGE_DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")


def _pr_base_converge_marker_codes() -> dict[str, str]:
    return dict(
        (
            *grabowski_merge_guard._PR_HEAD_CAS_PORCELAIN_REJECTIONS,
            *grabowski_merge_guard._PR_HEAD_CAS_STDERR_MARKERS,
        )
    )


def _pr_base_converge_closed_member(value: Any, choices: Any) -> bool:
    """Total closed-set membership for untrusted values.

    Only ``None`` and strings can be members; any other value (including
    unhashable lists or dicts from a drifted producer) is simply not a member
    instead of raising ``TypeError`` out of the projection or the readback.
    """
    return (value is None or isinstance(value, str)) and value in choices


def _pr_base_converge_marker_justifies_code(
    marker: Any, code: Any, marker_codes: dict[str, str]
) -> bool:
    """A marker-backed code needs its own fixed marker; others carry none."""
    if code is not None and _pr_base_converge_closed_member(
        code, set(marker_codes.values())
    ):
        return isinstance(marker, str) and marker_codes.get(marker) == code
    return marker is None


_PR_BASE_CONVERGE_TIMEOUT_EXCEPTIONS = grabowski_merge_guard._PR_HEAD_CAS_TIMEOUT_EXCEPTIONS


def _pr_base_converge_cause_evidence_consistent(
    phase: Any,
    code: Any,
    exception_type: Any,
    returncode: Any,
    porcelain_ref_flag: Any,
    target_line_present: Any,
) -> bool:
    """Cross-field matrix of the exact-head CAS push classifier.

    Mirrors ``grabowski_merge_guard._pr_head_cas_push_failure_projection``:
    an exception code needs its bounded exception type and a failed (nonzero)
    push result, ``push_exception`` never with the exit-124 timeout sentinel, ``push_timeout`` needs a timeout exception or exit 124,
    every other code carries no exception evidence, every classified code
    records whether a target porcelain line existed (a flag implies one, an
    exception path parsed none), a porcelain rejection code needs the rejected
    ("!") target flag, a stderr marker code needs no target porcelain line, and
    a degraded ``unknown``/``evidence_missing`` keeps none of the residual push
    fields.  Anything else is an unsupported cause.
    """
    if (phase, code) == ("unknown", "evidence_missing"):
        return (
            exception_type is None
            and returncode is None
            and porcelain_ref_flag is None
            and target_line_present is None
        )
    if type(target_line_present) is not bool:
        return False
    if porcelain_ref_flag is not None and target_line_present is not True:
        return False
    if code == "push_exception":
        return (
            isinstance(exception_type, str)
            and exception_type not in _PR_BASE_CONVERGE_TIMEOUT_EXCEPTIONS
            and porcelain_ref_flag is None
            and target_line_present is False
            and type(returncode) is int
            and returncode not in {0, 124}
        )
    if code == "push_timeout":
        if exception_type is None:
            return type(returncode) is int and returncode == 124
        return (
            isinstance(exception_type, str)
            and exception_type in _PR_BASE_CONVERGE_TIMEOUT_EXCEPTIONS
            and porcelain_ref_flag is None
            and target_line_present is False
            and type(returncode) is int
            and returncode != 0
        )
    if exception_type is not None:
        return False
    if code == "unclassified":
        return not (type(returncode) is int and returncode == 124)
    if not isinstance(code, str):
        return False
    if code in {
        marker_code
        for _, marker_code in grabowski_merge_guard._PR_HEAD_CAS_PORCELAIN_REJECTIONS
    }:
        return porcelain_ref_flag == "!"
    if code in {
        marker_code
        for _, marker_code in grabowski_merge_guard._PR_HEAD_CAS_STDERR_MARKERS
    }:
        return porcelain_ref_flag is None and target_line_present is False
    return True


def _pr_base_converge_outcome_matches_effects(
    outcome: Any, effect_proven: Any, effect_not_applied_proven: Any
) -> bool:
    """Outcome/effect matrix of the exact-head CAS producer.

    ``not_applied_proven`` is exactly (effect_proven=False,
    effect_not_applied_proven=True).  ``outcome_unknown`` never claims a proven
    effect or a proven absence: each flag is False or None (not established).
    """
    if outcome == "not_applied_proven":
        return effect_proven is False and effect_not_applied_proven is True
    if outcome == "outcome_unknown":
        return (effect_proven is False or effect_proven is None) and (
            effect_not_applied_proven is False or effect_not_applied_proven is None
        )
    return False


def _pr_base_converge_not_applied_supported(
    phase: Any,
    code: Any,
    returncode: Any,
    old_head: Any,
    head_after: Any,
    pr_head_after: Any,
) -> bool:
    """``not_applied_proven`` needs its own evidence, as the producer defines it.

    The CAS is only proven not applied when the push response itself carries
    target-specific refusal evidence (a classified porcelain rejection of the
    head ref), the push failed (an integer result other than zero) and the
    authoritative post-push readback of both the head branch and the pull ref
    still equals the expected old head.  Readback equality alone never proves
    absence: an applied push may have been reverted by another actor before
    the reads.  Absent, foreign, null or mutually inconsistent observations do
    not prove absence of an effect either.
    """
    return (
        phase == grabowski_merge_guard._PR_HEAD_CAS_PUSH_FAILURE_PHASE
        and isinstance(code, str)
        and code in grabowski_merge_guard._PR_HEAD_CAS_NOT_APPLIED_CODES
        and type(returncode) is int
        and returncode != 0
        and isinstance(old_head, str)
        and _PR_BASE_CONVERGE_SHA_RE.fullmatch(old_head) is not None
        and head_after == old_head
        and pr_head_after == old_head
    )


def _pr_base_converge_cas_failure_projection(
    cas_status: str,
    cas_evidence: dict[str, Any],
    cas_evidence_sha256: str,
    *,
    expected_old_head: str,
) -> dict[str, Any]:
    """Bounded, redacted projection of one failed PR-head CAS.

    Fields are copied only when they match their closed type; everything else is
    reported as ``None`` so a missing observation is never turned into a cause.
    """

    def sha_or_none(value: Any) -> str | None:
        return value if isinstance(value, str) and _PR_BASE_CONVERGE_SHA_RE.fullmatch(value) else None

    def digest_or_none(value: Any) -> str | None:
        return value if isinstance(value, str) and _PR_BASE_CONVERGE_DIGEST_RE.fullmatch(value) else None

    def bool_or_none(value: Any) -> bool | None:
        return value if type(value) is bool else None

    # Only the two documented outcomes exist.  Any other CAS status is upstream
    # drift: report it as an unknown outcome without a concrete cause.
    status_recognized = cas_status in {"not_applied_proven", "outcome_unknown"}
    outcome = cas_status if status_recognized else "outcome_unknown"
    effect_proven = bool_or_none(cas_evidence.get("effect_proven"))
    effect_not_applied_proven = bool_or_none(cas_evidence.get("effect_not_applied_proven"))
    if not _pr_base_converge_outcome_matches_effects(
        outcome, effect_proven, effect_not_applied_proven
    ):
        # Contradictory effect evidence: claim neither the outcome nor the
        # flags.  ``None`` means "not established", never a proven absence.
        status_recognized = False
        outcome, effect_proven, effect_not_applied_proven = "outcome_unknown", None, None
    push_failure = cas_evidence.get("push_failure")
    push_failure = push_failure if isinstance(push_failure, dict) else {}
    phase = push_failure.get("phase")
    code = push_failure.get("code")
    marker = push_failure.get("matched_marker")
    marker_codes = _pr_base_converge_marker_codes()
    known_codes = grabowski_merge_guard._PR_HEAD_CAS_PUSH_FAILURE_CODES
    if (
        not status_recognized
        or phase != grabowski_merge_guard._PR_HEAD_CAS_PUSH_FAILURE_PHASE
        or not isinstance(code, str)
        or code not in known_codes
        or not _pr_base_converge_marker_justifies_code(marker, code, marker_codes)
    ):
        # Untrusted, absent or unjustified classification: keep only digests.
        phase, code, marker = "unknown", "evidence_missing", None
        push_failure = {
            key: push_failure.get(key) for key in ("stdout_sha256", "stderr_sha256")
        }

    def bounded_push_fields(source: dict[str, Any]) -> tuple[Any, Any, Any, Any]:
        raw_exception = source.get("exception_type")
        raw_returncode = source.get("returncode")
        raw_flag = source.get("porcelain_ref_flag")
        raw_line = source.get("porcelain_target_line_present")
        return (
            raw_exception
            if isinstance(raw_exception, str)
            and grabowski_merge_guard._PR_HEAD_CAS_PUSH_EXCEPTION_RE.fullmatch(
                raw_exception
            )
            else None,
            raw_returncode if type(raw_returncode) is int else None,
            raw_flag
            if isinstance(raw_flag, str)
            and raw_flag in grabowski_merge_guard._PR_HEAD_CAS_PORCELAIN_FLAGS
            else None,
            raw_line if type(raw_line) is bool else None,
        )

    def raw_push_fields_closed(source: dict[str, Any]) -> bool:
        # A residual field the producer emitted outside its closed type is
        # drift, not "absent": it must not be normalized to null and then
        # survive as a supported classified cause.
        bounded = bounded_push_fields(source)
        return all(
            source.get(key) is None or value is not None
            for key, value in zip(
                (
                    "exception_type", "returncode", "porcelain_ref_flag",
                    "porcelain_target_line_present",
                ),
                bounded,
            )
        )

    exception_type, returncode, porcelain_ref_flag, target_line_present = (
        bounded_push_fields(push_failure)
    )
    response_bound = (
        digest_or_none(push_failure.get("stdout_sha256")) is not None
        and digest_or_none(push_failure.get("stderr_sha256")) is not None
    )
    if phase != "unknown" and (
        not response_bound
        or not raw_push_fields_closed(push_failure)
        or not _pr_base_converge_cause_evidence_consistent(
            phase, code, exception_type, returncode, porcelain_ref_flag,
            target_line_present,
        )
    ):
        # The classification is not supported by its own residual evidence
        # (e.g. push_exception without an exception type) or is not bound to
        # the exact push response by both stream digests: no cause.
        phase, code, marker = "unknown", "evidence_missing", None
        push_failure = {
            key: push_failure.get(key) for key in ("stdout_sha256", "stderr_sha256")
        }
        exception_type, returncode, porcelain_ref_flag, target_line_present = (
            bounded_push_fields(push_failure)
        )
    readback = cas_evidence.get("remote_readback")
    readback = readback if isinstance(readback, dict) else {}
    remote_readback = {
        key: sha_or_none(readback.get(key))
        for key in ("base_sha", "head_sha", "pr_head_sha")
    }
    if outcome == "not_applied_proven" and not _pr_base_converge_not_applied_supported(
        phase, code, returncode, expected_old_head, remote_readback["head_sha"],
        remote_readback["pr_head_sha"],
    ):
        # The claimed absence of an effect is not supported by the persisted
        # evidence (no target-specific porcelain refusal, null/foreign
        # post-push head or pull ref, zero or missing push result):
        # report an unknown outcome instead of a stronger claim.
        outcome, effect_proven, effect_not_applied_proven = "outcome_unknown", None, None
    return {
        "schema_version": 1,
        "kind": "grabowski.pr_base_converge_cas_failure",
        "outcome": outcome,
        "phase": phase,
        "code": code,
        "matched_marker": marker,
        "porcelain_ref_flag": porcelain_ref_flag,
        "porcelain_target_line_present": target_line_present,
        "push_returncode": returncode,
        "exception_type": exception_type,
        "push_stdout_sha256": digest_or_none(push_failure.get("stdout_sha256")),
        "push_stderr_sha256": digest_or_none(push_failure.get("stderr_sha256")),
        "effect_proven": effect_proven,
        "effect_not_applied_proven": effect_not_applied_proven,
        "merge_sha": sha_or_none(cas_evidence.get("merge_sha")),
        "remote_readback": remote_readback,
        "cas_evidence_sha256": cas_evidence_sha256,
        "does_not_establish": [
            "retry_authority",
            "cause_beyond_matched_marker",
            "remote_state_after_readback",
        ],
    }


def _run_pr_base_converge(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
    github_runner: GithubRunner,
) -> dict[str, Any]:
    del spec
    repo = _repo_path(parameters)
    conflict_resolution = parameters.get("conflict_resolution")
    try:
        conflict_plan = grabowski_merge_guard._validate_pr_head_conflict_resolution(conflict_resolution)
    except RuntimeError as exc:
        raise GripPreflightError(str(exc)) from exc
    raw_pr_number = parameters.get("pr_number")
    if (
        isinstance(raw_pr_number, bool)
        or not isinstance(raw_pr_number, int)
        or raw_pr_number < 1
    ):
        raise GripPreflightError("pr_number parameter must be a positive integer")
    pr_number = raw_pr_number
    base = _short_branch_name(parameters, "base")
    expected_head = _sha_parameter(parameters, "expected_head").lower()
    expected_base_sha = _sha_parameter(parameters, "expected_base_sha").lower()
    if len(expected_head) != 40 or len(expected_base_sha) != 40:
        raise GripPreflightError(
            "expected_head and expected_base_sha must be 40 character Git commit SHAs"
        )
    view_args = [
        "pr",
        "view",
        str(pr_number),
        "--json",
        "number,url,state,baseRefName,baseRefOid,headRefName,headRefOid,isDraft,mergeable,isCrossRepository",
    ]

    def read_pr() -> dict[str, Any]:
        viewed = _json_stdout(_github(repo, github_runner, view_args))
        if not isinstance(viewed, dict):
            raise GripActionError("unexpected PR view output")
        return viewed

    live_base_endpoint = (
        f"repos/{{owner}}/{{repo}}/git/ref/heads/{quote(base, safe='/')}"
    )

    def read_live_base() -> str:
        result = _github(
            repo,
            github_runner,
            ["api", live_base_endpoint, "--jq", ".object.sha"],
        )
        live_sha = str(result.get("stdout", "")).strip().lower()
        if len(live_sha) != 40 or any(
            char not in "0123456789abcdef" for char in live_sha
        ):
            raise GripActionError("GitHub live base ref did not return a canonical commit SHA")
        return live_sha

    def compare_status(base_sha: str, head: str) -> str:
        result = _github(
            repo,
            github_runner,
            [
                "api",
                f"repos/{{owner}}/{{repo}}/compare/{base_sha}...{head}",
                "--jq",
                ".status",
            ],
        )
        status = str(result.get("stdout", "")).strip().lower()
        if status not in {"ahead", "behind", "diverged", "identical"}:
            raise GripActionError(
                "GitHub compare did not return a recognized ancestry status"
            )
        return status

    before = read_pr()
    if before.get("number") != pr_number:
        _check(
            receipt,
            "pr_binding",
            "fail",
            f"actual={before.get('number')} expected={pr_number}",
        )
        raise GripPreflightError("PR number readback mismatch")
    if before.get("state") != "OPEN":
        _check(receipt, "pr_binding", "fail", f"state={before.get('state')}")
        raise GripPreflightError("pr-base-converge requires an open PR")
    if before.get("isCrossRepository") is not False:
        _check(
            receipt,
            "same_repository",
            "fail",
            f"isCrossRepository={before.get('isCrossRepository')!r}",
        )
        raise GripPreflightError("pr-base-converge refuses cross-repository PRs")
    _check(receipt, "same_repository", "pass", "same repository")
    if before.get("baseRefName") != base:
        _check(
            receipt,
            "base_identity",
            "fail",
            f"branch={before.get('baseRefName')} expected_branch={base}",
        )
        raise GripPreflightError("PR base branch does not match requested base")
    live_base_before = read_live_base()
    if live_base_before != expected_base_sha:
        _check(
            receipt,
            "base_identity",
            "fail",
            (
                f"branch={base} live_sha={live_base_before} "
                f"expected_sha={expected_base_sha}; "
                f"pr_projection_sha={before.get('baseRefOid')}"
            ),
        )
        raise GripPreflightError(
            "live PR base branch does not match expected_base_sha"
        )
    _check(
        receipt,
        "base_identity",
        "pass",
        f"{base}@{expected_base_sha}; pr_projection_sha={before.get('baseRefOid')}",
    )
    if str(before.get("headRefOid", "")).lower() != expected_head:
        _check(
            receipt,
            "head_identity",
            "fail",
            f"actual={before.get('headRefOid')} expected={expected_head}",
        )
        raise GripPreflightError("PR head does not match expected_head")
    _check(receipt, "head_identity", "pass", expected_head)
    head_branch = before.get("headRefName")
    if (
        not isinstance(head_branch, str)
        or not head_branch
        or head_branch in INTRINSIC_PROTECTED_BRANCHES
    ):
        _check(receipt, "head_branch", "fail", f"branch={head_branch!r}")
        raise GripPreflightError(
            "pr-base-converge refuses missing or protected head branches"
        )
    _check(receipt, "head_branch", "pass", head_branch)
    if before.get("mergeable") == "CONFLICTING" and conflict_plan is None:
        _check(receipt, "merge_conflict", "fail", "provider reports CONFLICTING")
        raise GripPreflightError(
            "same-PR base convergence is blocked by a merge conflict"
        )
    _check(receipt, "merge_conflict", "pass", str(before.get("mergeable")) if conflict_plan is None else "explicit stage-bound conflict resolution requested")
    _check(receipt, "pr_binding", "pass", f"pr={pr_number}; branch={head_branch}")
    ancestry_before = compare_status(expected_base_sha, expected_head)
    if ancestry_before in {"ahead", "identical"}:
        if conflict_plan is not None:
            raise GripPreflightError("conflict resolution refused: head already contains exact base")
        _check(receipt, "base_contained_before", "pass", ancestry_before)
        # A previous CAS can be remotely complete while its local object
        # import failed. Reconcile only the missing immutable object here;
        # never repeat the push or alter the checkout or shallow boundary.
        local_import: dict[str, Any] = {
            "status": "failed", "head_sha": expected_head,
            "reason": "not_verified",
        }

        def object_present(sha: str) -> bool:
            return _git_optional(repo, runner, [
                "--no-replace-objects", "cat-file", "-e", f"{sha}^{{commit}}",
            ]).get("returncode") == 0

        try:
            if object_present(expected_head) and object_present(expected_base_sha):
                local_import.update(status="verified", reason=None)
            else:
                remote_url = str(_git(repo, runner, [
                    "remote", "get-url", "origin",
                ]).get("stdout", "")).strip()
                repo_slug = grabowski_merge_guard._merge_guard_github_repository_identity(remote_url)
                if (
                    grabowski_merge_guard._pr_head_cas_github_ssh_login(remote_url, repo_slug) is None
                    or str(before.get("url", "")).casefold()
                    != f"https://github.com/{repo_slug}/pull/{pr_number}".casefold()
                ):
                    raise RuntimeError("converged PR origin identity mismatch")
                commit = _json_stdout(_github(repo, github_runner, [
                    "api", f"repos/{repo_slug}/git/commits/{expected_head}",
                ]))
                if not isinstance(commit, dict) or commit.get("sha") != expected_head:
                    raise RuntimeError("converged PR commit identity mismatch")
                parents = commit.get("parents")
                tree = commit.get("tree")
                if (
                    not isinstance(parents, list)
                    or not all(isinstance(p, dict) and isinstance(p.get("sha"), str)
                               and re.fullmatch(r"[a-f0-9]{40}", p["sha"]) for p in parents)
                    or not isinstance(tree, dict)
                    or not isinstance(tree.get("sha"), str)
                    or re.fullmatch(r"[a-f0-9]{40}", tree["sha"]) is None
                ):
                    raise RuntimeError("converged PR commit metadata invalid")

                def run_import(stage, root, args, *, timeout=60):
                    # The existing grip runner bounds every Git command to 30s.
                    del stage, timeout
                    return _git_optional(root, runner, args)

                local_import = grabowski_merge_guard._import_published_head_object(
                    repo, remote_url=remote_url, merge_sha=expected_head,
                    parent_fields=[expected_head, *(p["sha"] for p in parents)],
                    merge_tree_sha=tree["sha"], run=run_import,
                    required_base_sha=expected_base_sha,
                )
        except Exception as exc:
            local_import.update(status="failed", reason=f"import_exception:{type(exc).__name__}")
        _check(
            receipt, "local_object_import",
            "pass" if local_import["status"] == "verified" else "warn",
            str(local_import["reason"] or "verified"),
        )
        current = read_pr()
        if current.get("number") != pr_number or current.get("state") != "OPEN":
            _check(
                receipt,
                "same_pr_preserved",
                "fail",
                f"number={current.get('number')} state={current.get('state')}",
            )
            raise GripPreflightError(
                "PR identity drifted during no-op base convergence verification"
            )
        if (
            current.get("isCrossRepository") is not False
            or current.get("headRefName") != head_branch
        ):
            _check(
                receipt,
                "same_pr_preserved",
                "fail",
                "repository/head branch identity changed",
            )
            raise GripPreflightError(
                "PR head branch identity drifted during no-op base convergence verification"
            )
        if current.get("baseRefName") != base:
            _check(
                receipt,
                "base_identity_after",
                "fail",
                f"branch={current.get('baseRefName')} expected_branch={base}",
            )
            raise GripPreflightError(
                "PR base branch drifted during no-op base convergence verification"
            )
        live_base_current = read_live_base()
        if live_base_current != expected_base_sha:
            _check(
                receipt,
                "base_identity_after",
                "fail",
                f"live_sha={live_base_current} expected_sha={expected_base_sha}",
            )
            raise GripPreflightError(
                "live base advanced during no-op base convergence verification"
            )
        if str(current.get("headRefOid", "")).lower() != expected_head:
            _check(
                receipt,
                "head_readback",
                "fail",
                f"actual={current.get('headRefOid')} expected={expected_head}",
            )
            raise GripPreflightError(
                "PR head drifted during no-op base convergence verification"
            )
        _check(receipt, "exact_base_head_cas", "skip", "head already contains exact base; no head mutation required")
        _check(receipt, "same_pr_preserved", "pass", str(pr_number))
        _check(receipt, "head_readback", "pass", expected_head)
        _check(receipt, "base_contained_after", "pass", ancestry_before)
        return {
            "action": "unchanged",
            "local_object_import": local_import,
            "pr_number": pr_number,
            "base": base,
            "base_sha": expected_base_sha,
            "old_head": expected_head,
            "new_head": expected_head,
            "head_branch": head_branch,
            "pr": current,
        }
    _check(receipt, "base_contained_before", "warn", ancestry_before)

    def exact_git_runner(
        root: Path, args: list[str], *, timeout: int = 60
    ) -> dict[str, Any]:
        del timeout
        return runner(root, args)

    try:
        cas_result, cas_evidence = (
            grabowski_merge_guard._exact_base_content_git_head_cas_update_pr_head(
                repo,
                base_branch=base,
                base_sha=expected_base_sha,
                head_sha=expected_head,
                head_branch=head_branch,
                pr_number=pr_number,
                github_runner=github_runner,
                git_runner=exact_git_runner,
                **({"conflict_resolution": conflict_resolution} if conflict_plan is not None else {}),
            )
        )
    except RuntimeError as exc:
        _check(receipt, "exact_base_head_cas", "fail", str(exc))
        raise GripPreflightError(
            f"exact-base PR-head convergence preflight failed: {exc}"
        ) from exc

    cas_status = str(cas_evidence.get("status") or "")
    cas_evidence_sha256 = sha256_json(cas_evidence)
    if conflict_plan is not None and conflict_plan["mode"] == "preview":
        if (int(cas_result.get("returncode", 1)) != 0
                or cas_status != "conflict_preview"
                or cas_evidence.get("effect_proven") is not False
                or cas_evidence.get("explicit_effects") != []
                or not isinstance(cas_evidence.get("conflict_resolution"), dict)):
            raise GripActionError("invalid PR-head conflict preview evidence")
        _check(receipt, "exact_base_head_cas", "skip", "isolated conflict preview; no remote effect")
        return {
            "action": "conflict_preview", "pr_number": pr_number,
            "base": base, "base_sha": expected_base_sha,
            "old_head": expected_head, "new_head": expected_head,
            "head_branch": head_branch,
            "conflict_resolution": cas_evidence["conflict_resolution"],
            "cas_evidence_sha256": cas_evidence_sha256,
            "remote_mutation_observed": False,
        }
    if int(cas_result.get("returncode", 1)) != 0:
        failure = _pr_base_converge_cas_failure_projection(
            cas_status, cas_evidence, cas_evidence_sha256,
            expected_old_head=expected_head,
        )
        _check(
            receipt,
            "exact_base_head_cas",
            "fail",
            f"status={cas_status}; evidence_sha256={cas_evidence_sha256}",
        )
        _check(
            receipt,
            "exact_base_head_cas_failure",
            "fail",
            (
                f"phase={failure['phase']}; code={failure['code']}; "
                f"outcome={failure['outcome']}; "
                f"evidence_sha256={cas_evidence_sha256}"
            ),
        )
        if failure["outcome"] == "not_applied_proven":
            error = (
                "exact-base PR-head CAS was proven not applied; fresh PR/base/head preflight is required before any retry"
            )
        else:
            error = (
                "exact-base PR-head CAS outcome is unknown after authoritative readback; do not retry unchanged or create a successor PR"
            )
        # Failed, not raised: the bounded cause projection must survive in the
        # receipt-bound output so it can be read back without repeating a push.
        return {
            "error": error,
            "receipt_status": "failed",
            "action": "cas_failed",
            "pr_number": pr_number,
            "base": base,
            "base_sha": expected_base_sha,
            "old_head": expected_head,
            "head_branch": head_branch,
            "cas_failure": failure,
            "retry_authority": False,
        }
    _check(
        receipt,
        "exact_base_head_cas",
        "pass",
        f"status={cas_status}; merge_sha={cas_evidence.get('merge_sha')}; evidence_sha256={cas_evidence_sha256}",
    )
    cas_remote_readback = cas_evidence.get("remote_readback")
    if not isinstance(cas_remote_readback, dict):
        _check(
            receipt,
            "base_identity_after",
            "fail",
            "successful CAS omitted authoritative remote base readback",
        )
        raise GripActionError(
            "exact-base PR-head CAS succeeded without authoritative post-push base readback"
        )
    cas_base_value = cas_remote_readback.get("base_sha")
    cas_base_after = cas_base_value if isinstance(cas_base_value, str) else ""
    if (
        len(cas_base_after) != 40
        or any(char not in "0123456789abcdef" for char in cas_base_after)
    ):
        _check(
            receipt,
            "base_identity_after",
            "fail",
            "authoritative post-push base readback unavailable or malformed",
        )
        raise GripActionError(
            "exact-base PR-head CAS applied but authoritative post-push base readback "
            "is unavailable or malformed; base movement is unknown"
        )
    if cas_base_after != expected_base_sha:
        _check(
            receipt,
            "base_identity_after",
            "fail",
            f"cas_live_sha={cas_base_after} expected_sha={expected_base_sha}",
        )
        raise GripActionError(
            "live base advanced during exact-base head CAS; the applied head contains only the bound base and requires fresh same-PR convergence"
        )
    new_head = str(cas_evidence.get("merge_sha") or "").lower()
    if len(new_head) != 40 or any(char not in "0123456789abcdef" for char in new_head):
        _check(receipt, "head_readback", "fail", f"head={new_head!r}")
        raise GripActionError("exact-base PR-head CAS returned an invalid merge SHA")

    last = before
    for attempt in range(PR_BASE_CONVERGE_VERIFY_ATTEMPTS):
        if attempt:
            delay_index = min(
                attempt - 1, len(PR_BASE_CONVERGE_VERIFY_DELAYS_SECONDS) - 1
            )
            delay = PR_BASE_CONVERGE_VERIFY_DELAYS_SECONDS[delay_index]
            if delay:
                time.sleep(delay)
        current = read_pr()
        last = current
        if current.get("number") != pr_number or current.get("state") != "OPEN":
            _check(
                receipt,
                "same_pr_preserved",
                "fail",
                f"number={current.get('number')} state={current.get('state')}",
            )
            raise GripActionError("same PR was not preserved after exact head CAS")
        if (
            current.get("isCrossRepository") is not False
            or current.get("headRefName") != head_branch
        ):
            _check(
                receipt,
                "same_pr_preserved",
                "fail",
                "repository/head branch identity changed",
            )
            raise GripActionError(
                "same PR head branch identity changed after exact head CAS"
            )
        if current.get("baseRefName") != base:
            _check(
                receipt,
                "base_identity_after",
                "fail",
                f"branch={current.get('baseRefName')} expected_branch={base}",
            )
            raise GripActionError(
                "PR base branch changed after exact-base head CAS"
            )
        live_base_current = read_live_base()
        if live_base_current != expected_base_sha:
            _check(
                receipt,
                "base_identity_after",
                "fail",
                f"live_sha={live_base_current} expected_sha={expected_base_sha}",
            )
            raise GripActionError(
                "live base advanced after exact-base head CAS; the applied head contains only the bound base and requires fresh same-PR convergence"
            )
        observed_head = str(current.get("headRefOid", "")).lower()
        if observed_head == expected_head:
            continue
        if observed_head != new_head:
            _check(
                receipt,
                "head_readback",
                "fail",
                f"actual={observed_head} expected={new_head}",
            )
            raise GripActionError(
                "PR head changed to an unbound commit after exact-base head CAS"
            )
        base_ancestry_after = compare_status(expected_base_sha, new_head)
        if base_ancestry_after not in {"ahead", "identical"}:
            _check(receipt, "base_contained_after", "fail", base_ancestry_after)
            raise GripActionError(
                "updated PR head does not contain the exact expected base"
            )
        _check(receipt, "base_contained_after", "pass", base_ancestry_after)
        prior_head_ancestry_after = compare_status(expected_head, new_head)
        if prior_head_ancestry_after not in {"ahead", "identical"}:
            _check(
                receipt,
                "prior_head_contained_after",
                "fail",
                prior_head_ancestry_after,
            )
            raise GripActionError(
                "updated PR head does not preserve the exact prior PR head lineage"
            )
        final = read_pr()
        final_live_base = read_live_base()
        if final_live_base != expected_base_sha:
            _check(
                receipt,
                "base_identity_after",
                "fail",
                f"live_sha={final_live_base} expected_sha={expected_base_sha}",
            )
            raise GripActionError(
                "live base advanced after exact-base ancestry verification; fresh same-PR convergence is required"
            )
        if (
            final.get("number") != pr_number
            or final.get("state") != "OPEN"
            or final.get("isCrossRepository") is not False
            or final.get("headRefName") != head_branch
            or final.get("baseRefName") != base
            or str(final.get("headRefOid", "")).lower() != new_head
        ):
            _check(receipt, "final_pr_binding", "fail", "live PR binding drift")
            raise GripActionError(
                "PR identity/base/head drifted after exact-base ancestry verification"
            )
        _check(receipt, "final_pr_binding", "pass", f"pr={pr_number}; head={new_head}")
        _check(receipt, "same_pr_preserved", "pass", str(pr_number))
        _check(receipt, "head_readback", "pass", new_head)
        _check(
            receipt,
            "prior_head_contained_after",
            "pass",
            prior_head_ancestry_after,
        )
        return {
            "action": "updated",
            "pr_number": pr_number,
            "base": base,
            "base_sha": expected_base_sha,
            "old_head": expected_head,
            "new_head": new_head,
            "head_branch": head_branch,
            "cas_status": cas_status,
            "cas_evidence_sha256": cas_evidence_sha256,
            "pr": final,
        }

    _check(receipt, "head_readback", "fail", f"still={last.get('headRefOid')}")
    raise GripActionError(
        "exact-base Git CAS was proven applied to the remote head branch but GitHub PR metadata has not converged; exact same-PR readback is required before any retry"
    )


def _run_pr_create_or_update(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
    github_runner: GithubRunner,
) -> dict[str, Any]:
    repo = _repo_path(parameters)
    branch = _short_branch_name(parameters, "branch")
    base = _short_branch_name(parameters, "base")
    title = _string_parameter(parameters, "title")
    expected_head = _sha_parameter(parameters, "expected_head")
    body_value = parameters.get("body", "")
    if body_value is None:
        body = ""
    elif isinstance(body_value, str):
        body = body_value
    else:
        raise GripPreflightError("body parameter must be a string when provided")
    binding_ids = _publication_task_ids(body)
    if len(binding_ids) > 1 or (binding_ids and _publication_binding_exception(body)):
        raise GripPreflightError("PR body has conflicting Bureau task markers")
    if len(_publication_run_ids(body)) > 1:
        raise GripPreflightError("PR body has conflicting Bureau run markers")
    bound_id = binding_ids[0] if binding_ids else None
    if not _publication_title_compatible(title, bound_id, body):
        raise GripPreflightError("PR title conflicts with the Bureau task binding")
    binding_fields = ",title,body,labels"
    requested_draft: bool | None = None
    if "draft" in parameters:
        requested_draft = _bool_parameter(parameters, "draft", False)
    protected = parameters.get("protected_branches", ["main", "master"])
    if not isinstance(protected, list) or not all(isinstance(item, str) for item in protected):
        raise GripPreflightError("protected_branches must be a list of strings")
    if branch in set(protected):
        _check(receipt, "protected_head_branch", "fail", f"branch={branch}")
        raise GripPreflightError("pr-create-or-update refuses protected head branches")
    _check(receipt, "protected_head_branch", "pass", f"branch={branch}")
    orientation = _run_repo_orient(spec, parameters, receipt, runner)
    if orientation["branch"] != branch:
        _check(receipt, "head_branch", "fail", f"actual={orientation['branch']} expected={branch}")
        raise GripPreflightError(f"branch mismatch: actual={orientation['branch']} expected={branch}")
    _check(receipt, "head_branch", "pass", branch)
    if orientation["head"] != expected_head:
        _check(receipt, "expected_head", "fail", f"actual={orientation['head']} expected={expected_head}")
        raise GripPreflightError(f"expected_head mismatch: actual={orientation['head']} expected={expected_head}")
    _check(receipt, "expected_head", "pass", expected_head)
    allow_dirty = bool(parameters.get("allow_dirty", False))
    if orientation["dirty"] and not allow_dirty:
        _check(receipt, "clean_worktree", "fail", "dirty worktree")
        raise GripPreflightError("pr-create-or-update requires a clean worktree unless allow_dirty=true")
    _check(
        receipt,
        "clean_worktree",
        "pass" if not orientation["dirty"] else "warn",
        "clean" if not orientation["dirty"] else "allow_dirty=true",
    )
    remote = parameters.get("remote", "origin")
    if not isinstance(remote, str) or not remote.strip():
        raise GripPreflightError("remote parameter must be a non-empty string")
    remote = remote.strip()
    remote_ref = f"refs/heads/{branch}"
    remote_result = _git(repo, runner, ["ls-remote", remote, remote_ref])
    remote_line = str(remote_result.get("stdout", "")).splitlines()[0] if remote_result.get("stdout") else ""
    remote_head = remote_line.split()[0] if remote_line.split() else ""
    if remote_head != expected_head:
        _check(receipt, "remote_head", "fail", f"actual={remote_head} expected={expected_head}")
        raise GripPreflightError("remote branch does not match expected_head")
    _check(receipt, "remote_head", "pass", remote_head)
    lookup = _json_stdout(_github(
        repo,
        github_runner,
        [
            "pr",
            "list",
            "--head",
            branch,
            "--state",
            "open",
            "--json",
            "number,url,baseRefName,headRefName,headRefOid,isDraft" + binding_fields,
        ],
    ))
    existing = _open_pr_from_stdout(lookup)
    if existing is not None:
        if existing.get("baseRefName") != base:
            _check(receipt, "base_branch", "fail", f"actual={existing.get('baseRefName')} expected={base}")
            raise GripPreflightError("existing PR base does not match requested base")
        if existing.get("headRefOid") != expected_head:
            _check(receipt, "pr_head", "fail", f"actual={existing.get('headRefOid')} expected={expected_head}")
            raise GripPreflightError("existing PR head does not match expected_head")
        existing_body = existing.get("body")
        if (
            not isinstance(existing_body, str)
            or (_publication_binding_exception(existing_body) and
                (bound_id is not None or not _publication_binding_exception(body)))
            or any(item != bound_id for item in _publication_task_ids(existing_body))
            or (_publication_run_ids(existing_body) and
                _publication_run_ids(existing_body) != _publication_run_ids(body))
            or not _publication_title_compatible(existing.get("title"), bound_id, body)
            # A run marker takes precedence over a task marker in Bureau.
            # Preserve observed run identity rather than introducing an
            # unverified run on an explicitly task-bound publication.
            or (
                bound_id is not None
                and not set(_publication_run_ids(body)).issubset(
                    _publication_run_ids(existing_body)
                    + _publication_run_ids(existing["title"])
                )
            )
            or not _publication_binding_labels_compatible(existing, bound_id)
        ):
            raise GripPreflightError("existing PR Bureau binding is conflicting or unavailable")
        existing_draft = existing.get("isDraft")
        if not isinstance(existing_draft, bool):
            _check(receipt, "existing_pr_draft_state", "fail", f"actual={existing_draft!r}")
            raise GripActionError("existing PR draft state is unavailable")
        _check(receipt, "existing_pr_draft_state", "pass", f"draft={existing_draft}")
        draft = existing_draft if requested_draft is None else requested_draft
        _check(receipt, "existing_pr", "pass", str(existing.get("number")))
        edit_args = [
            "pr",
            "edit",
            str(existing["number"]),
            "--title",
            title,
            "--body",
            body,
        ]
        _github(repo, github_runner, edit_args)
        if requested_draft is None:
            _check(receipt, "pr_draft_transition", "skip", f"request omitted; preserved draft={draft}")
        elif existing_draft != draft:
            ready_args = ["pr", "ready", str(existing["number"])]
            if draft:
                ready_args.append("--undo")
            _github(repo, github_runner, ready_args)
            _check(receipt, "pr_draft_transition", "pass", f"draft={draft}")
        else:
            _check(receipt, "pr_draft_transition", "skip", f"already draft={draft}")
        action = "updated"
        view_target = str(existing["number"])
    else:
        _check(receipt, "existing_pr", "skip", "no open PR for branch")
        draft = False if requested_draft is None else requested_draft
        create_args = [
            "pr",
            "create",
            "--base",
            base,
            "--head",
            branch,
            "--title",
            title,
            "--body",
            body,
        ]
        if draft:
            create_args.append("--draft")
        _github(repo, github_runner, create_args)
        _check(receipt, "pr_draft_transition", "skip", f"created draft={draft}")
        action = "created"
        view_target = branch
    viewed = _json_stdout(_github(
        repo,
        github_runner,
        [
            "pr",
            "view",
            view_target,
            "--json",
            "number,url,state,baseRefName,headRefName,headRefOid,isDraft,mergeable" + binding_fields,
        ],
    ))
    if not isinstance(viewed, dict):
        raise GripActionError("unexpected PR view output")
    if viewed.get("baseRefName") != base or viewed.get("headRefName") != branch or viewed.get("headRefOid") != expected_head:
        _check(receipt, "pr_verify", "fail", json.dumps(viewed, sort_keys=True))
        raise GripActionError("PR verification did not match requested branch/base/head")
    _check(receipt, "pr_verify", "pass", str(viewed.get("number")))
    viewed_body = viewed.get("body")
    if (
        not isinstance(viewed_body, str)
        or (bound_id is not None and viewed_body != body)
        or (_publication_binding_exception(viewed_body) and
            (bound_id is not None or not _publication_binding_exception(body)))
        or any(item != bound_id for item in _publication_task_ids(viewed_body))
        or _publication_run_ids(viewed_body) != _publication_run_ids(body)
        or not _publication_title_compatible(viewed.get("title"), bound_id, body)
        or not _publication_binding_labels_compatible(viewed, bound_id)
    ):
        raise GripActionError("PR Bureau binding readback is not exact")
    viewed_draft = viewed.get("isDraft")
    if not isinstance(viewed_draft, bool):
        _check(receipt, "pr_draft_state", "fail", f"actual={viewed_draft!r}")
        raise GripActionError("PR draft state is unavailable during verification")
    if viewed_draft is not draft:
        _check(receipt, "pr_draft_state", "fail", f"actual={viewed_draft!r} expected={draft}")
        raise GripActionError("PR draft verification did not match requested state")
    _check(receipt, "pr_draft_state", "pass", f"draft={draft}")
    return {
        "action": action,
        "pr": viewed,
        "branch": branch,
        "base": base,
        "head": expected_head,
        "draft": draft,
        "draft_requested": requested_draft,
    }





_AGENT_EXECUTION_SOURCE_FIELDS = frozenset(
    {
        "source_kind",
        "source_id",
        "repo",
        "source_revision",
        "write_paths",
        "objective",
        "test_argv",
        "retention_until_unix",
        "task_class",
        "duration_minutes",
        "novelty",
        "risk_flags",
        "verification_policy",
        "effect_profile",
        "review_objective",
        "runtime_seconds",
        "hard_case_advisory",
    }
)
_AGENT_EXECUTION_CONTINUATION_ENV = "GRABOWSKI_AEF_CONTINUATION"
_AGENT_EXECUTION_SERVER_ACTOR_FIELD = "_server_runtime_actor_identity"


def _agent_execution_frontdoor_modules() -> tuple[Any, Any, Any, Any]:
    import grabowski_coding_agent_router as router
    import grabowski_execution_plan as execution_plan
    import grabowski_work_acquire as work_acquire
    import grabowski_agent_workspace as workspace

    return router, execution_plan, work_acquire, workspace


def _agent_execution_job_operator() -> Any:
    import grabowski_operator_core as operator

    return operator


def _agent_execution_controller_actor(parameters: dict[str, Any]) -> str:
    identity = parameters.get(_AGENT_EXECUTION_SERVER_ACTOR_FIELD)
    if identity is None:
        raise GripPreflightError(
            "mutable agent execution requires a server runtime actor identity"
        )
    try:
        actor = grabowski_merge_guard.verify_server_runtime_actor_identity(identity)
    except (TypeError, ValueError) as exc:
        raise GripPreflightError(
            "server runtime actor identity failed verification"
        ) from exc
    owner_id = actor.get("owner_id")
    if not isinstance(owner_id, str) or not owner_id.startswith("runtime-actor:"):
        raise GripPreflightError("server runtime actor identity has no concrete owner")
    return owner_id


def _agent_execution_text_parameter(
    parameters: dict[str, Any], name: str, *, maximum: int = 8192
) -> str:
    value = _string_parameter(parameters, name)
    if len(value.encode("utf-8")) > maximum or "\x00" in value:
        raise GripPreflightError(f"{name} parameter is too large or contains NUL")
    return value


def _agent_execution_int_parameter(
    parameters: dict[str, Any],
    name: str,
    *,
    default: int | None = None,
    minimum: int,
    maximum: int,
) -> int:
    value = parameters.get(name, default)
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise GripPreflightError(
            f"{name} parameter must be an integer between {minimum} and {maximum}"
        )
    return value


def _agent_execution_slug(value: str, *, maximum: int = 28) -> str:
    normalized = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return (normalized or "source")[:maximum].rstrip("-") or "source"



def _agent_execution_validate_hard_case_advisory(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    if not isinstance(value, dict) or value.get("kind") not in {
        "repeated_failure", "contradictory_evidence", "material_architecture"
    }:
        raise GripPreflightError("hard_case_advisory.kind is invalid")
    fields = {"kind", "evidence_refs"}
    if value["kind"] == "repeated_failure":
        fields.add("error_fingerprint")
    if set(value) != fields:
        raise GripPreflightError("hard_case_advisory has invalid fields")
    refs = value.get("evidence_refs")
    minimum = 1 if value["kind"] == "material_architecture" else 2
    if (
        not isinstance(refs, list) or not minimum <= len(refs) <= 8
        or any(not isinstance(ref, str) or not 8 <= len(ref) <= 256
               or any(ord(ch) < 32 or ord(ch) == 127 for ch in ref) for ref in refs)
        or len(set(refs)) != len(refs)
    ):
        raise GripPreflightError("hard_case_advisory requires distinct evidence references")
    if value["kind"] == "repeated_failure" and not _is_sha256_hex(value["error_fingerprint"]):
        raise GripPreflightError("repeated_failure requires a shared error SHA-256")
    return dict(value)


def _agent_execution_hard_case_advisory(
    *, signal: dict[str, Any], task_class: str, novelty: str,
    risk_flags: list[str], router: Any, repo: Path, head: str,
    source_identity_sha256: str, objective: str, duration_minutes: int,
    changed_files: int,
) -> dict[str, Any]:
    kind = signal["kind"]
    flags = set(risk_flags)
    qualified = (
        (kind == "repeated_failure" and "prior-attempt-failed" in flags
         and task_class in {"deep-debug", "complex-patch", "architecture", "migration"})
        or (kind == "contradictory_evidence" and novelty == "high"
            and task_class in {"deep-debug", "complex-patch", "architecture", "migration"})
        or (kind == "material_architecture" and novelty == "high"
            and "high-risk" in flags and task_class in {"architecture", "migration"})
    )
    base = {
        "schema_version": 1, "signal": kind,
        "evidence_refs_sha256": sha256_json(signal["evidence_refs"]),
        "authority": "advisory_only", "non_blocking": True,
        "automatic_apply": False,
    }
    if not qualified:
        return {**base, "state": "not-triggered", "reason": "unqualified_signal"}
    if flags.intersection(router.SENSITIVE_EXTERNAL_REVIEW_RISK_FLAGS):
        return {**base, "state": "withheld", "reason": "sensitive_context"}
    try:
        import grabowski_agent_competition as competition
        redact = getattr(competition.operator, "_redact", None)
        if not callable(redact) or redact(objective) != objective:
            return {**base, "state": "withheld", "reason": "objective_redaction_required"}
        # The canonical Candidate identity also hashes provider and prompt.
        # A stable request_id alone would not prevent a second Claude/Grok
        # start after route availability or the objective changes. Reuse the
        # existing create-only candidate directory as the durable claim.
        request_id = "hardcase-" + sha256_json({
            "source": source_identity_sha256, "signal": kind,
            "error": signal.get("error_fingerprint"),
        })[:32]

        request_digest = hashlib.sha256(request_id.encode("utf-8")).hexdigest()[:10]
        # Use the candidate store's existing request flock, with a reserved
        # identifier that never denotes an actual provider task.
        request_lock = f"gac-claude-contrast-0000000000-{request_digest}"
        with competition._competition_request_lock(request_lock):
            for entry in competition._competition_root().iterdir():
                if not re.fullmatch(
                    rf"gac-(?:claude|antigravity|opencode|openhands|agy|codex|grok)"
                    rf"-(?:competitor|contrast)-[0-9a-f]{{10}}-{request_digest}",
                    entry.name,
                ):
                    continue
                # Existing persisted or ambiguous start always wins over a
                # newly ranked route. Never retry an uncertain prior effect.
                if entry.is_symlink() or not entry.is_dir():
                    return {**base, "state": "unavailable",
                            "reason": "existing_incident_candidate_unsafe",
                            "retry_automatically": False}
                try:
                    previous = competition._validated_manifest(entry.name)
                except Exception:
                    return {**base, "state": "unavailable",
                            "reason": "existing_incident_start_unresolved",
                            "competition_id": entry.name,
                            "retry_automatically": False}
                if (
                    previous.get("request_id") != request_id
                    or previous.get("repository") != str(repo)
                    or previous.get("expected_head") != head
                ):
                    return {**base, "state": "unavailable",
                            "reason": "incident_claim_identity_collision",
                            "retry_automatically": False}
                original_route = previous.get("route_contract")
                return {
                    **base, "state": "reused",
                    "provider": previous.get("provider"),
                    "route_id": (
                        original_route.get("route_id")
                        if isinstance(original_route, dict) else None
                    ),
                    "request_id": request_id,
                    "competition_id": entry.name,
                    "task_id": previous.get("task_id"),
                    "readback_tool": "grabowski_agent_competition_status",
                    "does_not_establish": ["provider_success", "review_authority"],
                }
            choice = router.canonical_execution_route(
                "independent-review", changed_files=changed_files,
                duration_minutes=duration_minutes, novelty=novelty,
                risk_flags=risk_flags, latency_priority=False, need_review=True,
                verification_policy="independent_review", effect_profile="candidate",
            )
            candidates = [*choice.get("reviewers", []), *choice.get("review_fallbacks", [])]
            reviewer = next(
                (c for c in candidates if isinstance(c, dict)
                 and c.get("harness") == "claude"
                 and c.get("route_role") == "reviewer"
                 and c.get("paid_only") is not True
                 and isinstance(c.get("route"), str)), None
            )
            if reviewer is None:
                return {**base, "state": "unavailable", "reason": "no_subscription_route"}
            prompt = (
                "Independent READ-ONLY technical second opinion in German. "
                "Do not execute commands or modify any files. Separate supported facts, "
                "alternative hypotheses, discriminating tests and a smallest reversible "
                "repair. No API credits or paid fallback. Task: " + objective
            )
            started = competition.grabowski_agent_competition_start(
                request_id=request_id, provider=reviewer["harness"],
                mode="contrast", repository=str(repo), expected_head=head,
                task=prompt, allowed_paths=["README.md"], context_paths=["README.md"],
                forbidden_paths=[], primary_summary="Hard-case: " + kind,
                timeout_seconds=360, max_budget_usd=0, require_hard_budget=True,
                route_id=reviewer["route"], paid_execution_authorized=False,
            )
            if (not isinstance(started, dict) or not started.get("competition_id")
                    or not started.get("task_id")):
                return {**base, "state": "unavailable",
                        "reason": "candidate_start_receipt_incomplete",
                        "retry_automatically": False}
            return {
                **base, "state": "reused" if started.get("already_started") else "dispatched",
                "provider": reviewer["harness"], "model": reviewer.get("model"),
                "route_id": reviewer["route"], "request_id": request_id,
                "competition_id": started.get("competition_id"),
                "task_id": started.get("task_id"),
                "readback_tool": "grabowski_agent_competition_status",
                "does_not_establish": ["provider_success", "review_authority"],
            }
    except Exception as exc:
        return {
            **base, "state": "unavailable",
            "reason": "start_unavailable_or_outcome_unknown",
            "error_type": type(exc).__name__,
            "retry_automatically": False,
        }


def _agent_execution_route_command(
    route: Any,
    *,
    prompt: str,
    role: str,
) -> list[str]:
    if not isinstance(route, dict):
        raise GripPreflightError(f"canonical {role} route is missing")
    route_id = route.get("route")
    prefix = route.get("argv_prefix")
    harness = route.get("harness")
    if (
        not isinstance(route_id, str)
        or not route_id
        or not isinstance(prefix, list)
        or not prefix
        or any(not isinstance(item, str) or not item or "\x00" in item for item in prefix)
        or not isinstance(harness, str)
    ):
        raise GripPreflightError(f"canonical {role} route command contract is invalid")
    if route.get("paid_only") is True:
        raise GripPreflightError(f"canonical {role} route requires paid execution")
    if role == "writer":
        if (
            route.get("route_role") != "scoped-writer"
            or route.get("contrast_only") is True
            or route.get("execution_eligible_if_separately_authorized") is not True
        ):
            raise GripPreflightError(
                "canonical writer route is not eligible as the authoritative lane-scoped writer"
            )
    elif role == "review":
        if route.get("route_role") != "reviewer" or route.get("review_only") is not True:
            raise GripPreflightError("canonical review route is not reviewer-only")
    else:  # pragma: no cover - private caller contract
        raise GripPreflightError("unsupported agent execution role")

    command = list(prefix)
    if harness == "claude":
        permission = "acceptEdits" if role == "writer" else "plan"
        if "--permission-mode" in command:
            index = command.index("--permission-mode")
            if index + 1 >= len(command) or command[index + 1] != permission:
                raise GripPreflightError(
                    f"canonical {role} Claude route has incompatible permission mode"
                )
        elif not any(item.startswith("--permission-mode=") for item in command):
            command.extend(["--permission-mode", permission])
        for flag in ("-p", "--safe-mode", "--no-session-persistence"):
            if flag not in command:
                command.append(flag)
        command.append(prompt)
        return command
    if harness == "codex":
        if role == "review":
            return [*command, "exec", "--sandbox", "read-only", prompt]
        return [*command, "exec", "--sandbox", "workspace-write", prompt]
    if harness == "opencode" and role == "writer":
        return [*command, prompt]
    raise GripPreflightError(
        f"canonical {role} harness is not supported by the P5 one-shot command binder: {harness}"
    )


def _agent_execution_build_plan(
    execution_plan: Any,
    *,
    source_kind: str,
    source_id: str,
    route: dict[str, Any],
    write_paths: list[str],
    runtime_seconds: int,
) -> dict[str, Any]:
    executor = route.get("executor")
    verification_policy = route.get("verification_policy")
    if verification_policy == "competition":
        raise GripPreflightError(
            "P5 one-shot does not place competing writers in one Work Lane"
        )
    mutating_kind = "scoped_writer" if executor == "scoped_writer" else "controller"
    mutating_id = "writer" if executor == "scoped_writer" else "controller"
    topology = "writer_verify_reduce" if executor == "scoped_writer" else "direct"
    nodes = [
        {
            "node_id": mutating_id,
            "kind": mutating_kind,
            "critical": True,
            "mutates": True,
            "write_scope": write_paths,
        },
        {
            "node_id": "verifier",
            "kind": "verifier",
            "critical": True,
            "mutates": False,
            "write_scope": [],
        },
        {
            "node_id": "reducer",
            "kind": "reducer",
            "critical": True,
            "mutates": False,
            "write_scope": [],
        },
    ]
    edges = [
        {"from": mutating_id, "to": "verifier", "artifact": "CandidateManifest.v1"},
        {"from": "verifier", "to": "reducer", "artifact": "VerificationReceipt.v1"},
    ]
    plan = execution_plan.build_execution_plan(
        source_binding={"kind": source_kind, "id": source_id},
        route_decision=route,
        topology=topology,
        nodes=nodes,
        edges=edges,
        write_scope=write_paths,
        verification_policy=str(verification_policy),
        failure_policy={
            "on_indeterminate": "revise",
            "on_unknown_effect": "reconcile",
            "revision": "bounded",
        },
        budgets={
            "max_revisions": 1,
            "max_duration_seconds": runtime_seconds,
            "max_tool_calls": min(1000, max(20, len(write_paths) * 20)),
        },
        completion_policy={
            "required_nodes": [mutating_id, "verifier", "reducer"],
            "require_all_critical": True,
            "verifier_quorum": 1,
        },
    )
    return execution_plan.validate_execution_plan(plan)


DIAGNOSTIC_HINT = (
    "For failures, hangs or regressions, check current evidence before edits. "
    "For missing Heim-PC data use native reads, then host.diagnostics in the installed "
    "Operator-Entry (diagnosticToolkit). Stay within scope. Recheck the affected path after a fix."
)


def _agent_execution_source_request(
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    router, execution_plan, work_acquire, workspace = _agent_execution_frontdoor_modules()
    source_kind = _agent_execution_text_parameter(parameters, "source_kind", maximum=32)
    source_id = _agent_execution_text_parameter(parameters, "source_id", maximum=256)
    try:
        repo = Path(
            _agent_execution_text_parameter(parameters, "repo", maximum=4096)
        ).expanduser().resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise GripPreflightError("repo must resolve to an existing canonical checkout") from exc
    top = _git(repo, runner, ["rev-parse", "--show-toplevel"])
    if str(top.get("stdout", "")).strip() != str(repo):
        raise GripPreflightError("repo must be the canonical checkout root")
    source_revision = _sha_parameter(parameters, "source_revision").lower()
    if len(source_revision) != 40:
        raise GripPreflightError("source_revision must be one exact 40-character Git commit")
    head = str(_git(repo, runner, ["rev-parse", "HEAD"]).get("stdout", "")).strip().lower()
    if head != source_revision:
        raise GripPreflightError("canonical checkout HEAD drifted from source_revision")

    write_paths = _string_list_parameter(parameters, "write_paths")
    if not write_paths or len(write_paths) != len(set(write_paths)):
        raise GripPreflightError("write_paths must be a non-empty duplicate-free list")
    objective = _agent_execution_text_parameter(parameters, "objective")
    test_argv = _string_list_parameter(parameters, "test_argv")
    if not test_argv or any(not item or "\x00" in item for item in test_argv):
        raise GripPreflightError("test_argv must be a non-empty argv list")
    runtime_seconds = _agent_execution_int_parameter(
        parameters, "runtime_seconds", default=7200, minimum=120, maximum=86400
    )
    retention_until_unix = _agent_execution_int_parameter(
        parameters,
        "retention_until_unix",
        minimum=1,
        maximum=2**63 - 1,
    )
    if retention_until_unix < int(time.time()) + runtime_seconds + 600:
        raise GripPreflightError(
            "retention_until_unix must cover the runtime budget plus a 600-second closeout margin"
        )
    task_class = parameters.get("task_class", "bounded-patch")
    if not isinstance(task_class, str) or not task_class.strip():
        raise GripPreflightError("task_class must be a non-empty string")
    duration_minutes = _agent_execution_int_parameter(
        parameters,
        "duration_minutes",
        default=max(15, min(1440, runtime_seconds // 60)),
        minimum=1,
        maximum=1440,
    )
    novelty = parameters.get("novelty", "medium")
    if novelty not in {"low", "medium", "high"}:
        raise GripPreflightError("novelty must be low, medium or high")
    risk_flags = _string_list_parameter(parameters, "risk_flags")
    hard_case_signal = _agent_execution_validate_hard_case_advisory(
        parameters.get("hard_case_advisory")
    )
    verification_policy = parameters.get("verification_policy", "independent_review")
    if verification_policy not in {
        "deterministic", "self_review", "independent_review",
    }:
        raise GripPreflightError(
            "P5 one-shot verification_policy must be deterministic, self_review "
            "or independent_review"
        )
    effect_profile = parameters.get("effect_profile", "candidate")
    if effect_profile not in {"candidate", "delivery"}:
        raise GripPreflightError(
            "effect_profile must be candidate or delivery"
        )

    try:
        route = router.canonical_execution_route(
            task_class.strip(),
            changed_files=len(write_paths),
            duration_minutes=duration_minutes,
            novelty=novelty,
            risk_flags=risk_flags,
            latency_priority=False,
            need_review=verification_policy == "independent_review",
            verification_policy=verification_policy,
            effect_profile=effect_profile,
        )
    except Exception as exc:
        raise GripPreflightError("canonical execution routing failed") from exc
    if not isinstance(route, dict) or route.get("effect_profile") != effect_profile:
        raise GripPreflightError("canonical route effect profile differs from the request")
    try:
        execution_plan.route_binding_from_decision(route)
        plan = (
            None
            if route.get("direct_review_required") is True
            else _agent_execution_build_plan(
                execution_plan,
                source_kind=source_kind,
                source_id=source_id,
                route=route,
                write_paths=write_paths,
                runtime_seconds=runtime_seconds,
            )
        )
    except Exception as exc:
        raise GripPreflightError(
            "canonical route or ExecutionPlan failed immutable binding validation"
        ) from exc
    _check(receipt, "source-route-plan-bound", "pass", str(route.get("recommendation_sha256")))

    source_identity_material = {
        "source": {"kind": source_kind, "id": source_id},
        "repo": str(repo),
        "source_revision": source_revision,
        "write_paths": sorted(write_paths),
    }
    source_identity_sha256 = sha256_json(source_identity_material)
    request_material = {
        **source_identity_material,
        "objective": objective,
        "test_argv": test_argv,
        "task_class": task_class.strip(),
        "duration_minutes": duration_minutes,
        "novelty": novelty,
        "risk_flags": sorted(risk_flags),
        "verification_policy": verification_policy,
        "runtime_seconds": runtime_seconds,
        "retention_until_unix": retention_until_unix,
    }
    if effect_profile == "delivery":
        request_material["effect_profile"] = "delivery"
    request_sha256 = sha256_json(request_material)
    branch = f"feat/aef-{_agent_execution_slug(source_id)}-{source_identity_sha256[:10]}"
    target = repo.parent / f".grabowski-aef-{_agent_execution_slug(repo.name, maximum=16)}-{source_identity_sha256[:12]}"
    frontdoor = {
        "schema_version": 1,
        "kind": "agent_execution_frontdoor",
        "source": {"kind": source_kind, "id": source_id},
        "source_revision": source_revision,
        "source_identity_sha256": source_identity_sha256,
        "request_sha256": request_sha256,
        "route_recommendation_sha256": route.get("recommendation_sha256"),
        "execution_plan_id": plan.get("plan_id") if isinstance(plan, dict) else None,
        "executor": route.get("executor"),
        "writer_route": route.get("writer_route"),
        "verification_policy": verification_policy,
        "branch": branch,
        "target_path": str(target),
        "workspace_id": None,
        "lane_id": None,
        "lane_receipt_sha256": None,
        "reconcile_required": False,
        **({"effect_profile": "delivery"} if effect_profile == "delivery" else {}),
    }
    if route.get("direct_review_required") is True:
        if route.get("executor") != "controller" or route.get("direct_work_required") is True:
            raise GripPreflightError(
                "canonical direct-review route has inconsistent mutable-work authority"
            )
        _check(receipt, "source-controller-boundary", "pass", "direct-review")
        return {
            **frontdoor,
            "state": "controller_handback",
            "execution_plan": None,
            "review_binding": {
                "schema_version": 1,
                "kind": "controller_review_binding",
                "source": {"kind": source_kind, "id": source_id},
                "source_revision": source_revision,
                "route_recommendation_sha256": route.get("recommendation_sha256"),
                "verification_policy": verification_policy,
                "read_only": True,
            },
            "next_action": "controller_review_bound_source",
            "receipt_status": "passed",
            "stop": True,
        }
    controller_actor = _agent_execution_controller_actor(parameters)
    if hard_case_signal is not None:
        frontdoor["hard_case_advisory"] = _agent_execution_hard_case_advisory(
            signal=hard_case_signal, task_class=task_class.strip(), novelty=novelty,
            risk_flags=risk_flags, router=router, repo=repo, head=source_revision,
            source_identity_sha256=source_identity_sha256, objective=objective,
            duration_minutes=duration_minutes, changed_files=len(write_paths),
        )
    if route.get("executor") == "controller":
        if route.get("direct_work_required") is not True:
            raise GripPreflightError(
                "canonical controller route does not explicitly authorize direct mutable work"
            )
        lane_parameters = {
            "source_kind": source_kind,
            "source_id": source_id,
            "controller_actor": controller_actor,
            "controller_role": "controller",
            "repo": str(repo),
            "base_head": source_revision,
            "branch": branch,
            "target_path": str(target),
            "purpose": f"AEF P5 direct controller {source_kind}:{source_id} {request_sha256[:12]}",
            "retention_until_unix": retention_until_unix,
            "artifact_class": "implementation-worktree",
            "idempotency_key": f"aef-{source_identity_sha256[:20]}-{request_sha256[:20]}",
            "write_paths": write_paths,
            "execution_plan": plan,
            "ttl_seconds": min(86400, max(7200, runtime_seconds + 1800)),
        }
        try:
            work_acquire.operator._require_operator_mutation(
                "resource_lease", path=str(target), repo=str(repo)
            )
            work_acquire.operator._require_operator_capability("git_cli")
            lane = work_acquire.acquire_work(
                lane_parameters,
                audit_fn=work_acquire.operator.base._append_audit,
            )
        except Exception as exc:
            return {
                **frontdoor,
                "state": "lane_reconcile_required",
                "execution_plan": plan,
                "reconcile_required": True,
                "next_action": "read_back_source_lane_and_checkout_before_retry",
                "error": type(exc).__name__,
                "receipt_status": "blocked",
                "stop": True,
            }
        if not isinstance(lane, dict):
            return {
                **frontdoor,
                "state": "lane_reconcile_required",
                "execution_plan": plan,
                "reconcile_required": True,
                "next_action": "read_back_source_lane_and_checkout_before_retry",
                "error": "invalid_work_lane_result",
                "receipt_status": "blocked",
                "stop": True,
            }
        lane_id = lane.get("lane_id")
        lane_receipt_sha256 = lane.get("receipt_sha256")
        lane_inputs = lane.get("inputs")
        lane_exact = bool(
            lane.get("state") == "ready"
            and lane.get("next_action") == "controller_execute"
            and isinstance(lane_id, str)
            and re.fullmatch(r"[0-9a-f]{32}", lane_id)
            and isinstance(lane_receipt_sha256, str)
            and re.fullmatch(r"[0-9a-f]{64}", lane_receipt_sha256)
            and isinstance(lane_inputs, dict)
            and lane_inputs.get("execution_plan") == plan
            and lane_inputs.get("source") == {"kind": source_kind, "id": source_id}
            and lane_inputs.get("scoped_writer") is None
            and not isinstance(lane.get("writer_job"), dict)
            and not isinstance(lane.get("writer_start"), dict)
        )
        if not lane_exact:
            return {
                **frontdoor,
                "state": "lane_reconcile_required",
                "execution_plan": plan,
                "lane_id": lane_id,
                "lane_receipt_sha256": lane_receipt_sha256,
                "reconcile_required": True,
                "next_action": "read_back_source_lane_and_checkout_before_retry",
                "error": "work_lane_binding_not_exact",
                "receipt_status": "blocked",
                "stop": True,
            }
        _check(
            receipt,
            "source-lane-workspace-bound",
            "pass",
            f"controller-lane:{lane_id}",
        )
        return {
            **frontdoor,
            "state": "controller_lane_ready",
            "execution_plan": plan,
            "lane_id": lane_id,
            "lane_receipt_sha256": lane_receipt_sha256,
            "next_action": "controller_execute_bound_lane",
            "receipt_status": "passed",
            "stop": True,
        }

    selected_writer = route.get("scoped_writer")
    if not isinstance(selected_writer, dict) or selected_writer.get("route") != route.get("writer_route"):
        raise GripPreflightError("canonical scoped writer route binding is incomplete")
    writer_argv = _agent_execution_route_command(
        selected_writer,
        prompt=DIAGNOSTIC_HINT + "\n\n" + objective,
        role="writer",
    )
    if verification_policy == "independent_review":
        reviewers = route.get("reviewers")
        reviewer = reviewers[0] if isinstance(reviewers, list) and reviewers else None
        review_prompt = parameters.get("review_objective")
        if review_prompt is None:
            review_prompt = (
                "Review the exact frozen Candidate for the bound Source request. Be read-only and adversarial. "
                "Return only one JSON object with verdict PASS, NEEDS_CHANGE or BLOCK and a findings array. "
                "Reject authority drift, scope drift, duplicate effects, unbounded revision or unknown-effect retry."
            )
        elif not isinstance(review_prompt, str) or not review_prompt.strip():
            raise GripPreflightError("review_objective must be non-empty text when provided")
        review_argv = _agent_execution_route_command(
            reviewer,
            prompt=str(review_prompt).strip(),
            role="review",
        )
    elif verification_policy == "self_review":
        # The controller owns the semantic verdict. This is a non-executable
        # placeholder in the Workspace plan, NOT an executed role verdict.
        # collect() must return a frozen-Candidate handoff without starting it.
        review_argv = list(execution_plan.CONTROLLER_SELF_REVIEW_PENDING_ARGV)
    else:
        review_argv = [
            "python3",
            "-c",
            "import json; print(json.dumps({'verdict':'PASS','findings':[]}))",
        ]

    lane_parameters = {
        "source_kind": source_kind,
        "source_id": source_id,
        "controller_actor": controller_actor,
        "controller_role": "controller",
        "scoped_writer_actor": f"scoped-writer:{route['writer_route']}",
        "repo": str(repo),
        "base_head": source_revision,
        "branch": branch,
        "target_path": str(target),
        "purpose": (
            f"AEF P6 delivery {source_kind}:{source_id} {request_sha256[:12]}"
            if effect_profile == "delivery"
            else f"AEF P5 one-shot {source_kind}:{source_id} {request_sha256[:12]}"
        ),
        "retention_until_unix": retention_until_unix,
        "artifact_class": "implementation-worktree",
        "idempotency_key": f"aef-{source_identity_sha256[:20]}-{request_sha256[:20]}",
        "write_paths": write_paths,
        "execution_plan": plan,
        "ttl_seconds": min(86400, max(7200, runtime_seconds + 1800)),
    }
    try:
        work_acquire.operator._require_operator_mutation(
            "resource_lease", path=str(target), repo=str(repo)
        )
        work_acquire.operator._require_operator_capability("git_cli")
        lane = work_acquire.acquire_work(
            lane_parameters,
            audit_fn=work_acquire.operator.base._append_audit,
        )
    except Exception as exc:
        return {
            **frontdoor,
            "state": "lane_reconcile_required",
            "execution_plan": plan,
            "reconcile_required": True,
            "next_action": "read_back_source_lane_and_checkout_before_retry",
            "error": type(exc).__name__,
            "receipt_status": "blocked",
            "stop": True,
        }
    if not isinstance(lane, dict):
        return {
            **frontdoor,
            "state": "lane_reconcile_required",
            "execution_plan": plan,
            "reconcile_required": True,
            "next_action": "read_back_source_lane_and_checkout_before_retry",
            "error": "invalid_work_lane_result",
            "receipt_status": "blocked",
            "stop": True,
        }
    lane_id = lane.get("lane_id")
    lane_receipt_sha256 = lane.get("receipt_sha256")
    lane_inputs = lane.get("inputs")
    expected_writer_actor = f"scoped-writer:{route['writer_route']}"
    lane_exact = bool(
        lane.get("state") == "ready"
        and isinstance(lane_id, str)
        and re.fullmatch(r"[0-9a-f]{32}", lane_id)
        and isinstance(lane_receipt_sha256, str)
        and re.fullmatch(r"[0-9a-f]{64}", lane_receipt_sha256)
        and isinstance(lane_inputs, dict)
        and lane_inputs.get("execution_plan") == plan
        and lane_inputs.get("source") == {"kind": source_kind, "id": source_id}
        and lane_inputs.get("scoped_writer") == {
            "actor": expected_writer_actor,
            "role": "scoped_writer",
        }
        and not isinstance(lane.get("writer_job"), dict)
        and not isinstance(lane.get("writer_start"), dict)
    )
    if not lane_exact:
        return {
            **frontdoor,
            "state": "lane_reconcile_required",
            "execution_plan": plan,
            "lane_id": lane_id,
            "lane_receipt_sha256": lane_receipt_sha256,
            "reconcile_required": True,
            "next_action": "read_back_source_lane_and_checkout_before_retry",
            "error": "work_lane_binding_not_exact",
            "receipt_status": "blocked",
            "stop": True,
        }

    assert isinstance(lane_id, str)
    assert isinstance(lane_receipt_sha256, str)
    expected_workspace_id: str | None = None
    try:
        expected_workspace_id, _ = workspace._lane_workspace_identity(source_id, repo, lane_id)
        created = workspace.grabowski_agent_workspace_create(
            binding_kind=source_kind,
            binding_id=source_id,
            repository=str(repo),
            expected_base_head=source_revision,
            writer_branch=branch,
            writer_worktree=str(target),
            allowed_paths=write_paths,
            forbidden_paths=[],
            writer_argv=writer_argv,
            test_argv=test_argv,
            review_argv=review_argv,
            runtime_seconds=runtime_seconds,
            memory_max_bytes=None,
            lane_id=lane_id,
            expected_lane_receipt_sha256=lane_receipt_sha256,
        )
    except Exception as exc:
        status = None
        if expected_workspace_id is not None:
            try:
                status = workspace.grabowski_agent_workspace_status(expected_workspace_id)
            except Exception:
                pass
        return {
            **frontdoor,
            "state": "workspace_reconcile_required",
            "execution_plan": plan,
            "lane_id": lane_id,
            "lane_receipt_sha256": lane_receipt_sha256,
            "workspace_id": expected_workspace_id,
            "workspace_status": status,
            "reconcile_required": True,
            "next_action": "read_back_lane_backed_workspace_before_retry",
            "error": type(exc).__name__,
            "receipt_status": "blocked",
            "stop": True,
        }
    created_workspace = created.get("workspace") if isinstance(created, dict) else None
    resources_value = created_workspace.get("resources") if isinstance(created_workspace, dict) else None
    binding = resources_value.get("lane_binding") if isinstance(resources_value, dict) else None
    workspace_id = created_workspace.get("workspace_id") if isinstance(created_workspace, dict) else None
    if (
        workspace_id != expected_workspace_id
        or not isinstance(binding, dict)
        or binding.get("lane_id") != lane_id
        or binding.get("receipt_sha256") != lane_receipt_sha256
    ):
        return {
            **frontdoor,
            "state": "workspace_reconcile_required",
            "execution_plan": plan,
            "lane_id": lane_id,
            "lane_receipt_sha256": lane_receipt_sha256,
            "workspace_id": expected_workspace_id,
            "reconcile_required": True,
            "next_action": "read_back_lane_backed_workspace_before_retry",
            "error": "workspace_binding_not_exact",
            "receipt_status": "blocked",
            "stop": True,
        }
    _check(receipt, "source-lane-workspace-bound", "pass", str(workspace_id))
    return {
        **frontdoor,
        "state": "workspace_ready",
        "execution_plan": plan,
        "lane_id": lane_id,
        "lane_receipt_sha256": lane_receipt_sha256,
        "workspace_id": workspace_id,
        "writer_command_sha256": sha256_json(writer_argv),
        "review_command_sha256": sha256_json(review_argv),
        "stop": False,
    }


def _agent_execution_start_continuation(
    workspace: Any,
    *,
    workspace_id: str,
    base: str,
    title: str,
    body: str,
) -> dict[str, Any]:
    if os.environ.get(_AGENT_EXECUTION_CONTINUATION_ENV) == "1":
        return {
            "state": "continuation_runner",
            "started": False,
            "reused": True,
            "unit": None,
        }
    try:
        manifest = workspace._manifest(workspace_id)
    except Exception as exc:
        return {
            "state": "continuation_reconcile_required",
            "started": False,
            "reused": False,
            "unit": None,
            "error": type(exc).__name__,
        }
    resources_value = manifest.get("resources") if isinstance(manifest, dict) else None
    runtime_identity = manifest.get("runtime_identity") if isinstance(manifest, dict) else None
    deadline = resources_value.get("runtime_deadline_unix") if isinstance(resources_value, dict) else None
    repository = manifest.get("repository") if isinstance(manifest, dict) else None
    runtime_identity_sha256 = (
        runtime_identity.get("identity_sha256")
        if isinstance(runtime_identity, dict)
        else None
    )
    if (
        isinstance(deadline, bool)
        or not isinstance(deadline, int)
        or not isinstance(repository, str)
        or not repository
        or not isinstance(runtime_identity_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", runtime_identity_sha256) is None
    ):
        return {
            "state": "continuation_reconcile_required",
            "started": False,
            "reused": False,
            "unit": None,
            "error": "workspace_continuation_binding_invalid",
        }
    remaining = deadline - int(time.time())
    if remaining < 120:
        return {
            "state": "continuation_reconcile_required",
            "started": False,
            "reused": False,
            "unit": None,
            "error": "workspace_runtime_budget_exhausted",
        }
    payload = canonical_json(
        {
            "workspace_id": workspace_id,
            "base": base,
            "title": title,
            "body": body,
        }
    )
    job_runtime = min(86400, max(120, remaining))
    command = [
        sys.executable,
        "-m",
        "grabowski_grips",
        "--aef-continue",
        payload,
        str(job_runtime),
    ]
    identity = sha256_json(
        {
            "payload": payload,
            "repository": repository,
            "runtime_identity_sha256": runtime_identity_sha256,
        }
    )
    unit = f"grabowski-job-aef-{identity[:16]}"
    operator = _agent_execution_job_operator()
    expected_argv_sha256 = operator._argv_hash(command)
    try:
        existing = operator._read_job_metadata(unit)
    except Exception:
        existing = None
    if isinstance(existing, dict):
        exact_existing = bool(
            existing.get("argv_sha256") == expected_argv_sha256
            and existing.get("cwd") == repository
        )
        if not exact_existing:
            return {
                "state": "continuation_reconcile_required",
                "started": False,
                "reused": False,
                "unit": unit,
                "error": "existing_continuation_identity_mismatch",
            }
        final_status = existing.get("final_status")
        if final_status in {"launch_submitted", "running"}:
            return {
                "state": "continuation_reused",
                "started": False,
                "reused": True,
                "unit": unit,
                "job_id": existing.get("job_id"),
                "argv_sha256": expected_argv_sha256,
                "final_status": final_status,
            }
        return {
            "state": "continuation_reconcile_required",
            "started": False,
            "reused": False,
            "unit": unit,
            "job_id": existing.get("job_id"),
            "argv_sha256": expected_argv_sha256,
            "final_status": final_status,
            "error": "existing_continuation_is_terminal",
        }
    try:
        operator._require_operator_mutation(
            "durable_job", path=repository, repo=repository
        )
        started = operator._start_job(
            command,
            cwd=repository,
            runtime_seconds=job_runtime,
            reserved_unit=unit,
        )
    except Exception as exc:
        try:
            readback = operator._read_job_metadata(unit)
        except Exception:
            readback = None
        if (
            isinstance(readback, dict)
            and readback.get("argv_sha256") == expected_argv_sha256
            and readback.get("cwd") == repository
        ):
            return {
                "state": "continuation_start_reconciled",
                "started": False,
                "reused": True,
                "unit": unit,
                "job_id": readback.get("job_id"),
                "argv_sha256": expected_argv_sha256,
                "final_status": readback.get("final_status"),
            }
        return {
            "state": "continuation_reconcile_required",
            "started": False,
            "reused": False,
            "unit": unit,
            "error": type(exc).__name__,
        }
    if (
        not isinstance(started, dict)
        or started.get("unit") != unit
        or started.get("argv_sha256") != expected_argv_sha256
    ):
        return {
            "state": "continuation_reconcile_required",
            "started": False,
            "reused": False,
            "unit": unit,
            "error": "continuation_start_receipt_invalid",
        }
    return {
        "state": "continuation_started",
        "started": True,
        "reused": False,
        "unit": unit,
        "job_id": started.get("job_id"),
        "argv_sha256": expected_argv_sha256,
        "final_status": started.get("final_status"),
    }


def _agent_execution_continuation_cli(arguments: list[str] | None = None) -> int:
    values = list(sys.argv[1:] if arguments is None else arguments)
    if len(values) != 3 or values[0] != "--aef-continue":
        return 64
    try:
        parameters = json.loads(values[1])
        runtime_seconds = int(values[2])
    except (TypeError, ValueError, json.JSONDecodeError):
        return 64
    if not isinstance(parameters, dict) or not 120 <= runtime_seconds <= 86400:
        return 64
    os.environ[_AGENT_EXECUTION_CONTINUATION_ENV] = "1"
    deadline = time.monotonic() + runtime_seconds
    while True:
        result = run_grip(
            "agent-execution-happy-path",
            parameters,
            allow_mutation=True,
        )
        receipt = result.get("receipt") if isinstance(result, dict) else None
        output = result.get("output") if isinstance(result, dict) else None
        receipt_status = receipt.get("status") if isinstance(receipt, dict) else None
        state = output.get("state") if isinstance(output, dict) else None
        print(
            json.dumps(
                {
                    "workspace_id": parameters.get("workspace_id"),
                    "receipt_status": receipt_status,
                    "state": state,
                    "integration_ready": bool(
                        isinstance(output, dict) and output.get("integration_ready") is True
                    ),
                    "reconcile_required": bool(
                        isinstance(output, dict) and output.get("reconcile_required") is True
                    ),
                },
                sort_keys=True,
            ),
            flush=True,
        )
        if state != "pending":
            return 0 if isinstance(output, dict) and output.get("integration_ready") is True else 2
        if time.monotonic() + 5 >= deadline:
            return 75
        time.sleep(5)

def _agent_execution_happy_path_modules() -> tuple[Any, Any]:
    import grabowski_execution_coordinator as coordinator
    import grabowski_agent_workspace as workspace

    return coordinator, workspace


def _agent_execution_bound_writer_command(workspace: Any, workspace_id: str) -> list[str]:
    try:
        manifest = workspace._manifest(workspace_id)
    except Exception as exc:
        raise GripPreflightError("workspace manifest is not safely readable") from exc
    if not isinstance(manifest, dict) or not workspace._lane_backed(manifest):
        raise GripPreflightError("agent execution happy path requires a lane-backed Agent Workspace")
    commands = manifest.get("commands")
    command = commands.get("writer") if isinstance(commands, dict) else None
    if (
        not isinstance(command, list)
        or not command
        or any(not isinstance(item, str) or not item or "\x00" in item for item in command)
    ):
        raise GripPreflightError("workspace bound writer command is invalid")
    return list(command)


def _agent_execution_bound_effect_profile(
    workspace: Any,
    workspace_id: str,
    *,
    frontdoor: dict[str, Any] | None,
) -> str:
    if isinstance(frontdoor, dict):
        plan = frontdoor.get("execution_plan")
        route_binding = plan.get("route_binding") if isinstance(plan, dict) else None
        profile = (
            route_binding.get("effect_profile")
            if isinstance(route_binding, dict)
            else None
        )
        if profile in {"candidate", "delivery"}:
            return str(profile)
        raise GripPreflightError("Source-mode ExecutionPlan effect profile is invalid")
    try:
        manifest = workspace._manifest(workspace_id)
    except Exception as exc:
        raise GripPreflightError("workspace manifest is not safely readable") from exc
    if not isinstance(manifest, dict) or not workspace._lane_backed(manifest):
        raise GripPreflightError("effect profile requires a lane-backed Agent Workspace")
    resources_value = manifest.get("resources")
    lane_binding = (
        resources_value.get("lane_binding")
        if isinstance(resources_value, dict)
        else None
    )
    # P1-P5 lane workspaces without a bound P6 profile remain Candidate-mode.
    if not isinstance(lane_binding, dict) or not hasattr(workspace, "_lane_receipt"):
        return "candidate"
    lane_id = lane_binding.get("lane_id")
    lane_receipt_sha256 = lane_binding.get("receipt_sha256")
    if not isinstance(lane_id, str) or not isinstance(lane_receipt_sha256, str):
        return "candidate"
    try:
        lane = workspace._lane_receipt(lane_id, lane_receipt_sha256)
    except Exception as exc:
        raise GripPreflightError("bound Work Lane is not safely readable") from exc
    inputs = lane.get("inputs") if isinstance(lane, dict) else None
    plan = inputs.get("execution_plan") if isinstance(inputs, dict) else None
    if plan is None:
        return "candidate"
    try:
        import grabowski_execution_plan as execution_plan

        validated = execution_plan.validate_execution_plan(plan)
    except Exception as exc:
        raise GripPreflightError("bound ExecutionPlan.v1 is invalid") from exc
    profile = validated["route_binding"]["effect_profile"]
    if profile == "delivery" and validated["route_binding"]["executor"] != "scoped_writer":
        raise GripPreflightError("delivery profile drifted from scoped_writer authority")
    return str(profile)


def _agent_execution_closed_candidate(status: Any) -> dict[str, Any] | None:
    if not isinstance(status, dict):
        return None
    if (
        status.get("ownership_mode") != "work_lane"
        or status.get("closed") is not True
        or status.get("closure_outcome") != "successful"
    ):
        return None
    close_integrity = status.get("close_integrity")
    if close_integrity is not None and (
        not isinstance(close_integrity, dict) or close_integrity.get("valid") is not True
    ):
        return None
    collection = status.get("collection")
    collection_integrity = status.get("collection_integrity")
    if (
        not isinstance(collection, dict)
        or collection.get("state") != "complete"
        or (
            collection_integrity is not None
            and (
                not isinstance(collection_integrity, dict)
                or collection_integrity.get("valid") is not True
            )
        )
    ):
        return None
    candidate = collection.get("candidate_manifest")
    summary = collection.get("verification_summary")
    tests = collection.get("tests")
    review = collection.get("review")
    if not all(isinstance(item, dict) for item in (candidate, summary, tests, review)):
        return None
    candidate_id = candidate.get("candidate_id")
    result_sha256 = collection.get("result_sha256")
    writer_head = collection.get("writer_head")
    diff_sha256 = collection.get("diff_sha256")
    round_number = candidate.get("round")
    if not (
        isinstance(candidate_id, str)
        and re.fullmatch(r"[0-9a-f]{64}", candidate_id)
        and isinstance(result_sha256, str)
        and re.fullmatch(r"[0-9a-f]{64}", result_sha256)
        and isinstance(writer_head, str)
        and re.fullmatch(r"[0-9a-f]{40}", writer_head)
        and isinstance(diff_sha256, str)
        and re.fullmatch(r"[0-9a-f]{64}", diff_sha256)
        and type(round_number) is int
        and round_number in {1, 2}
        and status.get("candidate_round") == round_number
        and summary.get("outcome") == "PASS"
        and tests.get("status") == "passed"
        and review.get("status") == "passed"
        and review.get("verdict") == "PASS"
        and review.get("findings") == []
        and status.get("failed_roles") in ([], None)
        and status.get("incomplete_roles") in ([], None)
    ):
        return None
    return {
        "candidate_id": candidate_id,
        "result_sha256": result_sha256,
        "writer_head": writer_head,
        "diff_sha256": diff_sha256,
        "candidate_round": round_number,
    }


def _run_agent_execution_happy_path(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
    github_runner: GithubRunner,
) -> dict[str, Any]:
    allowed = {
        "workspace_id",
        "base",
        "title",
        "body",
        *_AGENT_EXECUTION_SOURCE_FIELDS,
        _AGENT_EXECUTION_SERVER_ACTOR_FIELD,
    }
    unknown = sorted(set(parameters) - allowed)
    if unknown:
        raise GripPreflightError(
            "agent-execution-happy-path does not accept caller-selected branch, target, Candidate or revision fields: "
            + ", ".join(unknown)
        )
    base = _short_branch_name(parameters, "base")
    title = _string_parameter(parameters, "title")
    body = parameters.get("body", "")
    if not isinstance(body, str):
        raise GripPreflightError("body parameter must be a string when provided")

    source_fields_present = sorted(set(parameters) & _AGENT_EXECUTION_SOURCE_FIELDS)
    supplied_workspace_id = parameters.get("workspace_id")
    frontdoor: dict[str, Any] | None = None
    if supplied_workspace_id is not None:
        if source_fields_present:
            raise GripPreflightError(
                "workspace_id resume mode may not be combined with Source-mode fields"
            )
        workspace_id = _string_parameter(parameters, "workspace_id")
        _check(
            receipt,
            "source-route-plan-bound",
            "skip",
            "existing workspace resume mode",
        )
        _check(
            receipt,
            "source-lane-workspace-bound",
            "skip",
            "existing workspace resume mode",
        )
    else:
        missing = sorted(
            {
                "source_kind",
                "source_id",
                "repo",
                "source_revision",
                "write_paths",
                "objective",
                "test_argv",
                "retention_until_unix",
            }
            - set(parameters)
        )
        if missing:
            raise GripPreflightError(
                "Source mode is missing required fields: " + ", ".join(missing)
            )
        frontdoor = _agent_execution_source_request(parameters, receipt, runner)
        if frontdoor.get("stop") is True:
            return {
                **frontdoor,
                "integration_ready": False,
                "reconcile_required": bool(frontdoor.get("reconcile_required")),
            }
        workspace_id = str(frontdoor["workspace_id"])

    coordinator, workspace = _agent_execution_happy_path_modules()
    revision_argv = _agent_execution_bound_writer_command(workspace, workspace_id)
    effect_profile = _agent_execution_bound_effect_profile(
        workspace,
        workspace_id,
        frontdoor=frontdoor,
    )
    _check(receipt, "revision-command-server-bound", "pass", "workspace manifest writer command")

    def with_frontdoor(value: dict[str, Any]) -> dict[str, Any]:
        return {**value, **({"frontdoor": frontdoor} if frontdoor is not None else {})}

    try:
        coordinated = coordinator.run_workspace_candidate_coordinator(
            workspace_id,
            revision_argv=revision_argv,
            max_polls=4,
            poll_seconds=0,
        )
    except Exception as exc:
        _check(receipt, "workspace-coordinator-bound", "fail", type(exc).__name__)
        return with_frontdoor(
            {
                "state": "coordinator_reconcile_required",
                "integration_ready": False,
                "workspace_id": workspace_id,
                "coordinator": None,
                "reconcile_required": True,
                "next_action": "read_back_workspace_before_any_coordinator_retry",
                "error": type(exc).__name__,
                "receipt_status": "blocked",
            }
        )
    if not isinstance(coordinated, dict) or coordinated.get("workspace_id") != workspace_id:
        _check(receipt, "workspace-coordinator-bound", "fail", "invalid coordinator binding")
        return with_frontdoor(
            {
                "state": "coordinator_reconcile_required",
                "integration_ready": False,
                "workspace_id": workspace_id,
                "coordinator": coordinated,
                "reconcile_required": True,
                "next_action": "read_back_workspace_before_any_coordinator_retry",
                "receipt_status": "blocked",
            }
        )
    _check(receipt, "workspace-coordinator-bound", "pass", str(coordinated.get("state")))
    coordinator_state = coordinated.get("state")
    if coordinator_state == "pending":
        if coordinated.get("reason") == "controller_self_review_pending":
            # A controller review must be a real later source-bound action.
            # Do not launch a background continuation that would re-run the
            # same sentinel forever or claim technical tests are reviewer PASS.
            return with_frontdoor({
                "state": "controller_self_review_pending",
                "integration_ready": False,
                "workspace_id": workspace_id,
                "coordinator": coordinated,
                "continuation": None,
                "reconcile_required": False,
                "next_action": "controller_self_review_bound_candidate",
                "receipt_status": "passed",
            })
        continuation = _agent_execution_start_continuation(
            workspace,
            workspace_id=workspace_id,
            base=base,
            title=title,
            body=body,
        )
        if continuation.get("state") == "continuation_reconcile_required":
            _check(
                receipt,
                "durable-continuation-bound",
                "fail",
                str(continuation.get("error")),
            )
            return with_frontdoor(
                {
                    "state": "continuation_reconcile_required",
                    "integration_ready": False,
                    "workspace_id": workspace_id,
                    "coordinator": coordinated,
                    "continuation": continuation,
                    "reconcile_required": True,
                    "next_action": "read_back_continuation_job_and_workspace_before_retry",
                    "receipt_status": "blocked",
                }
            )
        _check(
            receipt,
            "durable-continuation-bound",
            "pass",
            str(continuation.get("state")),
        )
        return with_frontdoor(
            {
                "state": "pending",
                "integration_ready": False,
                "workspace_id": workspace_id,
                "coordinator": coordinated,
                "continuation": continuation,
                "reconcile_required": False,
                "next_action": (
                    "continuation_poll"
                    if continuation.get("state") == "continuation_runner"
                    else "observe_continuation_job"
                ),
                "receipt_status": "passed",
            }
        )
    _check(
        receipt,
        "durable-continuation-bound",
        "skip",
        "coordinator reached a non-pending state in the current call",
    )
    if coordinator_state in {"blocked", "revision_required"}:
        return with_frontdoor(
            {
                "state": "blocked",
                "integration_ready": False,
                "workspace_id": workspace_id,
                "coordinator": coordinated,
                "reconcile_required": False,
                "next_action": "inspect_workspace_coordinator_blocker",
                "receipt_status": "blocked",
            }
        )
    if coordinator_state == "reconcile_required":
        return with_frontdoor(
            {
                "state": "reconcile_required",
                "integration_ready": False,
                "workspace_id": workspace_id,
                "coordinator": coordinated,
                "reconcile_required": True,
                "next_action": "perform_named_workspace_readback_before_retry",
                "receipt_status": "blocked",
            }
        )
    if coordinator_state not in {"closed", "verified_candidate_closed"}:
        return with_frontdoor(
            {
                "state": "coordinator_reconcile_required",
                "integration_ready": False,
                "workspace_id": workspace_id,
                "coordinator": coordinated,
                "reconcile_required": True,
                "next_action": "read_back_workspace_before_any_integration_effect",
                "receipt_status": "blocked",
            }
        )
    candidate = _agent_execution_closed_candidate(coordinated.get("status"))
    if candidate is None:
        _check(receipt, "closed-candidate-exact", "fail", "closed PASS Candidate binding invalid")
        return with_frontdoor(
            {
                "state": "closed_candidate_reconcile_required",
                "integration_ready": False,
                "workspace_id": workspace_id,
                "coordinator": coordinated,
                "reconcile_required": True,
                "next_action": "inspect_closed_workspace_candidate_evidence",
                "receipt_status": "blocked",
            }
        )
    _check(receipt, "closed-candidate-exact", "pass", candidate["candidate_id"])
    if effect_profile == "delivery":
        delivery = _run_candidate_delivery_profile(
            workspace_id=workspace_id,
            expected_candidate_id=candidate["candidate_id"],
            expected_result_sha256=candidate["result_sha256"],
            base=base,
            title=title,
            body=body,
            runner=runner,
            github_runner=github_runner,
        )
        if delivery.get("delivery_ready") is not True:
            _check(
                receipt,
                "candidate-integration-composed",
                "fail",
                str(delivery.get("state")),
            )
            _check(
                receipt,
                "unknown-effect-no-retry",
                "pass",
                str(delivery.get("next_action")),
            )
            return with_frontdoor(
                {
                    **delivery,
                    "workspace_id": workspace_id,
                    "candidate": candidate,
                    "coordinator": coordinated,
                    "integration_ready": False,
                    "receipt_status": "blocked",
                }
            )
        terminalization = _controller_terminalize_delivered_source(
            delivery=delivery,
            runner=runner,
            github_runner=github_runner,
        )
        if terminalization.get("terminalized") is not True:
            _check(
                receipt,
                "candidate-integration-composed",
                "fail",
                str(terminalization.get("state")),
            )
            _check(
                receipt,
                "unknown-effect-no-retry",
                "pass",
                str(terminalization.get("next_action")),
            )
            return with_frontdoor(
                {
                    **delivery,
                    "state": str(terminalization.get("state")),
                    "workspace_id": workspace_id,
                    "candidate": candidate,
                    "coordinator": coordinated,
                    "terminalization": terminalization,
                    "integration_ready": True,
                    "cleanup_complete": False,
                    "reconcile_required": True,
                    "next_action": terminalization.get("next_action"),
                    "receipt_status": "blocked",
                }
            )
        _check(
            receipt,
            "candidate-integration-composed",
            "pass",
            str(delivery.get("state")),
        )
        _check(
            receipt,
            "unknown-effect-no-retry",
            "pass",
            "delivery publication has exact remote and PR readback",
        )
        return with_frontdoor(
            {
                **delivery,
                "state": "integration_ready",
                "workspace_id": workspace_id,
                "candidate": candidate,
                "coordinator": coordinated,
                "terminalization": terminalization,
                "integration_ready": True,
                "cleanup_complete": True,
                "reconcile_required": False,
                "next_action": "observe_ci_and_review_then_merge_under_controller_authority",
                "later_correction": "open_a_new_lane; never revive_this_terminalized_source_lane",
                "nonclaims": [
                    "merge remains controller-only",
                    "deployment remains controller-only",
                    "delivery does not authorize source-lane revival",
                ],
                "receipt_status": "passed",
            }
        )
    integration = run_grip(
        "candidate-integration-ready",
        {
            "workspace_id": workspace_id,
            "expected_candidate_id": candidate["candidate_id"],
            "expected_result_sha256": candidate["result_sha256"],
            "base": base,
            "title": title,
            "body": body,
        },
        allow_mutation=True,
        command_runner=runner,
        github_runner=github_runner,
    )
    integration_receipt = integration.get("receipt") if isinstance(integration, dict) else None
    integration_output = integration.get("output") if isinstance(integration, dict) else None
    nested_status = integration_receipt.get("status") if isinstance(integration_receipt, dict) else None
    if not isinstance(integration_output, dict) or nested_status not in {"passed", "blocked", "failed"}:
        _check(receipt, "candidate-integration-composed", "fail", "nested integration receipt invalid")
        return with_frontdoor(
            {
                "state": "integration_reconcile_required",
                "integration_ready": False,
                "workspace_id": workspace_id,
                "candidate": candidate,
                "coordinator": coordinated,
                "integration": integration,
                "reconcile_required": True,
                "next_action": "read_back_candidate_adoption_branch_and_pr_before_retry",
                "receipt_status": "blocked",
            }
        )
    if nested_status == "failed":
        _check(receipt, "candidate-integration-composed", "fail", "nested integration effect is not safely terminal")
        _check(receipt, "unknown-effect-no-retry", "pass", "failed nested effect requires authoritative readback before retry")
        return with_frontdoor(
            {
                "state": "integration_reconcile_required",
                "integration_ready": bool(integration_output.get("integration_ready") is True),
                "workspace_id": workspace_id,
                "candidate": candidate,
                "coordinator": coordinated,
                "integration": integration,
                "reconcile_required": True,
                "next_action": "read_back_candidate_adoption_branch_and_pr_before_retry",
                "receipt_status": "blocked",
            }
        )
    _check(
        receipt,
        "candidate-integration-composed",
        "pass" if integration_output.get("integration_ready") is True else "fail",
        str(integration_output.get("state")),
    )
    _check(
        receipt,
        "unknown-effect-no-retry",
        "pass",
        "coordinator and candidate integration expose named reconcile boundaries",
    )
    return with_frontdoor(
        {
            **integration_output,
            "workspace_id": workspace_id,
            "candidate": candidate,
            "coordinator": coordinated,
            "integration": integration,
            "receipt_status": nested_status,
        }
    )


def _candidate_integration_modules() -> tuple[Any, Any, Any, Any, Any]:
    import grabowski_agent_workspace as workspace
    import grabowski_work_acquire as work_acquire
    import grabowski_lane_closeout as lane_closeout
    import grabowski_resources as resource_store
    import grabowski_checkouts as checkouts

    return workspace, work_acquire, lane_closeout, resource_store, checkouts


def _candidate_sha256_parameter(parameters: dict[str, Any], name: str) -> str:
    value = _string_parameter(parameters, name).lower()
    if re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise GripPreflightError(f"{name} parameter must be a lowercase SHA-256")
    return value


def _candidate_lane_record(work_acquire: Any, lane_id: str) -> dict[str, Any]:
    try:
        with work_acquire._lane_lock(lane_id) as receipt_path:
            record = work_acquire._read_state(receipt_path)
    except Exception as exc:
        raise GripActionError("source Work Lane is not safely readable") from exc
    if not isinstance(record, dict) or record.get("lane_id") != lane_id:
        raise GripActionError("source Work Lane receipt is missing or mismatched")
    return record


def _candidate_process_readback(checkouts: Any, worktree: Path) -> list[dict[str, Any]]:
    try:
        observed = checkouts._processes_under([worktree])
    except Exception as exc:
        raise GripActionError("source workspace process liveness is not safely observable") from exc
    if not isinstance(observed, list) or any(not isinstance(item, dict) for item in observed):
        raise GripActionError("source workspace process readback is invalid")
    return observed


def _candidate_lane_lease_snapshots(
    resource_store: Any,
    *,
    owner_id: str,
    resource_keys: list[str],
    allow_all_absent: bool = False,
) -> list[dict[str, Any]]:
    try:
        observed = resource_store.inspect_resources(resource_keys)
    except Exception as exc:
        raise GripActionError("source Work Lane leases are not safely observable") from exc
    if not isinstance(observed, dict):
        raise GripActionError("source Work Lane lease readback is invalid")
    if not observed and allow_all_absent:
        return []
    if set(observed) != set(resource_keys):
        raise GripActionError("source Work Lane leases are partial, missing or drifted")
    snapshots: list[dict[str, Any]] = []
    for key in sorted(resource_keys):
        lease = observed.get(key)
        if not isinstance(lease, dict) or lease.get("owner_id") != owner_id:
            raise GripActionError("source Work Lane lease ownership drifted")
        snapshots.append(dict(lease))
    return snapshots


def _candidate_lane_lease_preservation_readback(
    work_acquire: Any,
    record: dict[str, Any],
    *,
    expected_snapshots: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    """Compare owner-wide current leases with the exact pre-effect observation."""
    if expected_snapshots is None or any(
        not isinstance(item, dict) for item in expected_snapshots
    ):
        return {"leases_preserved": None, "lease_state": "ambiguous_or_partial"}
    try:
        _, _, current_snapshots = (
            work_acquire._terminal_lane_resource_observation(record)
        )
    except Exception:
        return {"leases_preserved": None, "lease_state": "ambiguous_or_partial"}
    if not expected_snapshots:
        if not current_snapshots:
            return {"leases_preserved": False, "lease_state": "absent"}
        return {"leases_preserved": None, "lease_state": "ambiguous_or_partial"}
    if current_snapshots == expected_snapshots:
        return {"leases_preserved": True, "lease_state": "preserved"}
    if not current_snapshots:
        return {"leases_preserved": False, "lease_state": "absent"}
    return {"leases_preserved": None, "lease_state": "ambiguous_or_partial"}


def _publication_task_ids(body: str) -> list[str]:
    # Preserve duplicate structured declarations, but also recognize the
    # consumer's legacy inline single-task markers without double-counting.
    items = [
        item
        for match in re.finditer(r"(?im)^\s*Bureau-Tasks?\s*:\s*([^\n#]+)\s*$", body)
        for item in re.split(r"[,\s]+", match.group(1).strip())
        if item
    ]
    for item in re.findall(r"Bureau-Task:\s*([A-Za-z0-9][A-Za-z0-9._/-]*)", body):
        if item not in items:
            items.append(item)
    return items


def _publication_run_ids(text: str) -> list[str]:
    return list(dict.fromkeys(re.findall(r"Bureau-Run:\s*([A-Za-z0-9][A-Za-z0-9._/-]*)", text)))


def _publication_binding_exception(body: str) -> bool:
    return re.search(
        r"(?im)^\s*Bureau[-_ ](?:PR[-_ ])?Task[-_ ]Binding[-_ ]Exception\s*:", body
    ) is not None


def _publication_title_compatible(title: Any, task_id: str | None, body: str) -> bool:
    return (
        isinstance(title, str)
        and not any(value != task_id for value in _publication_task_ids(title))
        and set(_publication_run_ids(title)).issubset(_publication_run_ids(body))
        and not (_publication_binding_exception(title) and
                 (task_id is not None or not _publication_binding_exception(body)))
    )


def _verified_lane_publication_body(
    manifest: dict[str, Any], inputs: dict[str, Any], body: str,
    runner: CommandRunner,
) -> str:
    """Bind PR metadata to an exact open repository task, not a caller hint.

    This establishes identity only; the existing lane and lease contracts
    remain responsible for write and publication authority.
    """
    # This producer verifies a task identity, not a run identity. Bureau gives
    # run markers precedence over task markers; accepting an unverified run
    # here can make a correctly bound publication ambiguous or taskless.
    if _publication_run_ids(body):
        raise GripPreflightError("candidate publication cannot declare an unverified Bureau run binding")
    binding = manifest.get("binding")
    source = inputs.get("source")
    if not any(
        isinstance(value, dict) and value.get("kind") == "bureau_task"
        for value in (binding, source)
    ):
        if _publication_task_ids(body):
            raise GripPreflightError("external publication cannot declare an unverified Bureau task binding")
        return body
    if not isinstance(binding, dict) or binding != source:
        raise GripPreflightError("Bureau publication source binding drifted")
    task_id = binding.get("id")
    if not isinstance(task_id, str) or re.fullmatch(r"[A-Z0-9][A-Z0-9._-]{2,127}", task_id) is None:
        raise GripPreflightError("Bureau publication task identity is invalid")
    repository = manifest.get("repository")
    if not isinstance(repository, str) or repository != inputs.get("repo"):
        raise GripPreflightError("Bureau publication repository binding drifted")
    remote = str(_git(Path(repository), runner, ["remote", "get-url", "origin"]).get("stdout", "")).strip()
    match = re.fullmatch(
        r"(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)"
        r"(heimgewebe/[A-Za-z0-9_.-]+?)(?:\.git)?", remote
    )
    if match is None:
        raise GripPreflightError("Bureau publication repository identity is unavailable")
    from grabowski_bureau_intake import grabowski_bureau_task_find

    observed = grabowski_bureau_task_find(match.group(1), task_id=task_id, limit=1)
    tasks = observed.get("tasks") if isinstance(observed, dict) else None
    if (
        not isinstance(observed, dict)
        or observed.get("status") != "ok"
        or observed.get("matching_count") != 1
        or not isinstance(tasks, list)
        or len(tasks) != 1
        or not isinstance(tasks[0], dict)
        or tasks[0].get("task_id") != task_id
        or tasks[0].get("effective_state") not in {"inbox", "planned", "ready", "blocked", "stale"}
    ):
        raise GripPreflightError("Bureau publication task is not a verified open repository task")
    declared = _publication_task_ids(body)
    if _publication_binding_exception(body) or (declared and declared != [task_id]):
        raise GripPreflightError("PR body conflicts with the verified Bureau task binding")
    if declared:
        return body
    return (body.rstrip() + "\n\n" if body.strip() else "") + f"Bureau-Task: {task_id}"


def _publication_binding_labels_compatible(pr: dict[str, Any], task_id: str | None) -> bool:
    labels = pr.get("labels")
    if not isinstance(labels, list):
        return False
    for label in labels:
        name = label.get("name") if isinstance(label, dict) else None
        if not isinstance(name, str):
            return False
        if re.match(r"(?i)^\s*Bureau[-_ ](?:PR[-_ ])?Task[-_ ]Binding[-_ ]Exception\s*(?::|/|=)", name):
            if task_id is not None:
                return False
            continue
        match = re.match(r"(?i)^\s*Bureau[-_ ]Tasks?\s*(?::|/|=)\s*(.+?)\s*$", name)
        if match and match.group(1).strip() != task_id:
            return False
    return True


def _candidate_open_pr_readback(
    repo: Path,
    github_runner: GithubRunner,
    *,
    branch: str,
    base: str,
    expected_head: str,
    expected_body: str | None = None,
) -> dict[str, Any] | None:
    binding_ids = _publication_task_ids(expected_body or "")
    bound_id = binding_ids[0] if len(binding_ids) == 1 else None
    fields = "number,url,state,baseRefName,headRefName,headRefOid,isDraft,title,body,labels"
    value = _json_stdout(
        _github(
            repo,
            github_runner,
            [
                "pr", "list", "--head", branch, "--state", "open", "--json",
                fields,
            ],
        )
    )
    if not isinstance(value, list):
        raise GripActionError("open PR readback returned an invalid shape")
    if len(value) > 1:
        raise GripActionError("multiple open PRs found for the adopted branch")
    if not value:
        return None
    item = value[0]
    if not isinstance(item, dict):
        raise GripActionError("open PR readback item is invalid")
    if (
        item.get("baseRefName") == base
        and item.get("headRefName") == branch
        and item.get("headRefOid") == expected_head
        and item.get("isDraft") is False
        and isinstance(item.get("body"), str)
        and (bound_id is None or item.get("body") == expected_body)
        and not (_publication_binding_exception(item["body"]) and
                 (bound_id is not None or not _publication_binding_exception(expected_body or "")))
        and not any(value != bound_id for value in _publication_task_ids(item["body"]))
        and _publication_run_ids(item["body"]) == _publication_run_ids(expected_body or "")
        and _publication_title_compatible(item.get("title"), bound_id, expected_body or "")
        and _publication_binding_labels_compatible(item, bound_id)
    ):
        return dict(item)
    return None


def _candidate_delivery_modules() -> tuple[Any, Any, Any, Any, Any, Any, Any]:
    workspace, work_acquire, lane_closeout, resource_store, checkouts = (
        _candidate_integration_modules()
    )
    import grabowski_candidate_adoption as delivery_profile
    import grabowski_execution_plan as execution_plan

    return (
        workspace,
        work_acquire,
        lane_closeout,
        resource_store,
        checkouts,
        delivery_profile,
        execution_plan,
    )


def _delivery_remote_readback(
    repo: Path,
    runner: CommandRunner,
    *,
    branch: str,
    expected_head: str,
) -> dict[str, Any]:
    result = _git_optional(repo, runner, ["ls-remote", "origin", f"refs/heads/{branch}"])
    if int(result.get("returncode", 1)) != 0:
        return {"state": "unavailable", "head": None}
    lines = [line.split() for line in str(result.get("stdout", "")).splitlines() if line.strip()]
    if not lines:
        return {"state": "absent", "head": None}
    if len(lines) != 1 or len(lines[0]) < 2 or re.fullmatch(r"[0-9a-f]{40}", lines[0][0]) is None:
        return {"state": "unavailable", "head": None}
    head = lines[0][0]
    return {"state": "exact" if head == expected_head else "drifted", "head": head}


def _delivery_pr_readback(
    repo: Path,
    github_runner: GithubRunner,
    *,
    branch: str,
    base: str,
    expected_head: str,
    title: str,
    body: str,
    draft: bool,
) -> dict[str, Any]:
    binding_ids = _publication_task_ids(body)
    bound_id = binding_ids[0] if len(binding_ids) == 1 else None
    fields = "number,url,state,baseRefName,headRefName,headRefOid,isDraft,title,body,labels"
    try:
        value = _json_stdout(
            _github(
                repo,
                github_runner,
                [
                    "pr",
                    "list",
                    "--head",
                    branch,
                    "--state",
                    "open",
                    "--json",
                    fields,
                ],
            )
        )
    except Exception as exc:
        return {"state": "unavailable", "pr": None, "error": type(exc).__name__}
    if not isinstance(value, list):
        return {"state": "unavailable", "pr": None, "error": "invalid_shape"}
    if len(value) > 1:
        return {"state": "duplicate", "pr": None, "count": len(value)}
    if not value:
        return {"state": "absent", "pr": None}
    item = value[0]
    if not isinstance(item, dict):
        return {"state": "unavailable", "pr": None, "error": "invalid_item"}
    structural_exact = bool(
        item.get("baseRefName") == base
        and item.get("headRefName") == branch
        and item.get("headRefOid") == expected_head
        and isinstance(item.get("number"), int)
    )
    if not structural_exact:
        return {"state": "drifted", "pr": dict(item)}
    if (
        not isinstance(item.get("body"), str)
        or (_publication_binding_exception(item["body"]) and
            (bound_id is not None or not _publication_binding_exception(body)))
        or any(value != bound_id for value in _publication_task_ids(item["body"]))
        or _publication_run_ids(item["body"]) != _publication_run_ids(body)
        or not _publication_title_compatible(item.get("title"), bound_id, body)
        or not _publication_binding_labels_compatible(item, bound_id)
    ):
        return {"state": "drifted", "pr": dict(item)}
    metadata_exact = bool(
        item.get("isDraft") is draft
        and item.get("title") == title
        and item.get("body") == body
    )
    return {
        "state": "exact" if metadata_exact else "update_required",
        "pr": dict(item),
    }


def _delivery_local_commit_readback(
    worktree: Path,
    runner: CommandRunner,
    *,
    branch: str,
    base_commit: str,
    head_commit: str,
    expected_tree: str,
    expected_message: str,
) -> dict[str, Any] | None:
    try:
        observed_branch = str(
            _git(worktree, runner, ["branch", "--show-current"]).get("stdout", "")
        ).strip()
        observed_head = str(_git(worktree, runner, ["rev-parse", "HEAD"]).get("stdout", "")).strip().lower()
        parents = str(
            _git(worktree, runner, ["rev-list", "--parents", "-n", "1", observed_head]).get(
                "stdout", ""
            )
        ).strip().split()
        tree = str(
            _git(worktree, runner, ["rev-parse", f"{observed_head}^{{tree}}"]).get(
                "stdout", ""
            )
        ).strip().lower()
        message = str(
            _git(worktree, runner, ["show", "-s", "--format=%s", observed_head]).get(
                "stdout", ""
            )
        ).rstrip("\n")
        status = str(
            _git(worktree, runner, ["status", "--porcelain=v1", "--untracked-files=all"]).get(
                "stdout", ""
            )
        )
    except Exception:
        return None
    if not (
        observed_branch == branch
        and observed_head == head_commit
        and parents == [head_commit, base_commit]
        and tree == expected_tree
        and message == expected_message
        and status == ""
    ):
        return None
    return {
        "branch": observed_branch,
        "head_sha": observed_head,
        "parent_sha": base_commit,
        "git_tree_sha": tree,
        "clean": True,
    }


def _delivery_identity_context(
    *,
    workspace: Any,
    work_acquire: Any,
    execution_plan: Any,
    workspace_id: str,
    expected_candidate_id: str,
    expected_result_sha256: str,
) -> dict[str, Any]:
    manifest = workspace._manifest(workspace_id)
    if not isinstance(manifest, dict) or not workspace._lane_backed(manifest):
        raise GripPreflightError("delivery requires a lane-backed Agent Workspace")
    resources_value = manifest.get("resources")
    lane_binding = resources_value.get("lane_binding") if isinstance(resources_value, dict) else None
    if not isinstance(lane_binding, dict):
        raise GripPreflightError("delivery Work Lane binding is missing")
    lane_id = lane_binding.get("lane_id")
    lane_receipt_sha256 = lane_binding.get("receipt_sha256")
    if (
        not isinstance(lane_id, str)
        or re.fullmatch(r"[0-9a-f]{32}", lane_id) is None
        or not isinstance(lane_receipt_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", lane_receipt_sha256) is None
    ):
        raise GripPreflightError("delivery Work Lane identity is invalid")
    record = _candidate_lane_record(work_acquire, lane_id)
    terminal_closeout = record.get("terminal_closeout")
    if terminal_closeout is not None and (
        not isinstance(terminal_closeout, dict)
        or terminal_closeout.get("closeout_state") not in {"pr_opened", "pr_updated"}
    ):
        raise GripPreflightError("terminalized source lane cannot be revived for delivery")
    inputs = record.get("inputs")
    if not isinstance(inputs, dict):
        raise GripPreflightError("delivery Work Lane inputs are missing")
    plan_value = inputs.get("execution_plan")
    try:
        plan = execution_plan.validate_execution_plan(plan_value)
    except Exception as exc:
        raise GripPreflightError("delivery ExecutionPlan.v1 is invalid") from exc
    route = plan["route_binding"]
    scoped_writer = inputs.get("scoped_writer")
    scope = manifest.get("scope")
    allowed_paths = scope.get("allowed_paths") if isinstance(scope, dict) else None
    if (
        route.get("effect_profile") != "delivery"
        or route.get("executor") != "scoped_writer"
        or not isinstance(scoped_writer, dict)
        or scoped_writer.get("role") != "scoped_writer"
        or scoped_writer.get("actor") != f"scoped-writer:{route.get('writer_route')}"
        or inputs.get("source") != plan.get("source_binding")
        or inputs.get("repo") != manifest.get("repository")
        or inputs.get("target_path") != manifest.get("writer_worktree")
        or inputs.get("branch") != manifest.get("writer_branch")
        or inputs.get("base_head") != manifest.get("expected_base_head")
        or (
            terminal_closeout is None
            and record.get("receipt_sha256") != lane_receipt_sha256
        )
        or (
            isinstance(terminal_closeout, dict)
            and terminal_closeout.get("expected_receipt_sha256")
            != lane_receipt_sha256
        )
        or not isinstance(allowed_paths, list)
        or sorted(allowed_paths) != plan.get("write_scope")
        or sorted(inputs.get("write_paths", [])) != plan.get("write_scope")
    ):
        raise GripPreflightError("delivery lane, route, plan, branch or scope identity drifted")
    collection, candidate, receipts, summary = workspace._adoption_collection_evidence(
        manifest,
        expected_candidate_id=expected_candidate_id,
        expected_result_sha256=expected_result_sha256,
    )
    workspace._require_closed_lane_workspace_for_adoption(manifest, collection)
    if terminal_closeout is None:
        workspace._require_adoption_lane_authority(manifest)
    if (
        candidate.get("workspace_id") != workspace_id
        or candidate.get("lane_id") != lane_id
        or candidate.get("base_head") != manifest.get("expected_base_head")
    ):
        raise GripPreflightError("delivery Candidate identity drifted from lane authority")
    owner_id = inputs.get("lease_owner_id")
    resource_keys = inputs.get("resource_keys")
    if not isinstance(owner_id, str) or not isinstance(resource_keys, list) or not resource_keys:
        raise GripPreflightError("delivery lane lease scope is invalid")
    return {
        "manifest": manifest,
        "record": record,
        "inputs": inputs,
        "plan": plan,
        "collection": collection,
        "candidate": candidate,
        "receipts": receipts,
        "summary": summary,
        "lane_id": lane_id,
        "lane_receipt_sha256": lane_receipt_sha256,
        "owner_id": owner_id,
        "resource_keys": list(resource_keys),
        "worktree": Path(str(manifest["writer_worktree"])),
        "branch": str(manifest["writer_branch"]),
        "base_commit": str(manifest["expected_base_head"]),
        "terminal_closeout": terminal_closeout,
    }


def _run_candidate_delivery_profile(
    *,
    workspace_id: str,
    expected_candidate_id: str,
    expected_result_sha256: str,
    base: str,
    title: str,
    body: str,
    runner: CommandRunner,
    github_runner: GithubRunner,
) -> dict[str, Any]:
    (
        workspace,
        work_acquire,
        _lane_closeout,
        resource_store,
        _checkouts,
        delivery_profile,
        execution_plan,
    ) = _candidate_delivery_modules()
    try:
        context = _delivery_identity_context(
            workspace=workspace,
            work_acquire=work_acquire,
            execution_plan=execution_plan,
            workspace_id=workspace_id,
            expected_candidate_id=expected_candidate_id,
            expected_result_sha256=expected_result_sha256,
        )
        body = _verified_lane_publication_body(context["manifest"], context["inputs"], body, runner)
        binding_ids = _publication_task_ids(body)
        if not _publication_title_compatible(title, binding_ids[0] if binding_ids else None, body):
            raise GripPreflightError("PR title conflicts with the Bureau task binding")
        if context["terminal_closeout"] is None:
            _candidate_lane_lease_snapshots(
                resource_store,
                owner_id=context["owner_id"],
                resource_keys=context["resource_keys"],
            )
        candidate_tree = workspace._candidate_patch_tree_sha(
            context["manifest"], context["collection"], context["candidate"]
        )
    except Exception as exc:
        return {
            "state": "delivery_identity_drift",
            "delivery_ready": False,
            "reconcile_required": True,
            "leases_preserved": True,
            "next_action": "read_back_closed_candidate_lane_route_plan_branch_and_scope",
            "error": type(exc).__name__,
        }
    worktree = context["worktree"]
    branch = context["branch"]
    base_commit = context["base_commit"]
    round_number = int(context["candidate"]["round"])
    manifest_path = (
        workspace._workspace_dir(workspace_id)
        / f"delivery-manifest-round-{round_number:04d}.json"
    )
    delivery_manifest: dict[str, Any] | None = None
    terminal_replay = context["terminal_closeout"] is not None
    if terminal_replay and not manifest_path.exists():
        return {
            "state": "terminal_delivery_replay_requires_new_lane",
            "delivery_ready": False,
            "reconcile_required": True,
            "leases_preserved": True,
            "later_correction": "new_lane_required",
            "next_action": "open_new_lane; do_not_republish_terminal_source_lane",
        }
    if manifest_path.exists():
        try:
            delivery_manifest = delivery_profile.read_candidate_delivery_manifest(
                manifest_path,
                candidate_manifest=context["candidate"],
                verification_receipts=context["receipts"],
                verification_summary=context["summary"],
                collection_result=context["collection"],
                execution_plan_value=context["plan"],
            )
        except Exception as exc:
            return {
                "state": "delivery_identity_conflict",
                "delivery_ready": False,
                "reconcile_required": True,
                "leases_preserved": True,
                "next_action": "inspect_immutable_delivery_manifest_before_retry",
                "error": type(exc).__name__,
            }
        expected_pr = delivery_manifest["actions"]["pr"]
        if (
            delivery_manifest["branch"]["writer_branch"] != branch
            or delivery_manifest["branch"]["base_branch"] != base
            or expected_pr.get("title") != title
            or expected_pr.get("body") != body
            or expected_pr.get("draft") is not False
        ):
            return {
                "state": "delivery_action_identity_stale",
                "delivery_ready": False,
                "reconcile_required": True,
                "leases_preserved": True,
                "next_action": "use_the_exact_manifest_bound_delivery_action",
            }
        head_commit = str(delivery_manifest["commit_range"]["head_commit"])
    else:
        try:
            current_head = str(
                _git(worktree, runner, ["rev-parse", "HEAD"]).get("stdout", "")
            ).strip().lower()
        except Exception as exc:
            return {
                "state": "delivery_commit_outcome_unknown",
                "delivery_ready": False,
                "reconcile_required": True,
                "leases_preserved": True,
                "next_action": "read_back_local_writer_branch_before_retry",
                "error": type(exc).__name__,
            }
        if current_head == base_commit:
            try:
                workspace._adoption_candidate_snapshot(
                    context["manifest"], context["collection"], context["candidate"]
                )
                staged_tree = workspace._stage_candidate_for_adoption(
                    context["manifest"], context["collection"], context["candidate"]
                )
                if staged_tree != candidate_tree:
                    raise GripActionError("staged Candidate tree identity changed")
                commit = _git(
                    worktree,
                    runner,
                    [
                        "-c",
                        "user.name=Grabowski Scoped Writer",
                        "-c",
                        "user.email=grabowski-writer@localhost",
                        "-c",
                        "commit.gpgsign=false",
                        "commit-tree",
                        candidate_tree,
                        "-p",
                        base_commit,
                        "-m",
                        f"Deliver candidate {expected_candidate_id[:12]}",
                    ],
                )
                head_commit = str(commit.get("stdout", "")).strip().lower()
                if re.fullmatch(r"[0-9a-f]{40}", head_commit) is None:
                    raise GripActionError("writer delivery commit identity is invalid")
                update = _git_optional(
                    worktree,
                    runner,
                    ["update-ref", f"refs/heads/{branch}", head_commit, base_commit],
                )
                observed_head = str(
                    _git(worktree, runner, ["rev-parse", "HEAD"]).get("stdout", "")
                ).strip().lower()
                if observed_head != head_commit:
                    return {
                        "state": "delivery_commit_outcome_unknown",
                        "delivery_ready": False,
                        "reconcile_required": True,
                        "leases_preserved": True,
                        "next_action": "read_back_local_writer_branch_before_retry",
                        "update_returncode": update.get("returncode"),
                    }
            except Exception as exc:
                return {
                    "state": "delivery_commit_outcome_unknown",
                    "delivery_ready": False,
                    "reconcile_required": True,
                    "leases_preserved": True,
                    "next_action": "read_back_local_writer_branch_and_candidate_tree_before_retry",
                    "error": type(exc).__name__,
                }
        else:
            head_commit = current_head
        local = _delivery_local_commit_readback(
            worktree,
            runner,
            branch=branch,
            base_commit=base_commit,
            head_commit=head_commit,
            expected_tree=candidate_tree,
            expected_message=f"Deliver candidate {expected_candidate_id[:12]}",
        )
        if local is None:
            return {
                "state": "delivery_commit_identity_drift",
                "delivery_ready": False,
                "reconcile_required": True,
                "leases_preserved": True,
                "next_action": "read_back_exact_single_parent_writer_commit_and_tree",
            }
        try:
            delivery_manifest = delivery_profile.build_candidate_delivery_manifest(
                candidate_manifest=context["candidate"],
                verification_receipts=context["receipts"],
                verification_summary=context["summary"],
                collection_result=context["collection"],
                execution_plan_value=context["plan"],
                lane_receipt_sha256=context["lane_receipt_sha256"],
                base_commit=base_commit,
                head_commit=head_commit,
                candidate_git_tree_sha=candidate_tree,
                commit_git_tree_sha=local["git_tree_sha"],
                writer_branch=branch,
                base_branch=base,
                title=title,
                body=body,
                draft=False,
            )
            delivery_profile.persist_candidate_delivery_manifest(
                manifest_path,
                delivery_manifest,
                candidate_manifest=context["candidate"],
                verification_receipts=context["receipts"],
                verification_summary=context["summary"],
                collection_result=context["collection"],
                execution_plan_value=context["plan"],
            )
            observed_manifest = delivery_profile.read_candidate_delivery_manifest(
                manifest_path,
                candidate_manifest=context["candidate"],
                verification_receipts=context["receipts"],
                verification_summary=context["summary"],
                collection_result=context["collection"],
                execution_plan_value=context["plan"],
            )
            if observed_manifest != delivery_manifest:
                raise GripActionError("immutable delivery manifest readback drifted")
        except Exception as exc:
            return {
                "state": "delivery_manifest_reconcile_required",
                "delivery_ready": False,
                "reconcile_required": True,
                "leases_preserved": True,
                "next_action": "read_back_immutable_delivery_manifest_before_any_publication",
                "error": type(exc).__name__,
            }
    assert delivery_manifest is not None
    local = _delivery_local_commit_readback(
        worktree,
        runner,
        branch=branch,
        base_commit=base_commit,
        head_commit=head_commit,
        expected_tree=candidate_tree,
        expected_message=f"Deliver candidate {expected_candidate_id[:12]}",
    )
    if (
        local is None
        or delivery_manifest["commit_range"]["candidate_git_tree_sha"] != candidate_tree
        or delivery_manifest["commit_range"]["commit_git_tree_sha"] != candidate_tree
    ):
        if terminal_replay:
            return {
                "state": "terminal_delivery_replay_requires_new_lane",
                "delivery_ready": False,
                "reconcile_required": True,
                "leases_preserved": True,
                "delivery_manifest": delivery_manifest,
                "later_correction": "new_lane_required",
                "next_action": "open_new_lane; do_not_republish_terminal_source_lane",
            }
        return {
            "state": "delivery_tree_mismatch",
            "delivery_ready": False,
            "reconcile_required": True,
            "leases_preserved": True,
            "next_action": "prove_commit_tree_equals_verified_candidate_tree",
        }

    remote = _delivery_remote_readback(
        worktree, runner, branch=branch, expected_head=head_commit
    )
    if terminal_replay and remote["state"] != "exact":
        return {
            "state": "terminal_delivery_replay_requires_new_lane",
            "delivery_ready": False,
            "reconcile_required": True,
            "leases_preserved": True,
            "delivery_manifest": delivery_manifest,
            "remote_readback": remote,
            "later_correction": "new_lane_required",
            "next_action": "open_new_lane; do_not_republish_terminal_source_lane",
        }
    if remote["state"] in {"unavailable", "drifted"}:
        return {
            "state": "outcome_unknown" if remote["state"] == "unavailable" else "delivery_branch_drift",
            "delivery_ready": False,
            "reconcile_required": True,
            "leases_preserved": True,
            "delivery_manifest": delivery_manifest,
            "remote_readback": remote,
            "next_action": "authoritative_remote_branch_readback_before_retry",
        }
    branch_publication: dict[str, Any]
    if remote["state"] == "absent":
        branch_publication = run_grip(
            "branch-publish",
            {"repo": str(worktree), "branch": branch, "expected_head": head_commit},
            allow_mutation=True,
            command_runner=runner,
            github_runner=github_runner,
        )
        remote = _delivery_remote_readback(
            worktree, runner, branch=branch, expected_head=head_commit
        )
        if remote["state"] != "exact":
            return {
                "state": "outcome_unknown",
                "delivery_ready": False,
                "reconcile_required": True,
                "leases_preserved": True,
                "delivery_manifest": delivery_manifest,
                "branch_publication": branch_publication,
                "remote_readback": remote,
                "next_action": "authoritative_remote_branch_readback_before_retry",
            }
    else:
        branch_publication = {"replayed": True, "remote_head": head_commit}

    pr_readback = _delivery_pr_readback(
        worktree,
        github_runner,
        branch=branch,
        base=base,
        expected_head=head_commit,
        title=title,
        body=body,
        draft=False,
    )
    if terminal_replay:
        if pr_readback["state"] != "exact":
            return {
                "state": "terminal_delivery_replay_requires_new_lane",
                "delivery_ready": False,
                "reconcile_required": True,
                "leases_preserved": True,
                "delivery_manifest": delivery_manifest,
                "branch_publication": branch_publication,
                "pr_readback": pr_readback,
                "later_correction": "new_lane_required",
                "next_action": "open_new_lane; do_not_republish_terminal_source_lane",
            }
        terminal_assessment = context["terminal_closeout"].get("assessment")
        terminal_pr_number = (
            terminal_assessment.get("pr_number")
            if isinstance(terminal_assessment, dict)
            else None
        )
        observed_pr = pr_readback.get("pr")
        if (
            isinstance(terminal_pr_number, bool)
            or not isinstance(terminal_pr_number, int)
            or terminal_pr_number < 1
            or not isinstance(observed_pr, dict)
            or observed_pr.get("number") != terminal_pr_number
        ):
            return {
                "state": "terminal_delivery_replay_requires_new_lane",
                "delivery_ready": False,
                "reconcile_required": True,
                "leases_preserved": True,
                "delivery_manifest": delivery_manifest,
                "branch_publication": branch_publication,
                "pr_readback": pr_readback,
                "terminal_pr_number": terminal_pr_number,
                "later_correction": "new_lane_required",
                "next_action": "open_new_lane; do_not_rebind_terminal_source_lane_to_another_pr",
            }
    if pr_readback["state"] in {"unavailable", "duplicate", "drifted"}:
        return {
            "state": "outcome_unknown" if pr_readback["state"] == "unavailable" else "delivery_pr_identity_drift",
            "delivery_ready": False,
            "reconcile_required": True,
            "leases_preserved": True,
            "delivery_manifest": delivery_manifest,
            "branch_publication": branch_publication,
            "pr_readback": pr_readback,
            "next_action": "authoritative_open_pr_readback_before_retry",
        }
    if pr_readback["state"] == "exact":
        pr_publication = {"replayed": True, "pr": pr_readback["pr"]}
        pr_action = "reused"
    else:
        pr_publication = run_grip(
            "pr-create-or-update",
            {
                "repo": str(worktree),
                "branch": branch,
                "base": base,
                "expected_head": head_commit,
                "title": title,
                "body": body,
                "draft": False,
            },
            allow_mutation=True,
            command_runner=runner,
            github_runner=github_runner,
        )
        pr_readback = _delivery_pr_readback(
            worktree,
            github_runner,
            branch=branch,
            base=base,
            expected_head=head_commit,
            title=title,
            body=body,
            draft=False,
        )
        if pr_readback["state"] != "exact":
            return {
                "state": "outcome_unknown",
                "delivery_ready": False,
                "reconcile_required": True,
                "leases_preserved": True,
                "delivery_manifest": delivery_manifest,
                "branch_publication": branch_publication,
                "pr_publication": pr_publication,
                "pr_readback": pr_readback,
                "next_action": "authoritative_open_pr_readback_before_retry",
            }
        action_output = pr_publication.get("output") if isinstance(pr_publication, dict) else None
        action_value = action_output.get("action") if isinstance(action_output, dict) else None
        pr_action = str(action_value) if action_value in {"created", "updated"} else "updated"
    return {
        "state": "delivery_pr_ready",
        "delivery_ready": True,
        "integration_ready": False,
        "workspace_id": workspace_id,
        "candidate_id": expected_candidate_id,
        "resulting_commit_sha": head_commit,
        "candidate_git_tree_sha": candidate_tree,
        "delivery_manifest": delivery_manifest,
        "delivery_manifest_path": str(manifest_path),
        "branch": branch,
        "base": base,
        "pr": pr_readback["pr"],
        "pr_action": pr_action,
        "branch_publication": branch_publication,
        "pr_publication": pr_publication,
        "leases_preserved": True,
        "reconcile_required": False,
        "next_action": "controller_terminalize_source_lane_from_exact_pr_readback",
        "nonclaims": [
            "writer delivery does not merge",
            "writer delivery does not deploy",
            "writer delivery does not terminalize or release the source lane",
        ],
    }


def _controller_terminalize_delivered_source(
    *,
    delivery: dict[str, Any],
    runner: CommandRunner,
    github_runner: GithubRunner,
) -> dict[str, Any]:
    """Controller-only source closeout after exact delivery publication readback."""
    (
        workspace,
        work_acquire,
        lane_closeout,
        resource_store,
        checkouts,
        _delivery_profile,
        _execution_plan,
    ) = _candidate_delivery_modules()
    workspace_id = delivery.get("workspace_id")
    manifest_value = delivery.get("delivery_manifest")
    pr_expected = delivery.get("pr")
    if (
        delivery.get("delivery_ready") is not True
        or not isinstance(workspace_id, str)
        or not isinstance(manifest_value, dict)
        or not isinstance(pr_expected, dict)
    ):
        return {
            "state": "controller_terminalization_precondition_failed",
            "terminalized": False,
            "reconcile_required": True,
            "next_action": "revalidate_exact_delivery_manifest_remote_branch_and_pr",
        }
    try:
        manifest = workspace._manifest(workspace_id)
        resources_value = manifest.get("resources") if isinstance(manifest, dict) else None
        lane_binding = resources_value.get("lane_binding") if isinstance(resources_value, dict) else None
        if not isinstance(lane_binding, dict):
            raise GripActionError("source Work Lane binding is missing")
        lane_id = str(lane_binding["lane_id"])
        record = _candidate_lane_record(work_acquire, lane_id)
        inputs = record.get("inputs")
        if not isinstance(inputs, dict):
            raise GripActionError("source Work Lane inputs are missing")
        owner_id = str(inputs["lease_owner_id"])
        resource_keys = list(inputs["resource_keys"])
        worktree = Path(str(manifest["writer_worktree"]))
        branch = str(manifest["writer_branch"])
        base_commit = str(manifest["expected_base_head"])
        head_commit = str(delivery["resulting_commit_sha"])
        candidate_tree = str(delivery["candidate_git_tree_sha"])
        action_pr = manifest_value["actions"]["pr"]
        if (
            manifest_value["identity"]["workspace_id"] != workspace_id
            or manifest_value["identity"]["lane_id"] != lane_id
            or manifest_value["identity"]["lane_receipt_sha256"]
            != lane_binding.get("receipt_sha256")
            or manifest_value["commit_range"]["head_commit"] != head_commit
            or manifest_value["commit_range"]["candidate_git_tree_sha"] != candidate_tree
            or manifest_value["commit_range"]["commit_git_tree_sha"] != candidate_tree
            or manifest_value["branch"]["writer_branch"] != branch
        ):
            raise GripActionError("delivery manifest drifted before controller closeout")
    except Exception as exc:
        return {
            "state": "controller_terminalization_identity_drift",
            "terminalized": False,
            "reconcile_required": True,
            "next_action": "read_back_lane_delivery_manifest_and_local_commit",
            "error": type(exc).__name__,
        }

    terminal_wrapper = record.get("terminal_closeout")
    if terminal_wrapper is None:
        owner_lease_snapshots: list[dict[str, Any]] | None = None
        try:
            status = workspace.grabowski_agent_workspace_status(workspace_id)
            tasks = status.get("tasks") if isinstance(status, dict) else None
            if not isinstance(tasks, dict) or "writer" not in tasks:
                raise GripActionError("workspace task readback is incomplete")
            task_records = [item for item in tasks.values() if isinstance(item, dict)]
            if len(task_records) != len(tasks) or any(
                not isinstance(item.get("terminal"), bool) for item in task_records
            ):
                raise GripActionError("workspace task liveness is ambiguous")
            task_active = any(item["terminal"] is False for item in task_records)
            writer_state = tasks["writer"].get("state")
            if not isinstance(writer_state, str):
                raise GripActionError("workspace writer state is unavailable")
            process_active = bool(_candidate_process_readback(checkouts, worktree))
            _, _, owner_lease_snapshots = (
                work_acquire._terminal_lane_resource_observation(record)
            )
            local = _delivery_local_commit_readback(
                worktree,
                runner,
                branch=branch,
                base_commit=base_commit,
                head_commit=head_commit,
                expected_tree=candidate_tree,
                expected_message=str(manifest_value["actions"]["commit"]["message"]),
            )
            remote = _delivery_remote_readback(
                worktree, runner, branch=branch, expected_head=head_commit
            )
            pr_readback = _delivery_pr_readback(
                worktree,
                github_runner,
                branch=branch,
                base=str(action_pr["base"]),
                expected_head=head_commit,
                title=str(action_pr["title"]),
                body=str(action_pr["body"]),
                draft=False,
            )
            if (
                task_active
                or process_active
                or local is None
                or remote.get("state") != "exact"
                or pr_readback.get("state") != "exact"
            ):
                raise GripActionError(
                    "controller closeout readback is not exact and inactive"
                )
            pr = pr_readback["pr"]
            pr_origin = "opened" if delivery.get("pr_action") == "created" else "updated"
            observation = lane_closeout.LaneCloseoutObservation(
                lane_id=lane_id,
                repository=str(manifest["repository"]),
                workspace=str(worktree),
                branch=branch,
                base_revision=base_commit,
                writer_state=writer_state,
                task_active=False,
                process_active=False,
                lease_active=bool(owner_lease_snapshots),
                git_dirty=False,
                head_sha=head_commit,
                remote_head_sha=head_commit,
                ahead_commits=0,
                behind_commits=0,
                pr_number=int(pr["number"]),
                pr_state="open",
                pr_head_sha=head_commit,
                pr_origin=pr_origin,
            )
            assessment = lane_closeout.assess(observation)
            if (
                assessment.get("phase") != "terminal"
                or assessment.get("closeout_state") not in {"pr_opened", "pr_updated"}
                or assessment.get("lease_release_ready") is not True
            ):
                raise GripActionError("controller closeout assessment is not terminal")
            terminal_lane = work_acquire.persist_terminal_closeout(
                lane_id,
                assessment,
                expected_receipt_sha256=str(record["receipt_sha256"]),
                audit_fn=work_acquire.operator.base._append_audit_with_digest,
                audit_lookup_fn=work_acquire._find_terminal_closeout_audit,
            )
        except Exception as exc:
            lease_state = _candidate_lane_lease_preservation_readback(
                work_acquire,
                record,
                expected_snapshots=owner_lease_snapshots,
            )
            return {
                "state": "controller_terminalization_reconcile_required",
                "terminalized": False,
                "reconcile_required": True,
                **lease_state,
                "next_action": "refresh_exact_task_process_lease_git_remote_and_pr_readback",
                "error": type(exc).__name__,
            }
    else:
        if (
            not isinstance(terminal_wrapper, dict)
            or terminal_wrapper.get("closeout_state") not in {"pr_opened", "pr_updated"}
        ):
            return {
                "state": "controller_terminalization_conflict",
                "terminalized": False,
                "reconcile_required": True,
                "next_action": "inspect_existing_source_lane_terminal_state",
            }
        terminal_lane = record

    persisted_release = (
        terminal_lane.get("resource_lease_closeout")
        if isinstance(terminal_lane, dict)
        else None
    )
    if (
        isinstance(persisted_release, dict)
        and persisted_release.get("live_owner_lease_count") == 0
    ):
        lease_release = persisted_release
    else:
        try:
            lease_release = work_acquire.converge_terminal_resource_closeout(
                lane_id,
                expected_closeout_states={"pr_opened", "pr_updated"},
            )
        except Exception as exc:
            return {
                "state": "controller_release_reconcile_required",
                "terminalized": False,
                "reconcile_required": True,
                "next_action": "read_back_terminal_source_lane_owner_leases_before_release_retry",
                "error": type(exc).__name__,
            }
    if (
        not isinstance(lease_release, dict)
        or lease_release.get("live_owner_lease_count") != 0
    ):
        return {
            "state": "controller_release_reconcile_required",
            "terminalized": False,
            "reconcile_required": True,
            "next_action": "read_back_terminal_source_lane_owner_leases_after_release",
        }
    return {
        "state": "source_lane_terminalized",
        "terminalized": True,
        "controller_only": True,
        "source_lane": terminal_lane,
        "lease_release": lease_release,
        "reconcile_required": False,
        "later_correction": "new_lane_required",
        "nonclaims": [
            "source terminalization does not merge",
            "source terminalization does not deploy",
            "a later CI correction may not revive this source lane",
        ],
    }


def _run_candidate_integration_ready(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
    github_runner: GithubRunner,
) -> dict[str, Any]:
    allowed = {"workspace_id", "expected_candidate_id", "expected_result_sha256", "base", "title", "body"}
    unknown = sorted(set(parameters) - allowed)
    if unknown:
        raise GripPreflightError(
            "candidate-integration-ready does not accept caller-selected repository, branch, head or extra fields: "
            + ", ".join(unknown)
        )
    workspace_id = _string_parameter(parameters, "workspace_id")
    expected_candidate_id = _candidate_sha256_parameter(parameters, "expected_candidate_id")
    expected_result_sha256 = _candidate_sha256_parameter(parameters, "expected_result_sha256")
    base = _short_branch_name(parameters, "base")
    title = _string_parameter(parameters, "title")
    body_value = parameters.get("body", "")
    if not isinstance(body_value, str):
        raise GripPreflightError("body parameter must be a string when provided")
    body = body_value

    workspace, work_acquire, lane_closeout, resource_store, checkouts = _candidate_integration_modules()
    try:
        manifest = workspace._manifest(workspace_id)
    except Exception as exc:
        raise GripPreflightError("workspace is not safely readable") from exc
    if not isinstance(manifest, dict) or not workspace._lane_backed(manifest):
        raise GripPreflightError("candidate integration requires a lane-backed Agent Workspace")
    resources_value = manifest.get("resources")
    lane_binding = resources_value.get("lane_binding") if isinstance(resources_value, dict) else None
    if not isinstance(lane_binding, dict):
        raise GripPreflightError("workspace Work Lane binding is missing")
    lane_id = lane_binding.get("lane_id")
    expected_lane_receipt_sha256 = lane_binding.get("receipt_sha256")
    if (
        not isinstance(lane_id, str)
        or re.fullmatch(r"[0-9a-f]{32}", lane_id) is None
        or not isinstance(expected_lane_receipt_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", expected_lane_receipt_sha256) is None
    ):
        raise GripPreflightError("workspace Work Lane identity is invalid")

    record = _candidate_lane_record(work_acquire, lane_id)
    inputs = record.get("inputs")
    if not isinstance(inputs, dict):
        raise GripPreflightError("source Work Lane inputs are missing")
    body = _verified_lane_publication_body(manifest, inputs, body, runner)
    binding_ids = _publication_task_ids(body)
    if not _publication_title_compatible(title, binding_ids[0] if binding_ids else None, body):
        raise GripPreflightError("PR title conflicts with the Bureau task binding")

    try:
        adoption = workspace.grabowski_agent_workspace_adopt(workspace_id, expected_candidate_id, expected_result_sha256)
    except Exception as exc:
        _check(receipt, "candidate-adoption-bound", "fail", "adoption raised; reconcile before retry")
        raise GripActionError("Candidate adoption did not return a trustworthy outcome; reconcile the workspace before retry") from exc
    if not isinstance(adoption, dict) or adoption.get("state") != "adopted":
        _check(receipt, "candidate-adoption-bound", "fail", str(adoption.get("state") if isinstance(adoption, dict) else "invalid-output"))
        return {"state": "adoption_reconcile_required", "integration_ready": False, "workspace_id": workspace_id, "candidate_id": expected_candidate_id, "adoption": adoption, "reconcile_required": True, "next_action": "read_back_candidate_adoption_before_retry", "receipt_status": "blocked"}
    adoption_receipt = adoption.get("adoption_receipt")
    if (
        adoption.get("candidate_id") != expected_candidate_id
        or not isinstance(adoption_receipt, dict)
        or adoption_receipt.get("candidate_id") != expected_candidate_id
        or not isinstance(adoption_receipt.get("receipt_sha256"), str)
        or re.fullmatch(r"[0-9a-f]{64}", str(adoption_receipt.get("receipt_sha256"))) is None
        or not isinstance(adoption_receipt.get("resulting_commit_sha"), str)
        or re.fullmatch(r"[0-9a-f]{40}", str(adoption_receipt.get("resulting_commit_sha"))) is None
    ):
        _check(receipt, "candidate-adoption-bound", "fail", "adoption receipt binding mismatch")
        raise GripActionError("Candidate adoption receipt is not bound to the requested Candidate")
    adopted_commit = str(adoption_receipt["resulting_commit_sha"])
    adoption_receipt_sha256 = str(adoption_receipt["receipt_sha256"])
    _check(receipt, "candidate-adoption-bound", "pass", adopted_commit)

    record = _candidate_lane_record(work_acquire, lane_id)
    inputs = record.get("inputs")
    if not isinstance(inputs, dict):
        raise GripActionError("source Work Lane inputs are missing")
    owner_id = inputs.get("lease_owner_id")
    resource_keys_value = inputs.get("resource_keys")
    if (
        not isinstance(owner_id, str)
        or not isinstance(resource_keys_value, list)
        or not resource_keys_value
        or any(not isinstance(item, str) for item in resource_keys_value)
    ):
        raise GripActionError("source Work Lane lease identity is invalid")
    resource_keys = list(resource_keys_value)
    worktree = Path(str(manifest.get("writer_worktree", ""))).expanduser()
    if not worktree.is_absolute():
        raise GripActionError("workspace writer worktree is invalid")
    branch = str(manifest.get("writer_branch", ""))

    if record.get("terminal_closeout") is None:
        pending_closeout = False
        if record.get("receipt_sha256") != expected_lane_receipt_sha256:
            pending_wrapper = record.get("terminal_closeout_pending")
            try:
                candidate_pending = work_acquire._terminal_closeout_pending_assessment(record)
            except Exception as exc:
                raise GripActionError(
                    "source Work Lane pending closeout is not safely readable"
                ) from exc
            if (
                not isinstance(candidate_pending, dict)
                or candidate_pending.get("closeout_state") != "candidate_adopted"
                or not isinstance(pending_wrapper, dict)
                or pending_wrapper.get("expected_receipt_sha256")
                != expected_lane_receipt_sha256
            ):
                raise GripActionError("source Work Lane receipt drifted before terminalization")
            # The durable marker authorizes retry of the same closeout
            # identity, but never supplies current terminality.  Fresh task,
            # process and Git readback below must be assessed again.
            pending_closeout = True
        try:
            status = workspace.grabowski_agent_workspace_status(workspace_id)
        except Exception as exc:
            raise GripActionError("workspace status is not safely observable after adoption") from exc
        tasks = status.get("tasks") if isinstance(status, dict) else None
        if not isinstance(tasks, dict) or "writer" not in tasks:
            raise GripActionError("workspace task liveness readback is incomplete")
        task_records = [item for item in tasks.values() if isinstance(item, dict)]
        if len(task_records) != len(tasks) or any(not isinstance(item.get("terminal"), bool) for item in task_records):
            raise GripActionError("workspace task liveness readback is ambiguous")
        task_active = any(item["terminal"] is False for item in task_records)
        writer_state = tasks["writer"].get("state")
        if not isinstance(writer_state, str):
            raise GripActionError("workspace writer state is unavailable")
        process_active = bool(_candidate_process_readback(checkouts, worktree))
        if not pending_closeout:
            _candidate_lane_lease_snapshots(
                resource_store, owner_id=owner_id, resource_keys=resource_keys
            )
        orientation = _run_repo_orient(spec, {"repo": str(worktree)}, receipt, runner)
        observation = lane_closeout.LaneCloseoutObservation(
            lane_id=lane_id,
            repository=str(manifest.get("repository")),
            workspace=str(worktree),
            branch=branch,
            base_revision=str(manifest.get("expected_base_head")),
            writer_state=writer_state,
            task_active=task_active,
            process_active=process_active,
            lease_active=True,
            git_dirty=orientation.get("dirty"),
            head_sha=orientation.get("head"),
            candidate_id=expected_candidate_id,
            adoption_receipt_sha256=adoption_receipt_sha256,
            adoption_commit_sha=adopted_commit,
        )
        try:
            assessment = lane_closeout.assess(observation)
        except Exception as exc:
            raise GripActionError("source Work Lane terminal assessment failed") from exc
        if assessment.get("phase") != "terminal" or assessment.get("closeout_state") != "candidate_adopted" or assessment.get("lease_release_ready") is not True:
            _check(receipt, "source-lane-terminal", "fail", ",".join(assessment.get("reason_codes", [])) or str(assessment.get("phase")))
            return {"state": "source_lane_reconcile_required", "integration_ready": False, "workspace_id": workspace_id, "candidate_id": expected_candidate_id, "adoption": adoption, "lane_assessment": assessment, "reconcile_required": True, "next_action": "refresh_task_process_lease_and_git_readback", "receipt_status": "blocked"}
        try:
            terminal_lane = work_acquire.persist_terminal_closeout(
                lane_id,
                assessment,
                expected_receipt_sha256=str(record["receipt_sha256"]),
                audit_fn=work_acquire.operator.base._append_audit_with_digest,
                audit_lookup_fn=work_acquire._find_terminal_closeout_audit,
            )
        except Exception as exc:
            raise GripActionError("source Work Lane terminal closeout did not persist safely") from exc
    else:
        terminal_lane = record
        wrapper = record.get("terminal_closeout")
        if not isinstance(wrapper, dict) or wrapper.get("closeout_state") != "candidate_adopted":
            _check(receipt, "source-lane-terminal", "fail", "different terminal state already exists")
            return {"state": "source_lane_terminal_conflict", "integration_ready": False, "workspace_id": workspace_id, "candidate_id": expected_candidate_id, "adoption": adoption, "reconcile_required": True, "next_action": "inspect_existing_source_lane_terminal_state", "receipt_status": "blocked"}
    _check(receipt, "source-lane-terminal", "pass", "candidate_adopted")

    orientation = _run_repo_orient(spec, {"repo": str(worktree)}, receipt, runner)
    if orientation.get("head") != adopted_commit or orientation.get("branch") != branch or orientation.get("dirty") is not False:
        _check(receipt, "branch-published", "fail", "local adopted branch drifted before publication")
        return {"state": "publication_reconcile_required", "integration_ready": False, "workspace_id": workspace_id, "candidate_id": expected_candidate_id, "adoption": adoption, "source_lane": terminal_lane, "reconcile_required": True, "next_action": "read_back_local_adopted_branch_before_publication", "receipt_status": "blocked"}

    existing_ready_pr: dict[str, Any] | None = None
    remote_result = _git_optional(worktree, runner, ["ls-remote", "origin", f"refs/heads/{branch}"])
    remote_line = str(remote_result.get("stdout", "")).splitlines()[0] if int(remote_result.get("returncode", 1)) == 0 and remote_result.get("stdout") else ""
    remote_head = remote_line.split()[0] if remote_line.split() else ""
    if remote_head == adopted_commit:
        try:
            existing_ready_pr = _candidate_open_pr_readback(
                worktree,
                github_runner,
                branch=branch,
                base=base,
                expected_head=adopted_commit,
                expected_body=body,
            )
        except GripActionError as exc:
            _check(receipt, "pr-exact-head", "fail", "open PR readback unavailable")
            return {
                "state": "pr_readback_reconcile_required",
                "integration_ready": False,
                "workspace_id": workspace_id,
                "candidate_id": expected_candidate_id,
                "adoption": adoption,
                "source_lane": terminal_lane,
                "remote_head": adopted_commit,
                "error": str(exc),
                "leases_preserved": True,
                "reconcile_required": True,
                "next_action": "read_back_open_pr_before_any_publication_retry",
                "receipt_status": "blocked",
            }
    if existing_ready_pr is not None:
        branch_publication: dict[str, Any] = {"replayed": True, "remote_head": adopted_commit, "receipt": None}
        pr_publication: dict[str, Any] = {"replayed": True, "pr": existing_ready_pr, "receipt": None}
        _check(receipt, "branch-published", "pass", adopted_commit)
        _check(receipt, "pr-exact-head", "pass", str(existing_ready_pr.get("number")))
    else:
        try:
            _candidate_lane_lease_snapshots(resource_store, owner_id=owner_id, resource_keys=resource_keys)
        except GripActionError as exc:
            _check(receipt, "branch-published", "fail", "publication coordination leases are absent or drifted")
            return {"state": "publication_coordination_missing", "integration_ready": False, "workspace_id": workspace_id, "candidate_id": expected_candidate_id, "adoption": adoption, "source_lane": terminal_lane, "error": str(exc), "reconcile_required": True, "next_action": "establish_new_controller_publication_authority_before_mutation", "receipt_status": "blocked"}
        if remote_head == adopted_commit:
            branch_publication = {"replayed": True, "remote_head": adopted_commit, "receipt": None}
        else:
            branch_publication = run_grip(
                "branch-publish",
                {"repo": str(worktree), "branch": branch, "expected_head": adopted_commit},
                allow_mutation=True,
                command_runner=runner,
                github_runner=github_runner,
            )
            if branch_publication.get("receipt", {}).get("status") != "passed":
                _check(receipt, "branch-published", "fail", "branch publication did not reach exact readback")
                return {"state": "branch_publication_reconcile_required", "integration_ready": False, "workspace_id": workspace_id, "candidate_id": expected_candidate_id, "adoption": adoption, "source_lane": terminal_lane, "branch_publication": branch_publication, "leases_preserved": True, "reconcile_required": True, "next_action": "read_back_remote_branch_before_retry", "receipt_status": "blocked"}
        _check(receipt, "branch-published", "pass", adopted_commit)
        pr_publication = run_grip(
            "pr-create-or-update",
            {"repo": str(worktree), "branch": branch, "base": base, "expected_head": adopted_commit, "title": title, "body": body, "draft": False},
            allow_mutation=True,
            command_runner=runner,
            github_runner=github_runner,
        )
        if pr_publication.get("receipt", {}).get("status") != "passed":
            _check(receipt, "pr-exact-head", "fail", "PR publication did not reach exact readback")
            return {"state": "pr_publication_reconcile_required", "integration_ready": False, "workspace_id": workspace_id, "candidate_id": expected_candidate_id, "adoption": adoption, "source_lane": terminal_lane, "branch_publication": branch_publication, "pr_publication": pr_publication, "leases_preserved": True, "reconcile_required": True, "next_action": "read_back_open_pr_before_retry", "receipt_status": "blocked"}
        pr = pr_publication.get("output", {}).get("pr")
        if not isinstance(pr, dict):
            raise GripActionError("PR publication omitted exact readback")
        _check(receipt, "pr-exact-head", "pass", str(pr.get("number")))
        existing_ready_pr = pr

    try:
        lease_release = work_acquire.converge_terminal_resource_closeout(
            lane_id,
            expected_closeout_states={"candidate_adopted"},
        )
    except Exception as exc:
        _check(
            receipt,
            "source-lane-leases-released",
            "fail",
            "owner-wide terminal lease convergence requires reconciliation",
        )
        return {
            "state": "integration_ready_cleanup_pending",
            "integration_ready": True,
            "cleanup_complete": False,
            "workspace_id": workspace_id,
            "candidate_id": expected_candidate_id,
            "adoption": adoption,
            "source_lane": terminal_lane,
            "branch_publication": branch_publication,
            "pr_publication": pr_publication,
            "error": type(exc).__name__,
            "reconcile_required": True,
            "next_action": "read_back_terminal_source_lane_owner_leases_before_release_retry",
            "receipt_status": "blocked",
        }
    cleanup_complete = bool(
        isinstance(lease_release, dict)
        and lease_release.get("live_owner_lease_count") == 0
    )
    _check(receipt, "source-lane-leases-released", "pass" if cleanup_complete else "fail", "all exact source-lane leases released" if cleanup_complete else "release readback incomplete")
    if not cleanup_complete:
        return {"state": "integration_ready_cleanup_pending", "integration_ready": True, "cleanup_complete": False, "workspace_id": workspace_id, "candidate_id": expected_candidate_id, "adoption": adoption, "source_lane": terminal_lane, "branch_publication": branch_publication, "pr_publication": pr_publication, "lease_release": lease_release, "reconcile_required": True, "next_action": "read_back_source_lane_leases", "receipt_status": "blocked"}
    return {
        "state": "integration_ready",
        "integration_ready": True,
        "cleanup_complete": True,
        "workspace_id": workspace_id,
        "candidate_id": expected_candidate_id,
        "resulting_commit_sha": adopted_commit,
        "adoption_receipt_sha256": adoption_receipt_sha256,
        "source_lane_id": lane_id,
        "source_lane_closeout_state": "candidate_adopted",
        "branch": branch,
        "base": base,
        "pr": existing_ready_pr,
        "branch_publication": branch_publication,
        "pr_publication": pr_publication,
        "lease_release": lease_release,
        "reconcile_required": False,
        "next_action": "observe_ci_and_review_then_merge_under_controller_authority",
        "receipt_status": "passed",
    }

def _github_repo_from_remote_url(value: str) -> str | None:
    text = value.strip()
    if text.endswith(".git"):
        text = text[:-4]
    if text.startswith("git@github.com:"):
        path = text.removeprefix("git@github.com:")
    else:
        marker = "github.com/"
        if marker not in text:
            return None
        path = text.split(marker, 1)[1]
    parts = [part for part in path.strip("/").split("/") if part]
    if len(parts) < 2:
        return None
    if not all(re.fullmatch(r"[A-Za-z0-9_.-]+", part) for part in parts[:2]):
        return None
    return f"{parts[0]}/{parts[1]}"


def _scout_bool(parameters: dict[str, Any], name: str, default: bool = False) -> bool:
    value = parameters.get(name, default)
    if not isinstance(value, bool):
        raise GripPreflightError(f"{name} must be a boolean when provided")
    return value


def _scout_string_list(parameters: dict[str, Any], name: str) -> list[str]:
    value = parameters.get(name, [])
    if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
        raise GripPreflightError(f"{name} must be a list of non-empty strings when provided")
    return [item.strip() for item in value]


def _scout_change(category: str, summary: str, details: dict[str, Any]) -> dict[str, Any]:
    return {"category": category, "summary": summary, "details": details}


def _scout_pr_changes(pr_items: Any, *, branch: str, head: str) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    if not isinstance(pr_items, list):
        return changes
    for item in pr_items:
        if not isinstance(item, dict):
            continue
        number = item.get("number")
        title = item.get("title")
        pr_branch = item.get("headRefName")
        pr_head = item.get("headRefOid")
        merge_state = item.get("mergeStateStatus")
        if item.get("isDraft") is True:
            changes.append(_scout_change("pr_drift", "open PR is still draft", {"number": number, "title": title}))
        if isinstance(merge_state, str) and merge_state not in {"CLEAN", "UNKNOWN", ""}:
            changes.append(_scout_change("pr_drift", "open PR merge state changed", {"number": number, "merge_state": merge_state}))
        if pr_branch == branch and isinstance(pr_head, str) and pr_head and pr_head != head:
            changes.append(_scout_change("pr_drift", "local branch head differs from open PR head", {"number": number, "local_head": head, "pr_head": pr_head}))
    return changes


def _run_scout(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
    github_runner: GithubRunner,
) -> dict[str, Any]:
    if _scout_bool(parameters, "disabled", False):
        _check(receipt, "disable-switch", "pass", "scout disabled by parameter")
        return {"enabled": False, "changes": [], "change_count": 0, "non_claims": ["disabled scout performs no observation"]}

    repo = _repo_path(parameters)
    if not repo.exists() or not repo.is_dir():
        raise GripPreflightError(f"repo does not exist: {repo}")
    _check(receipt, "disable-switch", "pass", "scout enabled")
    _check(receipt, "no-mutation", "pass", "uses read-only git and gh observations only")

    _git(repo, runner, ["rev-parse", "--show-toplevel"])
    branch = _git(repo, runner, ["rev-parse", "--abbrev-ref", "HEAD"])["stdout"]
    head = _git(repo, runner, ["rev-parse", "HEAD"])["stdout"]
    origin_main_result = _git_optional(repo, runner, ["rev-parse", "origin/main"])
    origin_main = str(origin_main_result.get("stdout", "")).strip() if int(origin_main_result.get("returncode", 1)) == 0 else ""
    changes: list[dict[str, Any]] = []

    runtime_head = parameters.get("runtime_head")
    if runtime_head is not None:
        if not isinstance(runtime_head, str) or not re.fullmatch(r"[0-9a-f]{40,64}", runtime_head):
            raise GripPreflightError("runtime_head must be a 40-64 character lowercase hex string when provided")
        if origin_main and runtime_head != origin_main:
            changes.append(_scout_change("runtime_main_drift", "runtime head differs from origin/main", {"runtime_head": runtime_head, "origin_main": origin_main}))

    upstream = _git_optional(repo, runner, ["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"])
    if int(upstream.get("returncode", 1)) == 0:
        upstream_name = str(upstream.get("stdout", "")).strip()
        counts = _git_optional(repo, runner, ["rev-list", "--left-right", "--count", f"{upstream_name}...HEAD"])
        if int(counts.get("returncode", 1)) == 0:
            parts = str(counts.get("stdout", "")).split()
            if len(parts) == 2 and all(part.isdigit() for part in parts):
                behind, ahead = (int(parts[0]), int(parts[1]))
                if ahead > 0:
                    changes.append(_scout_change("unpushed_branch", "local branch has commits not present upstream", {"branch": branch, "upstream": upstream_name, "ahead": ahead, "behind": behind}))

    remote = _git_optional(repo, runner, ["remote", "get-url", "origin"])
    github_repo = parameters.get("github_repo")
    if github_repo is None and int(remote.get("returncode", 1)) == 0:
        github_repo = _github_repo_from_remote_url(str(remote.get("stdout", "")))
    if github_repo is not None:
        if not isinstance(github_repo, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", github_repo):
            raise GripPreflightError("github_repo must have owner/repo form when provided")
        pr_result = _github(repo, github_runner, ["pr", "list", "--repo", github_repo, "--state", "open", "--json", "number,title,headRefName,headRefOid,isDraft,mergeStateStatus,updatedAt"])
        changes.extend(_scout_pr_changes(_json_stdout(pr_result), branch=branch, head=head))

    for raw_path in _scout_string_list(parameters, "receipt_paths"):
        candidate = Path(raw_path)
        if candidate.is_absolute() or ".." in candidate.parts:
            raise GripPreflightError("receipt_paths entries must be relative paths inside the repository")
        if not (repo / candidate).is_file():
            changes.append(_scout_change("missing_receipt", "expected receipt file is missing", {"path": candidate.as_posix()}))

    _check(receipt, "only-changes", "pass", f"changes={len(changes)}")
    _check(receipt, "pr-and-runtime-drift", "pass", "scout evaluated PR, runtime, branch and receipt signals")
    return {
        "enabled": True,
        "change_count": len(changes),
        "changes": changes,
        "non_claims": [
            "does not mutate repositories",
            "does not refresh runtime state",
            "does not close or merge pull requests",
            "does not create receipts",
        ],
    }



def _mechanic_bool(parameters: dict[str, Any], name: str, default: bool = False) -> bool:
    value = parameters.get(name, default)
    if not isinstance(value, bool):
        raise GripPreflightError(f"{name} must be a boolean when provided")
    return value


def _relative_receipt_path(value: Any, *, context: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise GripPreflightError(f"{context}.receipt_path must be a non-empty relative path")
    candidate = Path(value.strip())
    if candidate.is_absolute() or ".." in candidate.parts:
        raise GripPreflightError(f"{context}.receipt_path must stay inside the repository")
    if ".git" in candidate.parts:
        raise GripPreflightError(f"{context}.receipt_path must not target .git")
    if not candidate.parts or candidate.parts[0] != "receipts":
        raise GripPreflightError(f"{context}.receipt_path must stay under receipts/")
    return candidate.as_posix()


def _bound_mapping(value: Any, *, context: str, name: str) -> dict[str, Any]:
    if not isinstance(value, dict) or not value:
        raise GripPreflightError(f"{context}.{name} must be a non-empty object")
    return dict(value)


def _normal_action_name(item: dict[str, Any], *, index: int) -> str:
    raw = item.get("action")
    if not isinstance(raw, str) or not raw.strip():
        raise GripPreflightError(f"actions[{index}].action must be a non-empty string")
    action_name = raw.strip()
    alias = item.get("grip")
    if alias is not None:
        if not isinstance(alias, str) or not alias.strip():
            raise GripPreflightError(f"actions[{index}].grip alias must be a non-empty string when provided")
        if alias.strip() != action_name:
            raise GripPreflightError(f"actions[{index}].grip alias must match action")
    return action_name


def _validate_mechanic_target_matches_parameters(
    action_name: str,
    parameters: dict[str, Any],
    target: dict[str, Any],
    *,
    index: int,
) -> None:
    if action_name == "bureau-pickup-status":
        if target.get("bureau_run_id") != parameters.get("run_id"):
            raise GripPreflightError(
                f"actions[{index}].target.bureau_run_id must match parameters.run_id"
            )
    if action_name == "branch-publish":
        branch = parameters.get("branch")
        if target.get("branch") != branch:
            raise GripPreflightError(f"actions[{index}].target.branch must match parameters.branch")
        remote = target.get("remote")
        if remote is not None and remote != "origin":
            raise GripPreflightError(f"actions[{index}].target.remote must be origin for branch-publish")
    if action_name == "pr-create-or-update":
        for key in ("base", "head", "branch"):
            if key in target and key in parameters and target.get(key) != parameters.get(key):
                raise GripPreflightError(f"actions[{index}].target.{key} must match parameters.{key}")
    if action_name == "runtime-deploy-check":
        adapter = _runtime_deploy_adapter(parameters)
        expected_head = _runtime_deploy_expected_head(parameters)
        if target.get("adapter") != adapter:
            raise GripPreflightError(f"actions[{index}].target.adapter must match parameters.adapter")
        if target.get("expected_head") != expected_head:
            raise GripPreflightError(f"actions[{index}].target.expected_head must match parameters.expected_head")
        source_repository, source_lease_owner_id = _runtime_deploy_source_parameters(parameters)
        if target.get("source_repository") != source_repository:
            raise GripPreflightError(
                f"actions[{index}].target.source_repository must match parameters.source_repository"
            )
        if target.get("source_lease_owner_id") != source_lease_owner_id:
            raise GripPreflightError(
                f"actions[{index}].target.source_lease_owner_id must match parameters.source_lease_owner_id"
            )

        def one_concrete_alias(keys: tuple[str, ...], label: str) -> tuple[str, str]:
            selected: list[tuple[str, str]] = []
            for key in keys:
                value = target.get(key)
                if value is None:
                    continue
                if not isinstance(value, str) or not value.strip():
                    raise GripPreflightError(
                        f"actions[{index}].target.{key} must be a non-empty string when provided"
                    )
                selected.append((key, value.strip()))
            if len(selected) != 1:
                names = " or ".join(keys)
                raise GripPreflightError(
                    f"actions[{index}].target requires exactly one concrete {names} for {label}"
                )
            return selected[0]

        origin_key, origin_value = one_concrete_alias(("repo", "service"), "runtime-deploy-check")
        runtime_key, runtime_value = one_concrete_alias(
            ("environment", "runtime_target"), "runtime-deploy-check"
        )
        expected_origin = (
            RUNTIME_DEPLOY_GRABOWSKI_REPO
            if origin_key == "repo"
            else RUNTIME_DEPLOY_GRABOWSKI_SERVICE
        )
        if origin_value != expected_origin:
            raise GripPreflightError(
                f"actions[{index}].target.{origin_key} does not match the registered {adapter} adapter"
            )
        if runtime_value != RUNTIME_DEPLOY_GRABOWSKI_TARGET:
            raise GripPreflightError(
                f"actions[{index}].target.{runtime_key} does not match the registered {adapter} adapter"
            )
        for key in ("repo", "service", "environment", "runtime_target"):
            parameter_value = parameters.get(key)
            if parameter_value is not None and target.get(key) != parameter_value:
                raise GripPreflightError(f"actions[{index}].target.{key} must match parameters.{key}")


def _mechanic_actions(parameters: dict[str, Any]) -> list[dict[str, Any]]:
    value = parameters.get("actions")
    if not isinstance(value, list) or not value:
        raise GripPreflightError("actions must be a non-empty list")
    if len(value) > MECHANIC_MAX_ACTIONS:
        raise GripPreflightError(f"actions may contain at most {MECHANIC_MAX_ACTIONS} entries")
    actions: list[dict[str, Any]] = []
    for index, item in enumerate(value):
        if not isinstance(item, dict):
            raise GripPreflightError(f"actions[{index}] must be an object")
        action_name = _normal_action_name(item, index=index)
        if action_name == "mechanic-loop" or action_name in GRIP_SURFACE_CAPTAIN_ONLY:
            raise GripPreflightError(f"actions[{index}].action is not dispatchable by mechanic-loop: {action_name}")
        if action_name in CAPTAIN_HIGH_IMPACT_ACTIONS:
            raise GripPreflightError(f"actions[{index}].action requires Captain: {action_name}")
        if action_name not in MECHANIC_NORMAL_GRIPS:
            raise GripPreflightError(f"actions[{index}].action is not a normal mechanic action: {action_name}")
        spec = GRIP_SPECS.get(action_name)
        if spec is None:
            raise GripPreflightError(f"actions[{index}].action is not dispatchable by mechanic-loop: {action_name}")
        parameters_value = item.get("parameters", {})
        if not isinstance(parameters_value, dict):
            raise GripPreflightError(f"actions[{index}].parameters must be an object when provided")
        allow_mutation = item.get("allow_mutation", False)
        if not isinstance(allow_mutation, bool):
            raise GripPreflightError(f"actions[{index}].allow_mutation must be a boolean when provided")
        target = _bound_mapping(item.get("target"), context=f"actions[{index}]", name="target")
        scope = _bound_mapping(item.get("scope"), context=f"actions[{index}]", name="scope")
        receipt_path = _relative_receipt_path(item.get("receipt_path"), context=f"actions[{index}]")
        risk_level = item.get("risk_level", "normal")
        if risk_level != "normal":
            raise GripPreflightError(f"actions[{index}].risk_level must be normal for mechanic actions")
        forbidden = scope.get("forbidden_effects")
        if forbidden is not None and (not isinstance(forbidden, list) or not all(isinstance(entry, str) for entry in forbidden)):
            raise GripPreflightError(f"actions[{index}].scope.forbidden_effects must be a list of strings when provided")
        _validate_mechanic_target_matches_parameters(action_name, parameters_value, target, index=index)
        actions.append(
            {
                "index": index,
                "action": action_name,
                "grip": action_name,
                "parameters": dict(parameters_value),
                "allow_mutation": allow_mutation,
                "target": target,
                "scope": scope,
                "receipt_path": receipt_path,
                "risk_level": risk_level,
                "effect": spec.effect,
                "envelope": {
                    "schema_version": 1,
                    "role": "mechanic",
                    "action": action_name,
                    "target": target,
                    "scope": scope,
                    "risk_level": "normal",
                    "requires_captain": False,
                    "receipt_required": True,
                    "receipt_path": receipt_path,
                    "created_at": utc_now(),
                },
            }
        )
    return actions


def _mechanic_record_sha256(record: dict[str, Any]) -> str:
    return sha256_json({key: value for key, value in record.items() if key != "receipt_sha256"})


def _mechanic_child_error_record(
    action: dict[str, Any],
    child: Any,
    *,
    error: str,
) -> dict[str, Any]:
    mechanic_receipt = {
        "schema_version": 1,
        "role": "mechanic",
        "action": action["action"],
        "target": action["target"],
        "scope": action["scope"],
        "status": "blocked",
        "child_receipt_error": error,
        "receipt_path": action["receipt_path"],
        "does_not_establish": [
            "merge_readiness",
            "runtime_correctness",
            "review_completeness",
            "deployment_safety",
        ],
    }
    mechanic_receipt["receipt_sha256"] = _mechanic_record_sha256(mechanic_receipt)
    return {
        "index": action["index"],
        "action": action["action"],
        "grip": action["grip"],
        "effect": action["effect"],
        "target": action["target"],
        "scope": action["scope"],
        "risk_level": action["risk_level"],
        "allow_mutation": action["allow_mutation"],
        "receipt_path": action["receipt_path"],
        "receipt_sha256": mechanic_receipt["receipt_sha256"],
        "child_receipt_sha256": None,
        "receipt_status": "blocked",
        "receipt_phase": None,
        "receipt_error": error,
        "envelope": action["envelope"],
        "mechanic_receipt": mechanic_receipt,
        "receipt": child.get("receipt") if isinstance(child, dict) else None,
        "output": child.get("output", {}) if isinstance(child, dict) else {},
    }


def _run_mechanic_loop(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
    github_runner: GithubRunner,
) -> dict[str, Any]:
    return grabowski_grip_orchestration.run_mechanic_loop(sys.modules[__name__], spec, parameters, receipt, runner, github_runner)


def _saga_allowed_parameters(parameters: dict[str, Any], allowed: set[str]) -> None:
    unknown = sorted(set(parameters) - allowed)
    if unknown:
        raise GripPreflightError("saga grip received unknown parameter(s): " + ", ".join(unknown))


def _saga_plan_from_parameters(parameters: dict[str, Any]) -> dict[str, Any]:
    try:
        return grabowski_grip_orchestration.build_plan(
            parameters.get("saga_kind"),
            parameters.get("target"),
            parameters.get("idempotency_key"),
        )
    except grabowski_grip_orchestration.SagaError as exc:
        raise GripPreflightError(str(exc)) from exc


def _saga_expected_plan(plan: dict[str, Any], parameters: dict[str, Any]) -> None:
    expected = parameters.get("expected_plan_sha256")
    if not _is_sha256_hex(expected):
        raise GripPreflightError("expected_plan_sha256 must be a lowercase SHA-256")
    if expected != plan.get("plan_sha256"):
        raise GripPreflightError("saga plan changed since the caller-bound preflight")


def _run_saga_plan(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    _saga_allowed_parameters(parameters, {"saga_kind", "target", "idempotency_key"})
    plan = _saga_plan_from_parameters(parameters)
    _check(receipt, "named-saga", "pass", str(plan["saga_kind"]))
    phase_names = [item.get("name") for item in plan.get("phases", []) if isinstance(item, dict)]
    _check(
        receipt,
        "five-phase-contract",
        "pass" if phase_names == list(grabowski_grip_orchestration.PHASES) else "fail",
        ",".join(str(item) for item in phase_names),
    )
    _check(receipt, "identity-bound", "pass", str(plan["plan_sha256"]))
    handoff = plan.get("captain_handoff")
    captain_bound = (
        isinstance(handoff, dict)
        and handoff.get("grip") == "captain-run"
        and handoff.get("profile") == "captain"
        and handoff.get("action") in CAPTAIN_HIGH_IMPACT_ACTIONS
    )
    _check(receipt, "captain-boundary", "pass" if captain_bound else "fail", str(handoff.get("action") if isinstance(handoff, dict) else "missing"))
    if not captain_bound:
        return {"receipt_status": "blocked", "error": "saga Captain boundary is invalid"}
    return {**plan, "receipt_status": "passed"}


def _saga_persist_run_receipt(
    plan: dict[str, Any], run_receipt: dict[str, Any]
) -> dict[str, Any]:
    try:
        validated = grabowski_grip_orchestration.validate_run_receipt(
            run_receipt, plan_value=plan
        )
        work_acquire = __import__("grabowski_work_acquire")
        append_audit = work_acquire.operator.base._append_audit_with_digest
        record_sha256 = append_audit(
            {
                "operation": grabowski_grip_orchestration.SAGA_RUN_AUDIT_OPERATION,
                "kind": grabowski_grip_orchestration.SAGA_RUN_AUDIT_KIND,
                "schema_version": grabowski_grip_orchestration.SCHEMA_VERSION,
                "saga_kind": plan["saga_kind"],
                "plan_sha256": plan["plan_sha256"],
                "plan": grabowski_grip_orchestration.validate_plan(plan),
                "run_sha256": validated["run_sha256"],
                "run_receipt_sha256": grabowski_grip_orchestration.sha256_json(validated),
                "run_receipt": validated,
            }
        )
    except (
        ImportError,
        OSError,
        RuntimeError,
        ValueError,
        grabowski_grip_orchestration.SagaError,
    ) as exc:
        raise GripActionError(
            f"Saga run receipt durability append failed: {type(exc).__name__}"
        ) from exc
    if not _is_sha256_hex(record_sha256):
        raise GripActionError("Saga run receipt durability append returned no record SHA-256")
    return {
        "schema_version": grabowski_grip_orchestration.SCHEMA_VERSION,
        "kind": grabowski_grip_orchestration.SAGA_RUN_RECEIPT_REF_KIND,
        "record_sha256": record_sha256,
    }


def _run_saga_run(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
    github_runner: GithubRunner,
) -> dict[str, Any]:
    del spec
    _saga_allowed_parameters(
        parameters,
        {"saga_kind", "target", "idempotency_key", "expected_plan_sha256"},
    )
    plan = _saga_plan_from_parameters(parameters)
    _saga_expected_plan(plan, parameters)
    _check(receipt, "plan-bound", "pass", str(plan["plan_sha256"]))
    mechanic = run_grip(
        "mechanic-loop",
        {"actions": plan["mechanic_actions"]},
        allow_mutation=True,
        command_runner=runner,
        github_runner=github_runner,
    )
    try:
        run_receipt = grabowski_grip_orchestration.build_run_receipt(
            plan,
            mechanic,
            receipt_sha256_json=sha256_json,
        )
    except grabowski_grip_orchestration.SagaError as exc:
        raise GripActionError(str(exc)) from exc
    child_hashes = run_receipt.get("child_receipt_sha256s")
    receipt_bound = isinstance(child_hashes, list) and all(_is_sha256_hex(item) for item in child_hashes)
    _check(
        receipt,
        "mechanic-receipts",
        "pass" if receipt_bound else "fail",
        f"children={len(child_hashes) if isinstance(child_hashes, list) else 0}",
    )
    captain_only = (
        run_receipt.get("captain_handoff") is None
        or (
            isinstance(run_receipt.get("captain_handoff"), dict)
            and run_receipt["captain_handoff"].get("grip") == "captain-run"
        )
    )
    _check(receipt, "captain-handoff-only", "pass" if captain_only else "fail", str(run_receipt.get("state")))
    _check(
        receipt,
        "no-blind-retry",
        "pass",
        "captain is never invoked by saga-run; ambiguous apply requires typed readback before any new Captain intent",
    )
    run_receipt_ref = _saga_persist_run_receipt(plan, run_receipt)
    _check(
        receipt,
        "durable-run-receipt",
        "pass",
        str(run_receipt_ref["record_sha256"]),
    )
    return {
        "schema_version": 1,
        "kind": "operator_saga_run",
        "plan": plan,
        "run_receipt": run_receipt,
        "run_receipt_ref": run_receipt_ref,
        "mechanic": mechanic,
        "state": run_receipt["state"],
        "captain_handoff": run_receipt.get("captain_handoff"),
        "required_readback": run_receipt.get("required_readback"),
        "receipt_status": run_receipt["receipt_status"],
    }


def _saga_verified_audit_records(
    record_sha256s: list[str], *, _audit_snapshot: Any = None
) -> dict[str, dict[str, Any]]:
    if (
        not record_sha256s
        or len(record_sha256s) != len(set(record_sha256s))
        or any(not _is_sha256_hex(item) for item in record_sha256s)
    ):
        raise GripPreflightError("Captain audit record SHA-256 set is invalid")
    try:
        import grabowski_audit_query

        snapshot = (
            _audit_snapshot if _audit_snapshot is not None
            else grabowski_audit_query.capture_verified_audit_snapshot()
        )
    except (ImportError, OSError, RuntimeError, ValueError) as exc:
        raise GripPreflightError(
            f"verified Captain audit snapshot unavailable: {type(exc).__name__}"
        ) from exc
    pending = set(record_sha256s)
    needles = {item: f'"record_sha256":"{item}"'.encode("ascii") for item in pending}
    found: dict[str, dict[str, Any]] = {}
    for segment in reversed(snapshot.segments):
        if not pending:
            break
        try:
            data = (
                segment.captured_data
                if segment.captured_data is not None
                else grabowski_audit_query._load_snapshot_segment(segment)
            )
        except (OSError, RuntimeError, ValueError) as exc:
            raise GripPreflightError(
                f"verified Captain audit segment unavailable: {type(exc).__name__}"
            ) from exc
        if not any(needles[item] in data for item in pending):
            continue
        for raw_line in reversed(data.splitlines()):
            candidates = [item for item in pending if needles[item] in raw_line]
            if not candidates:
                continue
            try:
                record = json.loads(raw_line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise GripPreflightError("verified Captain audit record is not valid JSON") from exc
            if not isinstance(record, dict):
                continue
            record_sha = record.get("record_sha256")
            if record_sha in pending:
                found[str(record_sha)] = record
                pending.remove(str(record_sha))
                if not pending:
                    break
    if pending:
        raise GripPreflightError(
            "Captain audit record is absent from the verified audit chain: "
            + ",".join(sorted(pending))
        )
    return found


def _saga_verified_audit_record(
    record_sha256: str, *, _audit_snapshot: Any = None
) -> dict[str, Any]:
    return _saga_verified_audit_records(
        [record_sha256], _audit_snapshot=_audit_snapshot
    )[record_sha256]


def _saga_captain_audit_binding(
    plan: dict[str, Any], captain_result_value: Any, *, _audit_snapshot: Any = None
) -> dict[str, Any]:
    if not isinstance(captain_result_value, dict):
        raise GripPreflightError("captain_result must be an object")
    captain_result = dict(captain_result_value)
    receipt = None
    audit_ref = None
    try:
        if grabowski_grip_orchestration.is_captain_audit_result_ref(captain_result):
            audit_ref = grabowski_grip_orchestration.validate_captain_audit_result_ref(
                captain_result
            )
            completion_sha = str(audit_ref["completion_record_sha256"])
            completion = _saga_verified_audit_record(
                completion_sha, _audit_snapshot=_audit_snapshot
            )
            intent_sha = completion.get("intent_audit_sha256")
            if not _is_sha256_hex(intent_sha):
                raise GripPreflightError("Captain audit completion lacks a valid intent binding")
        else:
            receipt, _output = grabowski_grip_orchestration._validate_grip_result(
                captain_result,
                expected_grip="captain-run",
                field="captain_result",
                receipt_sha256_json=sha256_json,
            )
            audit = captain_result.get("captain_audit")
            if not isinstance(audit, dict) or audit.get("status") != "complete":
                raise GripPreflightError("captain_result lacks a complete server Captain audit")
            intent_meta = audit.get("intent")
            completion_meta = audit.get("completion")
            if not isinstance(intent_meta, dict) or not isinstance(completion_meta, dict):
                raise GripPreflightError("captain_result Captain audit metadata is incomplete")
            if intent_meta.get("audit_chain_valid") is not True or completion_meta.get("audit_chain_valid") is not True:
                raise GripPreflightError("captain_result Captain audit chain was not verified")
            intent_sha = intent_meta.get("audit_record_sha256")
            completion_sha = completion_meta.get("audit_record_sha256")
            if not _is_sha256_hex(intent_sha) or not _is_sha256_hex(completion_sha):
                raise GripPreflightError("captain_result Captain audit record identity is invalid")
    except grabowski_grip_orchestration.SagaError as exc:
        raise GripPreflightError(str(exc)) from exc
    verified_records = _saga_verified_audit_records(
        [str(intent_sha), str(completion_sha)], _audit_snapshot=_audit_snapshot
    )
    intent = verified_records[str(intent_sha)]
    completion = verified_records[str(completion_sha)]
    expected_identity = plan["expected_identity"]
    expected_base = expected_identity.get("base") if plan["saga_kind"] == "pr-settlement" else None
    expected_base_sha = expected_identity.get("expected_base_sha") if plan["saga_kind"] == "pr-settlement" else None
    expected_common = {
        "kind": "grabowski_captain_run_audit",
        "action": plan["captain_handoff"]["action"],
        "target_sha256": sha256_json(plan["captain_handoff"]["target"]),
        "expected_head": expected_identity["expected_head"],
        "expected_base": expected_base,
        "expected_base_sha": expected_base_sha,
    }
    for phase, record in (("intent", intent), ("completion", completion)):
        if record.get("operation") != f"captain-run-audit-{phase}" or record.get("phase") != phase:
            raise GripPreflightError(f"Captain audit {phase} record has the wrong operation")
        drift = [key for key, expected in expected_common.items() if record.get(key) != expected]
        if drift:
            raise GripPreflightError(
                f"Captain audit {phase} differs from saga plan: " + ", ".join(drift)
            )
    if completion.get("intent_audit_sha256") != intent_sha:
        raise GripPreflightError("Captain audit completion is not bound to its intent")
    for field in ("actor_id", "context_sha256", "request_sha256"):
        if completion.get(field) != intent.get(field):
            raise GripPreflightError(f"Captain audit {field} changed between intent and completion")
    execution_result = completion.get("execution_result")
    if not isinstance(execution_result, dict):
        raise GripPreflightError("Captain audit completion lacks execution result binding")
    if completion.get("execution_result_sha256") != sha256_json(execution_result):
        raise GripPreflightError("Captain audit execution result digest mismatch")
    identity_keys = {"status", "receipt_sha256", "output_sha256"}
    if not identity_keys.issubset(execution_result):
        raise GripPreflightError(
            "Captain audit reference execution result identity is incomplete"
        )
    result_identity = {key: execution_result[key] for key in identity_keys}
    if audit_ref is not None:
        if execution_result.get("status") != "passed":
            raise GripPreflightError("Captain audit reference requires a passed Captain result")
        if not _is_sha256_hex(execution_result.get("receipt_sha256")) or not _is_sha256_hex(execution_result.get("output_sha256")):
            raise GripPreflightError("Captain audit reference result identity is invalid")
    else:
        assert receipt is not None
        receipt_identity = {
            "status": receipt["status"],
            "receipt_sha256": receipt["receipt_sha256"],
            "output_sha256": receipt["output_sha256"],
        }
        if result_identity != receipt_identity:
            raise GripPreflightError("Captain audit completion differs from Captain receipt")

    try:
        provenance = grabowski_grip_orchestration._captain_merge_provenance_from_execution_result(
            execution_result
        )
    except grabowski_grip_orchestration.SagaError as exc:
        raise GripPreflightError(str(exc)) from exc
    body = {
        "schema_version": 1,
        "kind": grabowski_grip_orchestration.CAPTAIN_AUDIT_BINDING_KIND,
        "authority": "verified_grabowski_audit_chain",
        "intent_record_sha256": intent_sha,
        "completion_record_sha256": completion_sha,
        "action": expected_common["action"],
        "target_sha256": expected_common["target_sha256"],
        "expected_head": expected_common["expected_head"],
        "expected_base": expected_base,
        "expected_base_sha": expected_base_sha,
        "receipt_sha256": result_identity["receipt_sha256"],
        "output_sha256": result_identity["output_sha256"],
        "status": result_identity["status"],
    }
    if provenance is not None:
        body["merge_provenance"] = provenance
    return {**body, "binding_sha256": sha256_json(body)}

def _saga_live_readback(
    plan: dict[str, Any], github_runner: GithubRunner
) -> tuple[dict[str, Any], str]:
    target = plan["target"]
    expected = plan["expected_identity"]
    if plan["saga_kind"] == "pr-settlement":
        result = _github(
            Path(str(target["repository_path"])),
            github_runner,
            [
                "pr",
                "view",
                str(expected["pr"]),
                "--repo",
                str(expected["repository"]),
                "--json",
                "number,state,baseRefName,headRefOid,mergeCommit",
            ],
        )
        readback = _json_stdout(result)
        if not isinstance(readback, dict):
            raise GripActionError("typed PR readback must be a JSON object")
        return dict(readback), "github-pr-view"

    try:
        import grabowski_read_surface

        readback = grabowski_read_surface.grabowski_deployment_identity()
    except (ImportError, OSError, RuntimeError, TypeError, ValueError) as exc:
        raise GripActionError(
            f"typed deployment identity readback failed: {type(exc).__name__}"
        ) from exc
    if not isinstance(readback, dict):
        raise GripActionError("typed deployment identity readback must be an object")
    return dict(readback), "grabowski-deployment-identity"


def _run_saga_settle(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
    github_runner: GithubRunner,
) -> dict[str, Any]:
    del spec, runner
    _saga_allowed_parameters(
        parameters,
        {
            "saga_kind",
            "target",
            "idempotency_key",
            "expected_plan_sha256",
            "run_receipt",
            "captain_result",
        },
    )
    plan_keys = {"saga_kind", "target", "idempotency_key", "expected_plan_sha256"}
    supplied = plan_keys.intersection(parameters)
    run_receipt_value = parameters.get("run_receipt")
    captain_result_value = parameters.get("captain_result")
    if supplied and supplied != plan_keys:
        raise GripPreflightError("saga settlement requires all legacy plan parameters or none")
    if supplied:
        plan = _saga_plan_from_parameters(parameters)
        _saga_expected_plan(plan, parameters)
    # Both immutable audit references already exist at invocation time. Capture
    # one server-owned view for their verification, never reuse across calls
    # or accept a snapshot via the public parameter envelope. Target readback
    # still happens live after verifying the Captain binding.
    audit_snapshot = None
    if (
        grabowski_grip_orchestration.is_saga_run_receipt_ref(run_receipt_value)
        and grabowski_grip_orchestration.is_captain_audit_result_ref(captain_result_value)
    ):
        try:
            grabowski_grip_orchestration.validate_saga_run_receipt_ref(run_receipt_value)
            grabowski_grip_orchestration.validate_captain_audit_result_ref(captain_result_value)
            import grabowski_audit_query

            audit_snapshot = grabowski_audit_query.capture_verified_audit_snapshot()
        except grabowski_grip_orchestration.SagaError as exc:
            raise GripPreflightError(str(exc)) from exc
        except (ImportError, OSError, RuntimeError, ValueError) as exc:
            raise GripPreflightError(
                f"verified Saga settlement audit snapshot unavailable: {type(exc).__name__}"
            ) from exc
    if not supplied:
        try:
            plan, run_receipt_value = grabowski_grip_orchestration.recover_saga_run(
                run_receipt_value, _audit_snapshot=audit_snapshot
            )
        except grabowski_grip_orchestration.SagaError as exc:
            raise GripPreflightError(str(exc)) from exc
    captain_audit_binding = _saga_captain_audit_binding(
        plan, captain_result_value, _audit_snapshot=audit_snapshot
    )
    readback, readback_source = _saga_live_readback(plan, github_runner)
    try:
        settlement = grabowski_grip_orchestration.settle(
            plan_value=plan,
            run_receipt_value=run_receipt_value,
            captain_result_value=captain_result_value,
            captain_audit_binding_value=captain_audit_binding,
            readback_value=readback,
            receipt_sha256_json=sha256_json,
            _audit_snapshot=audit_snapshot,
        )
    except grabowski_grip_orchestration.SagaError as exc:
        raise GripPreflightError(str(exc)) from exc
    _check(receipt, "plan-run-captain-bound", "pass", str(settlement["settlement_sha256"]))
    _check(
        receipt,
        "captain-audit-bound",
        "pass",
        str(captain_audit_binding["completion_record_sha256"]),
    )
    _check(
        receipt,
        "live-readback-bound",
        "pass" if _is_sha256_hex(settlement.get("readback_sha256")) else "fail",
        readback_source,
    )
    explicit = settlement.get("state") in {
        "settled",
        "readback_pending",
        "apply_blocked",
        "recovery_required",
    }
    _check(receipt, "partial-failure-explicit", "pass" if explicit else "fail", str(settlement.get("state")))
    _check(
        receipt,
        "authority-preserved",
        "pass",
        "settlement is read-only; Captain remains the sole high-impact apply authority",
    )
    return {**settlement, "live_readback_source": readback_source}


SAGA_EXTERNAL_MERGE_LOCK_ROOT = (
    Path.home() / ".local" / "state" / "grabowski" / "saga-external-merge-locks"
)


@contextmanager
def _saga_external_merge_lock(plan_sha256: str):
    """Serialize one Saga's audit lookup and append across operator processes."""
    if not _is_sha256_hex(plan_sha256):
        raise GripPreflightError("external merge lock requires an exact plan digest")
    root = SAGA_EXTERNAL_MERGE_LOCK_ROOT
    try:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        root_info = root.lstat()
        if (
            not statmod.S_ISDIR(root_info.st_mode)
            or root_info.st_uid != os.geteuid()
            or root_info.st_mode & 0o077
        ):
            raise GripActionError("external merge lock directory is unsafe")
        flags = os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(root / f"{plan_sha256}.lock", flags, 0o600)
    except OSError as exc:
        raise GripActionError(
            f"external merge lock unavailable: {type(exc).__name__}"
        ) from exc
    try:
        info = os.fstat(descriptor)
        if (
            not statmod.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
            or info.st_mode & 0o077
        ):
            raise GripActionError("external merge lock file is unsafe")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise GripPreflightError(
                "external merge closeout already in progress; read its audited outcome"
            ) from exc
        yield
    finally:
        os.close(descriptor)


def _saga_external_merge_verified_prior(
    prior: dict[str, Any], current: dict[str, Any]
) -> tuple[dict[str, Any], str]:
    """Accept only the original verified terminal with identical durable identity."""
    persisted = prior.get("settlement")
    audit_sha = prior.get("record_sha256")
    if not isinstance(persisted, dict) or not _is_sha256_hex(audit_sha):
        raise GripActionError("external merge prior terminal audit is malformed")
    stored_sha = persisted.get("settlement_sha256")
    stable_fields = (
        "saga_kind", "state", "plan_sha256", "run_sha256",
        "reviewed_diff_sha256", "captain_audit_intent_record_sha256",
        "captain_audit_completion_record_sha256", "blocked_captain_receipt_sha256",
        "captain_result_status", "captain_execution", "captain_dispatch_succeeded",
        "merge_provenance", "pr", "repository", "base", "expected_base_sha",
        "head_sha", "merged_commit_sha", "retry_allowed",
    )
    if (
        prior.get("operation") != "saga-external-merge-closeout"
        or prior.get("kind") != "grabowski.saga_external_merge_closeout_audit"
        or prior.get("schema_version") != 1
        or prior.get("plan_sha256") != current["plan_sha256"]
        or prior.get("run_sha256") != current["run_sha256"]
        or prior.get("captain_audit_completion_record_sha256")
        != current["captain_audit_completion_record_sha256"]
        or prior.get("merged_commit_sha") != current["merged_commit_sha"]
        or prior.get("settlement_sha256") != stored_sha
        or stored_sha != grabowski_grip_orchestration.sha256_json(
            {key: value for key, value in persisted.items() if key != "settlement_sha256"}
        )
        or any(persisted.get(key) != current.get(key) for key in stable_fields)
    ):
        raise GripActionError("external merge prior terminal audit conflicts with Saga identity")
    return dict(persisted), audit_sha


def _saga_external_merge_existing_audit(plan_sha256: str) -> dict[str, Any] | None:
    """Read any prior terminal from the verified immutable audit chain.

    A bounded, per-segment byte search avoids materializing the full audit
    history as a list of records. A duplicate or unavailable chain fails closed.
    """
    try:
        import grabowski_audit_query

        snapshot = grabowski_audit_query.capture_verified_audit_snapshot()
    except (ImportError, OSError, RuntimeError, ValueError) as exc:
        raise GripActionError(
            f"external merge verified audit snapshot unavailable: {type(exc).__name__}"
        ) from exc

    # Match the verified record's operation independently of JSON separators.
    # After parsing, compare the exact plan SHA and reject any duplicate terminal.
    needle = b'"saga-external-merge-closeout"'
    match: dict[str, Any] | None = None
    for segment in reversed(snapshot.segments):
        try:
            data = (
                segment.captured_data
                if segment.captured_data is not None
                else grabowski_audit_query._load_snapshot_segment(segment)
            )
        except (OSError, RuntimeError, ValueError) as exc:
            raise GripActionError(
                f"external merge audit segment unavailable: {type(exc).__name__}"
            ) from exc
        if needle not in data:
            continue
        for line in data.splitlines():
            if needle not in line:
                continue
            try:
                value = json.loads(line)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise GripActionError("external merge audit record JSON is invalid") from exc
            if not isinstance(value, dict) or value.get("operation") != "saga-external-merge-closeout":
                continue
            if value.get("plan_sha256") != plan_sha256:
                continue
            if match is not None:
                raise GripActionError("external merge saga has multiple terminal audit records")
            match = value
    return match


def _run_saga_external_merge_closeout(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
    github_runner: GithubRunner,
) -> dict[str, Any]:
    del spec, runner
    _saga_allowed_parameters(
        parameters,
        {
            "saga_kind", "target", "idempotency_key", "expected_plan_sha256",
            "run_receipt", "captain_result",
        },
    )
    plan = _saga_plan_from_parameters(parameters)
    _saga_expected_plan(plan, parameters)
    if plan["saga_kind"] != "pr-settlement":
        raise GripPreflightError("external merge closeout requires pr-settlement")
    try:
        grabowski_grip_orchestration.validate_saga_run_receipt_ref(
            parameters.get("run_receipt")
        )
        grabowski_grip_orchestration.validate_captain_audit_result_ref(
            parameters.get("captain_result")
        )
    except grabowski_grip_orchestration.SagaError as exc:
        raise GripPreflightError(str(exc)) from exc

    readback, source = _saga_live_readback(plan, github_runner)
    expected = plan["expected_identity"]
    repo_slug = str(expected["repository"])
    base = str(expected["base"])
    if (
        re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo_slug) is None
        or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,199}", base) is None
        or ".." in base.split("/")
    ):
        raise GripPreflightError("external merge GitHub repository or branch identity is unsafe")
    if readback.get("state") != "MERGED":
        raise GripPreflightError("external merge live PR is not merged")
    merge_record = readback.get("mergeCommit")
    merge_sha = merge_record.get("oid") if isinstance(merge_record, dict) else None
    if not isinstance(merge_sha, str) or re.fullmatch(r"[0-9a-f]{40}", merge_sha) is None:
        raise GripPreflightError("external merge PR lacks a canonical merge SHA")
    gh_cwd = Path(str(plan["target"]["repository_path"]))

    def github_json(args: list[str], name: str) -> dict[str, Any]:
        value = _json_stdout(_github(gh_cwd, github_runner, args))
        if not isinstance(value, dict):
            raise GripActionError(f"external merge {name} GitHub readback is not an object")
        return value

    branch_command = [
        "api", f"repos/{repo_slug}/branches/{quote(base, safe='')}",
        "--jq", "{name:.name,sha:.commit.sha,protected:.protected}",
    ]
    branch = github_json(branch_command, "base_branch")
    current_head = branch.get("sha")
    if not isinstance(current_head, str) or re.fullmatch(r"[0-9a-f]{40}", current_head) is None:
        raise GripPreflightError("external merge protected base SHA is missing")
    compare_query = "{status:.status,ahead_by:.ahead_by,behind_by:.behind_by,base:.base_commit.sha,merge_base:.merge_base_commit.sha,head:(.commits[-1].sha // .base_commit.sha)}"
    compare_base = github_json(
        [
            "api", f"repos/{repo_slug}/compare/{expected['expected_base_sha']}...{merge_sha}",
            "--jq", compare_query,
        ],
        "base_to_merge",
    )
    compare_current = github_json(
        [
            "api", f"repos/{repo_slug}/compare/{merge_sha}...{current_head}",
            "--jq", compare_query,
        ],
        "merge_to_current",
    )
    if github_json(branch_command, "base_branch_recheck") != branch:
        raise GripPreflightError("external merge protected base branch changed during readback")
    typed_readback = {
        "pr": readback,
        "base_branch": branch,
        "base_to_merge": compare_base,
        "merge_to_current": compare_current,
    }
    try:
        settlement = grabowski_grip_orchestration.settle_external_merge(
            plan_value=plan,
            run_receipt_value=parameters.get("run_receipt"),
            captain_result_value=parameters.get("captain_result"),
            readback_value=typed_readback,
        )
    except grabowski_grip_orchestration.SagaError as exc:
        raise GripPreflightError(str(exc)) from exc
    _check(receipt, "plan-run-audit-bound", "pass", settlement["run_sha256"])
    _check(
        receipt, "Captain-no-dispatch-proven", "pass",
        settlement["captain_audit_completion_record_sha256"],
    )
    _check(receipt, "protected-merge-ancestry-proven", "pass", merge_sha)
    record = {
        "operation": "saga-external-merge-closeout",
        "kind": "grabowski.saga_external_merge_closeout_audit",
        "schema_version": 1,
        "saga_kind": "pr-settlement",
        "plan_sha256": settlement["plan_sha256"],
        "run_sha256": settlement["run_sha256"],
        "captain_audit_completion_record_sha256": settlement[
            "captain_audit_completion_record_sha256"
        ],
        "merged_commit_sha": merge_sha,
        "settlement_sha256": settlement["settlement_sha256"],
        "settlement": settlement,
    }
    with _saga_external_merge_lock(settlement["plan_sha256"]):
        # The audit-chain verification can be slow; re-read GitHub at the effect boundary.
        if github_json(branch_command, "base_branch_preappend_recheck") != branch:
            raise GripPreflightError(
                "external merge protected base branch changed before audit append"
            )
        existing = _saga_external_merge_existing_audit(settlement["plan_sha256"])
        if existing is not None:
            persisted, audit_sha = _saga_external_merge_verified_prior(existing, settlement)
            reused = True
        else:
            if github_json(branch_command, "base_branch_postlookup_recheck") != branch:
                raise GripPreflightError(
                    "external merge protected base branch changed during audit lookup"
                )
            try:
                work_acquire = __import__("grabowski_work_acquire")
                audit_sha = work_acquire.operator.base._append_audit_with_digest(record)
            except (ImportError, OSError, RuntimeError, ValueError) as exc:
                raise GripActionError(
                    f"external merge settlement durability append failed: {type(exc).__name__}"
                ) from exc
            if not _is_sha256_hex(audit_sha):
                raise GripActionError("external merge settlement audit has no valid record SHA-256")
            postflight = _saga_external_merge_existing_audit(settlement["plan_sha256"])
            if postflight is None or postflight.get("record_sha256") != audit_sha:
                raise GripActionError("external merge settlement audit readback is not durable")
            persisted, _verified_sha = _saga_external_merge_verified_prior(
                postflight, settlement
            )
            reused = False
    _check(receipt, "terminal-audit-recorded", "pass", audit_sha)
    _check(
        receipt, "Captain-authority-preserved", "pass",
        "Captain did not merge; no GitHub mutation was issued",
    )
    return {
        **persisted,
        "settlement_audit_record_sha256": audit_sha,
        "live_readback_source": source,
        "observed_current_protected_base_sha": settlement["current_protected_base_sha"],
        "terminal_audit_reused": reused,
        "receipt_status": "passed",
    }

def _captain_wildcardish(value: Any) -> bool:
    if not isinstance(value, str):
        return True
    stripped = value.strip().lower()
    return not stripped or stripped in CAPTAIN_WILDCARD_TOKENS or "*" in stripped or "?" in stripped


def _captain_target_string(target: dict[str, Any], key: str, *, index: int) -> str:
    value = target.get(key)
    if not isinstance(value, str) or not value.strip():
        raise GripPreflightError(f"actions[{index}].target.{key} must be a non-empty string")
    return value.strip()


def _captain_validate_repo_slug(value: str, *, context: str) -> None:
    if _captain_wildcardish(value) or CAPTAIN_REPO_SLUG_RE.fullmatch(value) is None:
        raise GripPreflightError(f"{context} must name exactly one owner/repo")
    owner, repo = value.split("/", 1)
    for segment, label in ((owner, "owner"), (repo, "repo")):
        if len(segment) > 100 or segment in {".", ".."} or set(segment) <= {"."}:
            raise GripPreflightError(f"{context}.{label} segment is not a bounded repository slug")


def _captain_concrete_string(target: dict[str, Any], key: str, *, index: int, action_name: str) -> str:
    value = _captain_target_string(target, key, index=index)
    if _captain_wildcardish(value):
        raise GripPreflightError(
            f"actions[{index}].target.{key} must name one concrete {action_name} target, not a wildcard"
        )
    return value


def _captain_base_branch(target: dict[str, Any], key: str, *, index: int) -> str:
    value = _captain_concrete_string(target, key, index=index, action_name="pr-merge")
    if not CAPTAIN_BASE_BRANCH_RE.fullmatch(value):
        raise GripPreflightError(f"actions[{index}].target.{key} must be a safe short branch name")
    if value.lower().startswith("refs/"):
        raise GripPreflightError(f"actions[{index}].target.{key} must be a short branch name, not a ref")
    if value.startswith("-") or ":" in value or ".." in value or "@{" in value:
        raise GripPreflightError(f"actions[{index}].target.{key} must be a safe short branch name")
    if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value):
        raise GripPreflightError(f"actions[{index}].target.{key} must not contain whitespace or control characters")
    segments = value.split("/")
    if any(segment in {"", ".", ".."} for segment in segments):
        raise GripPreflightError(f"actions[{index}].target.{key} must not contain empty or relative path segments")
    if any(segment.startswith(".") or segment.endswith(".") or segment.endswith(".lock") for segment in segments):
        raise GripPreflightError(f"actions[{index}].target.{key} must be a safe short branch name")
    if value.endswith("/"):
        raise GripPreflightError(f"actions[{index}].target.{key} must be a safe short branch name")
    return value


def _captain_optional_string(target: dict[str, Any], key: str, *, index: int, action_name: str) -> str | None:
    if key not in target or target.get(key) is None:
        return None
    return _captain_concrete_string(target, key, index=index, action_name=action_name)


def _captain_exactly_one_target_key(target: dict[str, Any], keys: tuple[str, ...], *, index: int, action_name: str) -> tuple[str, str]:
    present: list[tuple[str, str]] = []
    for key in keys:
        value = _captain_optional_string(target, key, index=index, action_name=action_name)
        if value is not None:
            present.append((key, value))
    if len(present) != 1:
        names = " or ".join(keys)
        raise GripPreflightError(f"actions[{index}].target requires exactly one concrete {names} for {action_name}")
    return present[0]


def _captain_runtime_deploy_binding_errors(
    *,
    adapter: Any,
    origin_key: str,
    origin_value: Any,
    runtime_value: Any,
) -> list[str]:
    errors: list[str] = []
    if adapter != RUNTIME_DEPLOY_ADAPTER_GRABOWSKI_SELF:
        errors.append("runtime_deploy_adapter_must_be_grabowski_self")
    if origin_key == "repo":
        if origin_value != RUNTIME_DEPLOY_GRABOWSKI_REPO:
            errors.append("runtime_deploy_repo_does_not_match_grabowski_self_adapter")
    elif origin_value != RUNTIME_DEPLOY_GRABOWSKI_SERVICE:
        errors.append("runtime_deploy_service_does_not_match_grabowski_self_adapter")
    if runtime_value != RUNTIME_DEPLOY_GRABOWSKI_TARGET:
        errors.append("runtime_deploy_target_does_not_match_local_grabowski_runtime")
    return errors


def _validate_captain_target(action_name: str, target: dict[str, Any], *, index: int) -> None:
    if action_name == "pr-merge":
        repo = _captain_target_string(target, "repo", index=index)
        _captain_validate_repo_slug(repo, context=f"actions[{index}].target.repo")
        pr = target.get("pr")
        if type(pr) is not int or pr <= 0:
            raise GripPreflightError(f"actions[{index}].target.pr must be a positive integer")
        _captain_base_branch(target, "base", index=index)
        merge_method = target.get("merge_method")
        supported_merge_methods = {
            method for method, _field, _flag in CAPTAIN_PR_MERGE_METHOD_PREFERENCE
        }
        if merge_method is not None and (
            not isinstance(merge_method, str)
            or merge_method not in supported_merge_methods
        ):
            raise GripPreflightError(
                f"actions[{index}].target.merge_method must be one of "
                f"{sorted(supported_merge_methods)} when provided"
            )
    elif action_name == "runtime-deploy":
        origin_key, runtime_origin = _captain_exactly_one_target_key(
            target, ("repo", "service"), index=index, action_name="runtime-deploy"
        )
        if origin_key == "repo":
            _captain_validate_repo_slug(runtime_origin, context=f"actions[{index}].target.repo")
        runtime_key, runtime_target = _captain_exactly_one_target_key(
            target, ("environment", "runtime_target"), index=index, action_name="runtime-deploy"
        )
        adapter = _captain_concrete_string(target, "adapter", index=index, action_name="runtime-deploy")
        if adapter not in RUNTIME_DEPLOY_ADAPTERS:
            raise GripPreflightError(
                f"actions[{index}].target.adapter is not registered; expected one of {sorted(RUNTIME_DEPLOY_ADAPTERS)}"
            )
        binding_errors = _captain_runtime_deploy_binding_errors(
            adapter=adapter,
            origin_key=origin_key,
            origin_value=runtime_origin,
            runtime_value=runtime_target,
        )
        source_repository = _captain_optional_string(
            target, "source_repository", index=index, action_name="runtime-deploy"
        )
        source_owner = _captain_optional_string(
            target, "source_lease_owner_id", index=index, action_name="runtime-deploy"
        )
        if (source_repository is None) != (source_owner is None):
            raise GripPreflightError(
                f"actions[{index}].target source_repository and source_lease_owner_id must be provided together"
            )
        if source_repository is not None and not Path(source_repository).expanduser().is_absolute():
            raise GripPreflightError(
                f"actions[{index}].target.source_repository must be an absolute path"
            )
        if source_owner is not None and re.fullmatch(r"[A-Za-z0-9._:@-]{1,128}", source_owner) is None:
            raise GripPreflightError(
                f"actions[{index}].target.source_lease_owner_id is invalid"
            )
        if binding_errors:
            raise GripPreflightError(
                f"actions[{index}].target is not bound to the registered {adapter} adapter: "
                + ", ".join(binding_errors)
            )
    elif action_name == "service-restart":
        _captain_concrete_string(target, "host", index=index, action_name="service-restart")
        _captain_concrete_string(target, "unit", index=index, action_name="service-restart")
    elif action_name == "fleet-mutation":
        _captain_concrete_string(target, "fleet_target", index=index, action_name="fleet-mutation")
        operation = _captain_concrete_string(target, "operation", index=index, action_name="fleet-mutation")
        if operation.strip().lower() in CAPTAIN_GENERIC_OPERATIONS:
            raise GripPreflightError(f"actions[{index}].target.operation must be an explicit operation, not a generic verb")
    elif action_name == "cleanup-apply":
        _captain_concrete_string(target, "cleanup_target", index=index, action_name="cleanup-apply")
        repo = _captain_optional_string(target, "repo", index=index, action_name="cleanup-apply")
        checkout_path = _captain_optional_string(target, "checkout_path", index=index, action_name="cleanup-apply")
        if repo is None and checkout_path is None:
            raise GripPreflightError(f"actions[{index}].target requires repo or checkout_path for cleanup-apply")
        if repo is not None:
            _captain_validate_repo_slug(repo, context=f"actions[{index}].target.repo")


def _captain_action_evidence_item(
    name: str,
    *,
    required_fields: tuple[str, ...],
    binds: tuple[str, ...],
    purpose: str,
    required_values: dict[str, Any] | None = None,
    required_one_of: tuple[tuple[str, ...], ...] = (),
    required_parameters: tuple[str, ...] = (),
    parameter_bindings: dict[str, Any] | None = None,
    required_when: str | None = None,
    alternative_group: str | None = None,
    mutually_exclusive_with: tuple[str, ...] = (),
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "name": name,
        "required_fields": list(required_fields),
        "binds": list(binds),
        "purpose": purpose,
    }
    if required_values:
        item["required_values"] = dict(required_values)
    if required_one_of:
        item["required_one_of"] = [list(group) for group in required_one_of]
    if required_parameters:
        item["required_parameters"] = list(required_parameters)
    if parameter_bindings:
        item["parameter_bindings"] = dict(parameter_bindings)
    if required_when is not None:
        item["required_when"] = required_when
    if alternative_group is not None:
        item["alternative_group"] = alternative_group
    if mutually_exclusive_with:
        item["mutually_exclusive_with"] = list(mutually_exclusive_with)
    return item


def _captain_action_evidence_schema(action_name: str, target: dict[str, Any], risk: dict[str, Any]) -> dict[str, Any]:
    common_bindings = ("actions_sha256", "action_sha256", "target_sha256")
    common_evidence = [
        _captain_action_evidence_item(
            "status_projection",
            required_fields=("schema_version", "source", "healthy", "generated_at"),
            required_values={"healthy": True},
            required_one_of=(("receipt_ref",), ("run_id",), ("nonce",)),
            required_parameters=("status_projection_sha256",),
            parameter_bindings={
                "status_projection_sha256": {
                    "algorithm": "sha256",
                    "covers": "status_projection",
                },
            },
            binds=("status_projection_sha256", *common_bindings),
            purpose="observed-state projection evidence with replay metadata and a top-level hash binding; not runtime truth",
        ),
    ]
    schema: dict[str, Any] = {
        "schema_version": CAPTAIN_ACTION_EVIDENCE_SCHEMA_VERSION,
        "action": action_name,
        "target_binding": {},
        "required_evidence": common_evidence,
        "digest_bindings": list(common_bindings),
        "risk_binding": {
            "irreversibility": risk.get("irreversibility"),
            "requires_recovery_path": risk.get("irreversibility") == "reversible",
            "requires_irreversibility_record": risk.get("irreversibility") == "irreversible",
        },
        "does_not_establish": [
            "execution_authority",
            "deployment_safety",
            "service_restart_safety",
            "fleet_mutation_safety",
            "cleanup_safety",
        ],
    }
    if action_name == "pr-merge":
        schema["target_binding"] = {
            "repo": target.get("repo"),
            "pr": target.get("pr"),
            "base": target.get("base"),
        }
        if target.get("merge_method") is not None:
            schema["target_binding"]["merge_method"] = target["merge_method"]
        schema["head_binding"] = {"parameter": "expected_head", "required": True}
        schema["base_sha_binding"] = {"parameter": "expected_base_sha", "required": True}
        schema["diff_binding"] = {"parameter": "diff_sha256", "required": True}
        schema["required_evidence"].extend([
            _captain_action_evidence_item(
                "review_evidence",
                required_fields=(
                    "schema_version",
                    "kind",
                    "repo",
                    "pr",
                    "generated_at",
                    "head_sha",
                    "base_sha",
                    "diff_sha256",
                    "review_tier",
                    "gate_verdict",
                    "self_review_gate_valid",
                    "minimum_review_iterations",
                    "actual_review_iterations",
                    "all_findings_triaged",
                    "material_findings_remaining",
                    "tuning_signal",
                ),
                required_values={
                    "schema_version": 1,
                    "kind": "grabowski_self_review_audit",
                    "gate_verdict": "PASS",
                    "self_review_gate_valid": True,
                    "all_findings_triaged": True,
                    "tuning_signal": "observe",
                },
                binds=("expected_head", "expected_base_sha", "diff_sha256", *common_bindings),
                purpose="diff-bound self-review audit for the exact PR head and base commit, including risk-scaled review depth",
            ),
            _captain_action_evidence_item(
                "codex_review_evidence",
                required_fields=(
                    "schema_version",
                    "kind",
                    "repo",
                    "pr",
                    "generated_at",
                    "head_sha",
                    "base_sha",
                    "diff_sha256",
                    "review_tier",
                    "request",
                    "completion",
                    "finding_count",
                    "thread_ids",
                    "thread_ids_sha256",
                    "unresolved_thread_ids",
                    "unresolved_thread_ids_sha256",
                    "all_findings_triaged",
                    "settled",
                    "status",
                    "errors",
                    "evidence_sha256",
                ),
                required_values={
                    "schema_version": 1,
                    "kind": "github_codex_review_settlement",
                    "all_findings_triaged": True,
                    "settled": True,
                    "status": "pass",
                },
                binds=("expected_head", "expected_base_sha", "diff_sha256", *common_bindings),
                purpose="current-head GitHub Codex review or trusted clean reaction with terminal inline-thread triage",
                required_when=(
                    "codex_review_release_is_required_and_"
                    "codex_review_exception_is_absent"
                ),
                alternative_group="codex_review_release",
                mutually_exclusive_with=("codex_review_exception",),
            ),
            _captain_action_evidence_item(
                "codex_review_exception",
                required_fields=(
                    "schema_version",
                    "kind",
                    "repo",
                    "pr",
                    "head_sha",
                    "base_sha",
                    "diff_sha256",
                    "generated_at",
                    "expires_at",
                    "approved_by",
                    "reason",
                    "exception_sha256",
                ),
                required_values={
                    "schema_version": 1,
                    "kind": "grabowski_codex_review_exception",
                },
                binds=("expected_head", "expected_base_sha", "diff_sha256", *common_bindings),
                purpose=(
                    "explicit repo/PR/base/head/diff-bound Codex exception valid for at "
                    "most two hours; it bypasses only the Codex settlement gate"
                ),
                required_when=(
                    "codex_review_release_is_required_and_"
                    "codex_review_evidence_is_absent"
                ),
                alternative_group="codex_review_release",
                mutually_exclusive_with=("codex_review_evidence",),
            ),
            _captain_action_evidence_item(
                "ci_evidence",
                required_fields=("state", "head_sha", "source"),
                required_values={"state": "passed"},
                binds=("expected_head", *common_bindings),
                purpose="green CI evidence for the exact PR head",
            ),
            _captain_action_evidence_item(
                "human_authorization",
                required_fields=("authorized_by",),
                required_one_of=(("statement",), ("reference",)),
                binds=common_bindings,
                purpose="explicit human authorization evidence when trusted-owner autonomy does not apply",
                required_when="trusted_owner_autonomy_does_not_apply",
            ),
        ])
        schema["evidence_alternatives"] = [
            {
                "name": "codex_review_release",
                "exactly_one_of": [
                    "codex_review_evidence",
                    "codex_review_exception",
                ],
                "required_when": (
                    "review_evidence.external_review_required_is_true_or_"
                    "codex_review_required_is_true"
                ),
            }
        ]
    elif action_name == "runtime-deploy":
        origin_key = "repo" if isinstance(target.get("repo"), str) and target.get("repo", "").strip() else "service"
        runtime_key = (
            "environment"
            if isinstance(target.get("environment"), str) and target.get("environment", "").strip()
            else "runtime_target"
        )
        schema["target_binding"] = {
            origin_key: target.get(origin_key),
            runtime_key: target.get(runtime_key),
        }
        if target.get("source_repository") is not None:
            schema["target_binding"].update({
                "source_repository": target.get("source_repository"),
                "source_lease_owner_id": target.get("source_lease_owner_id"),
            })
        schema["required_evidence"].extend([
            _captain_action_evidence_item(
                "deployment_boundary",
                required_fields=(origin_key, runtime_key, "deployment_scope"),
                binds=("target_sha256", "action_sha256"),
                purpose="bounded deployment target and environment evidence",
            ),
            _captain_action_evidence_item(
                "rollback_plan",
                required_fields=("strategy", "operator_or_receipt_ref"),
                binds=("target_sha256", "action_sha256"),
                purpose="rollback or recovery evidence before runtime mutation",
            ),
        ])
    elif action_name == "service-restart":
        schema["target_binding"] = {"host": target.get("host"), "unit": target.get("unit")}
        schema["required_evidence"].extend([
            _captain_action_evidence_item(
                "restart_budget",
                required_fields=("max_attempts", "window", "stop_condition"),
                binds=("target_sha256", "action_sha256"),
                purpose="bounded restart attempt budget",
            ),
            _captain_action_evidence_item(
                "recovery_path",
                required_fields=("recovery_path",),
                binds=("target_sha256", "action_sha256"),
                purpose="operator recovery path for the host/unit",
                required_when="risk.irreversibility == reversible",
            ),
        ])
    elif action_name == "fleet-mutation":
        schema["target_binding"] = {"fleet_target": target.get("fleet_target"), "operation": target.get("operation")}
        schema["required_evidence"].extend([
            _captain_action_evidence_item(
                "dry_run_or_projection",
                required_fields=("operation", "expected_delta", "affected_targets"),
                binds=("target_sha256", "action_sha256"),
                purpose="bounded projected fleet mutation evidence before effect",
            ),
            _captain_action_evidence_item(
                "recovery_or_irreversibility",
                required_fields=(),
                required_one_of=(("recovery_path",), ("irreversibility_record",)),
                binds=("target_sha256", "action_sha256"),
                purpose="explicit recovery or irreversible-risk evidence",
            ),
        ])
    elif action_name == "cleanup-apply":
        location_keys = tuple(
            key
            for key in ("repo", "checkout_path")
            if isinstance(target.get(key), str) and target.get(key, "").strip()
        )
        schema["target_binding"] = {
            "cleanup_target": target.get("cleanup_target"),
            **{key: target.get(key) for key in location_keys},
        }
        schema["required_evidence"].extend([
            _captain_action_evidence_item(
                "dry_run_or_projection",
                required_fields=("cleanup_target", "expected_deletions_or_changes", *location_keys),
                binds=("target_sha256", "action_sha256"),
                purpose="bounded cleanup projection before destructive apply",
            ),
            _captain_action_evidence_item(
                "recovery_or_irreversibility",
                required_fields=(),
                required_one_of=(("recovery_path",), ("irreversibility_record",)),
                binds=("target_sha256", "action_sha256"),
                purpose="explicit recovery or irreversible-risk evidence",
            ),
        ])
    return schema


def _non_empty_string_list(value: Any) -> bool:
    return isinstance(value, list) and bool(value) and all(isinstance(entry, str) and entry.strip() for entry in value)


def _captain_scope_findings(scope: dict[str, Any], *, index: int) -> list[str]:
    findings: list[str] = []
    for key in ("allowed_effects", "forbidden_effects"):
        value = scope.get(key)
        if value is not None and not _non_empty_string_list(value):
            findings.append(f"actions[{index}].scope.{key} must be a non-empty list of non-empty strings")
    boundaries = scope.get("boundaries")
    if boundaries is not None:
        if isinstance(boundaries, str):
            if not boundaries.strip():
                findings.append(f"actions[{index}].scope.boundaries must not be blank")
        elif isinstance(boundaries, (dict, list)):
            if not boundaries:
                findings.append(f"actions[{index}].scope.boundaries must not be empty")
        else:
            findings.append(f"actions[{index}].scope.boundaries must be a non-empty string, object or list")
    max_targets = scope.get("max_targets")
    if max_targets is not None and (isinstance(max_targets, bool) or not isinstance(max_targets, int) or max_targets < 1):
        findings.append(f"actions[{index}].scope.max_targets must be a positive integer")
    if not any(key in scope for key in CAPTAIN_SCOPE_RECOMMENDED_KEYS):
        findings.append(f"actions[{index}].scope declares none of {', '.join(CAPTAIN_SCOPE_RECOMMENDED_KEYS)}")
    has_effect_boundary = _non_empty_string_list(scope.get("allowed_effects")) or _non_empty_string_list(scope.get("forbidden_effects"))
    has_named_boundary = False
    if isinstance(boundaries, str):
        has_named_boundary = bool(boundaries.strip())
    elif isinstance(boundaries, (dict, list)):
        has_named_boundary = bool(boundaries)
    if not (has_effect_boundary or has_named_boundary):
        findings.append(
            f"actions[{index}].scope must contain allowed_effects, forbidden_effects or boundaries; max_targets alone is not enough"
        )
    return findings


def _captain_action_index(action: dict[str, Any]) -> int:
    index = action.get("index")
    if isinstance(index, bool) or not isinstance(index, int) or index < 0:
        envelope = action.get("envelope")
        if isinstance(envelope, dict):
            envelope_index = envelope.get("index")
            if not isinstance(envelope_index, bool) and isinstance(envelope_index, int) and envelope_index >= 0:
                return envelope_index
        raise GripPreflightError("Captain action record is missing a non-negative integer index")
    return index


def _captain_action_digest_material(action: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "index": _captain_action_index(action),
        "role": "captain",
        "action": action["action"],
        "high_impact": True,
        "target": action["target"],
        "scope": action["scope"],
        "target_change_required": action["target_change_required"],
        "target_change": action["target_change"],
        "risk": action["risk"],
        "irreversibility_record": action["irreversibility_record"],
        "receipt_path": action["receipt_path"],
    }


def _captain_action_sha256(action: dict[str, Any]) -> str:
    return sha256_json(_captain_action_digest_material(action))


def _captain_target_sha256(target: dict[str, Any]) -> str:
    return sha256_json(target)


def _captain_actions_sha256(actions: list[dict[str, Any]]) -> str:
    return sha256_json([
        {
            "index": _captain_action_index(action),
            "action": action["action"],
            "action_sha256": action["action_sha256"],
            "target_sha256": action["target_sha256"],
        }
        for action in actions
    ])


def _captain_attach_action_digests(actions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    for action in actions:
        action["target_sha256"] = _captain_target_sha256(action["target"])
        action["action_sha256"] = _captain_action_sha256(action)
        action["envelope"]["target_sha256"] = action["target_sha256"]
        action["envelope"]["action_sha256"] = action["action_sha256"]
    actions_sha256 = _captain_actions_sha256(actions)
    for action in actions:
        action["actions_sha256"] = actions_sha256
        action["envelope"]["actions_sha256"] = actions_sha256
    return actions


@dataclass(frozen=True)
class CaptainActionEnvelope:
    index: int
    action: str
    target: dict[str, Any]
    scope: dict[str, Any]
    risk: dict[str, Any]
    target_change_required: bool
    target_change: dict[str, Any] | None
    irreversibility_record: dict[str, Any] | None
    receipt_path: str
    evidence_schema: dict[str, Any]
    target_findings: tuple[str, ...] = ()
    scope_findings: tuple[str, ...] = ()
    risk_findings: tuple[str, ...] = ()
    target_change_findings: tuple[str, ...] = ()
    created_at: str = ""

    def digest_material(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "index": self.index,
            "role": "captain",
            "action": self.action,
            "high_impact": True,
            "target": self.target,
            "scope": self.scope,
            "target_change_required": self.target_change_required,
            "target_change": self.target_change,
            "risk": self.risk,
            "irreversibility_record": self.irreversibility_record,
            "receipt_path": self.receipt_path,
        }

    @property
    def target_sha256(self) -> str:
        return _captain_target_sha256(self.target)

    @property
    def action_sha256(self) -> str:
        return sha256_json(self.digest_material())

    def to_action(self, *, actions_sha256: str) -> dict[str, Any]:
        envelope = {
            **self.digest_material(),
            "created_at": self.created_at,
            "target_sha256": self.target_sha256,
            "action_sha256": self.action_sha256,
            "actions_sha256": actions_sha256,
        }
        return {
            "index": self.index,
            "action": self.action,
            "high_impact": True,
            "role": "captain",
            "target": self.target,
            "scope": self.scope,
            "target_findings": list(self.target_findings),
            "scope_findings": list(self.scope_findings),
            "risk_findings": list(self.risk_findings),
            "target_change_findings": list(self.target_change_findings),
            "risk": self.risk,
            "recovery_path": self.risk.get("recovery_path"),
            "irreversibility": self.risk.get("irreversibility"),
            "requires_status_projection": True,
            "target_change_required": self.target_change_required,
            "target_change": self.target_change,
            "irreversibility_record": self.irreversibility_record,
            "evidence_schema": self.evidence_schema,
            "receipt_path": self.receipt_path,
            "execution": "not-performed",
            "target_sha256": self.target_sha256,
            "action_sha256": self.action_sha256,
            "actions_sha256": actions_sha256,
            "envelope": envelope,
        }


def _captain_mapping_or_empty(item: dict[str, Any], key: str) -> dict[str, Any]:
    value = item.get(key)
    return value if isinstance(value, dict) else {}


def _captain_serialize_actions(actions: list[CaptainActionEnvelope]) -> list[dict[str, Any]]:
    actions_sha256 = sha256_json(
        [
            {
                "index": action.index,
                "action": action.action,
                "action_sha256": action.action_sha256,
                "target_sha256": action.target_sha256,
            }
            for action in actions
        ]
    )
    return [action.to_action(actions_sha256=actions_sha256) for action in actions]


def _captain_actions(parameters: dict[str, Any], *, gate_native_validation: bool = False) -> list[dict[str, Any]]:
    value = parameters.get("actions")
    if not isinstance(value, list) or not value:
        raise GripPreflightError("actions must be a non-empty list")
    if len(value) > CAPTAIN_MAX_ACTIONS:
        raise GripPreflightError(f"actions may contain at most {CAPTAIN_MAX_ACTIONS} entries")
    actions: list[CaptainActionEnvelope] = []
    for index, item in enumerate(value):
        if not isinstance(item, dict):
            raise GripPreflightError(f"actions[{index}] must be an object")
        action_name = _normal_action_name(item, index=index)
        if action_name == "mechanic-loop" or action_name in GRIP_SURFACE_CAPTAIN_ONLY:
            raise GripPreflightError(f"actions[{index}].action must not nest orchestration grips: {action_name}")
        if action_name in MECHANIC_NORMAL_GRIPS:
            raise GripPreflightError(f"actions[{index}].action is a normal mechanic action, not a Captain high-impact action: {action_name}")
        if action_name not in CAPTAIN_HIGH_IMPACT_ACTIONS:
            raise GripPreflightError(f"actions[{index}].action must be an explicit high-impact Captain action")
        if item.get("high_impact") is not True:
            raise GripPreflightError(f"actions[{index}].high_impact must be true")
        role = item.get("role")
        if role is not None and role != "captain":
            raise GripPreflightError(f"actions[{index}].role must be captain when provided")
        target_findings: list[str] = []
        scope_findings: list[str] = []
        risk_findings: list[str] = []
        target_change_findings: list[str] = []
        try:
            target = _bound_mapping(item.get("target"), context=f"actions[{index}]", name="target")
            _validate_captain_target(action_name, target, index=index)
        except GripPreflightError as exc:
            if not gate_native_validation:
                raise
            target = _captain_mapping_or_empty(item, "target")
            target_findings.append(str(exc))
        try:
            scope = _bound_mapping(item.get("scope"), context=f"actions[{index}]", name="scope")
            scope_findings = _captain_scope_findings(scope, index=index)
        except GripPreflightError as exc:
            if not gate_native_validation:
                raise
            scope = _captain_mapping_or_empty(item, "scope")
            scope_findings.append(str(exc))
        try:
            risk = _bound_mapping(item.get("risk"), context=f"actions[{index}]", name="risk")
        except GripPreflightError as exc:
            if not gate_native_validation:
                raise
            risk = _captain_mapping_or_empty(item, "risk")
            risk_findings.append(str(exc))
        recovery_path = risk.get("recovery_path")
        irreversibility = risk.get("irreversibility")
        if irreversibility is not None and irreversibility not in {"reversible", "irreversible"}:
            risk_findings.append(f"actions[{index}].risk.irreversibility must be reversible or irreversible")
        has_recovery_path = isinstance(recovery_path, str) and bool(recovery_path.strip())
        if irreversibility == "reversible" and not has_recovery_path:
            risk_findings.append(f"actions[{index}].risk.recovery_path is required for reversible actions")
        irreversibility_record = item.get("irreversibility_record")
        if irreversibility == "irreversible" and (not isinstance(irreversibility_record, dict) or not irreversibility_record):
            risk_findings.append(f"actions[{index}].irreversibility_record is required for irreversible actions")
        if not has_recovery_path and irreversibility != "irreversible":
            risk_findings.append(f"actions[{index}].risk requires recovery_path or irreversible risk record")
        if risk_findings and not gate_native_validation:
            raise GripPreflightError(risk_findings[0])
        target_change_required = item.get("target_change_required", False)
        if not isinstance(target_change_required, bool):
            target_change_findings.append(f"actions[{index}].target_change_required must be a boolean when provided")
            target_change_required = False
        target_change = item.get("target_change")
        if target_change is not None:
            if not isinstance(target_change, dict):
                target_change_findings.append(f"actions[{index}].target_change must be an object or null")
                target_change = None
            elif not target_change:
                target_change_findings.append(f"actions[{index}].target_change must be a non-empty object when provided")
        if target_change_required and target_change is None:
            target_change_findings.append(f"actions[{index}].target_change record is required")
        if target_change_findings and not gate_native_validation:
            raise GripPreflightError(target_change_findings[0])
        receipt_path = _relative_receipt_path(item.get("receipt_path"), context=f"actions[{index}]")
        actions.append(
            CaptainActionEnvelope(
                index=index,
                action=action_name,
                target=target,
                scope=scope,
                risk=risk,
                target_change_required=target_change_required,
                target_change=target_change,
                irreversibility_record=irreversibility_record if isinstance(irreversibility_record, dict) else None,
                receipt_path=receipt_path,
                evidence_schema=_captain_action_evidence_schema(action_name, target, risk),
                target_findings=tuple(target_findings),
                scope_findings=tuple(scope_findings),
                risk_findings=tuple(risk_findings),
                target_change_findings=tuple(target_change_findings),
                created_at=utc_now(),
            )
        )
    return _captain_serialize_actions(actions)


def _captain_gate(gate_id: str, status: str, reason: str, details: Any = None) -> dict[str, Any]:
    gate: dict[str, Any] = {"id": gate_id, "status": status, "reason": reason}
    if details is not None:
        gate["details"] = details
    return gate


def _captain_now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _parse_captain_projection_generated_at(value: Any) -> datetime | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _captain_status_projection_gate(parameters: dict[str, Any], actions: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]]:
    fresh = _mechanic_bool(parameters, "status_projection_fresh", False)
    projection = parameters.get("status_projection")
    source = parameters.get("status_projection_source")
    declared_sha = parameters.get("status_projection_sha256")
    info: dict[str, Any] = {
        "used": False,
        "fresh": fresh,
        "source": None,
        "source_allowlisted": False,
        "source_trusted": False,
        "allowlisted_sources": sorted(CAPTAIN_STATUS_PROJECTION_ALLOWLISTED_SOURCES),
        "sha256": None,
        "schema_version": None,
        "generated_at": None,
        "max_age_seconds": CAPTAIN_STATUS_PROJECTION_MAX_AGE_SECONDS,
        "clock_skew_tolerance_seconds": CAPTAIN_STATUS_PROJECTION_CLOCK_SKEW_TOLERANCE_SECONDS,
        "age_seconds": None,
        "projection_source": None,
        "replay_reference": None,
        "replay_reference_kind": None,
    }
    problems: list[str] = []
    if projection is None:
        problems.append("fresh_status_projection_unavailable")
    elif not isinstance(projection, dict) or not projection:
        problems.append("status_projection_not_a_non_empty_object")
    else:
        info["used"] = True
        if not isinstance(source, str) or not source.strip():
            problems.append("status_projection_source_missing")
        else:
            source_name = source.strip()
            info["source"] = source_name
            if source_name not in CAPTAIN_STATUS_PROJECTION_ALLOWLISTED_SOURCES:
                problems.append("status_projection_source_untrusted")
            else:
                info["source_allowlisted"] = True
                info["source_trusted"] = True
        schema_version = projection.get("schema_version")
        info["schema_version"] = schema_version
        if schema_version != CAPTAIN_STATUS_PROJECTION_SCHEMA_VERSION:
            problems.append("status_projection_schema_version_invalid")
        projection_source = projection.get("source")
        if not isinstance(projection_source, str) or not projection_source.strip():
            problems.append("status_projection_source_missing_in_projection")
        else:
            projection_source_name = projection_source.strip()
            info["projection_source"] = projection_source_name
            if info["source"] is not None and projection_source_name != info["source"]:
                problems.append("status_projection_source_mismatch")
        healthy = projection.get("healthy")
        if "healthy" not in projection:
            problems.append("status_projection_healthy_missing")
        elif not isinstance(healthy, bool):
            problems.append("status_projection_healthy_invalid")
        elif healthy is not True:
            problems.append("status_projection_unhealthy")
        generated_at = projection.get("generated_at")
        parsed_generated_at = _parse_captain_projection_generated_at(generated_at)
        if parsed_generated_at is None:
            problems.append("status_projection_generated_at_invalid")
        else:
            info["generated_at"] = parsed_generated_at.isoformat().replace("+00:00", "Z")
            age_seconds = (_captain_now_utc() - parsed_generated_at).total_seconds()
            info["age_seconds"] = int(age_seconds)
            if age_seconds < -CAPTAIN_STATUS_PROJECTION_CLOCK_SKEW_TOLERANCE_SECONDS:
                problems.append("status_projection_generated_at_in_future")
            elif age_seconds > CAPTAIN_STATUS_PROJECTION_MAX_AGE_SECONDS:
                problems.append("status_projection_stale_by_generated_at")
        replay_reference_kind = None
        replay_reference = None
        for key in ("receipt_ref", "run_id", "nonce"):
            value = projection.get(key)
            if isinstance(value, str) and value.strip():
                replay_reference_kind = key
                replay_reference = value.strip()
                break
        if replay_reference is None:
            problems.append("status_projection_replay_reference_missing")
        else:
            info["replay_reference"] = replay_reference
            info["replay_reference_kind"] = replay_reference_kind
        if declared_sha is None:
            problems.append("status_projection_sha256_missing")
        elif not _is_sha256_hex(declared_sha):
            problems.append("status_projection_sha256_invalid")
        elif declared_sha != sha256_json(projection):
            problems.append("status_projection_sha256_mismatch")
        else:
            info["sha256"] = declared_sha
        problems.extend(_captain_evidence_digest_binding_errors(projection, evidence_name="status_projection", actions=actions))
        if not fresh:
            problems.append("fresh_status_projection_unavailable")
    if problems:
        return (
            _captain_gate(
                "status-projection-fresh",
                "blocked",
                "status projection is missing, stale, unhealthy, not from an allowlisted source label, missing replay reference metadata or not hash-bound; projection is required evidence",
                problems,
            ),
            info,
        )
    return (
        _captain_gate(
            "status-projection-fresh",
            "pass",
            "fresh status projection with allowlisted source label, schema, replay reference metadata and matching sha256; evidence only, not runtime truth",
        ),
        info,
    )


def _captain_evidence_digest_binding_errors(
    evidence: dict[str, Any],
    *,
    evidence_name: str,
    actions: list[dict[str, Any]],
) -> list[str]:
    errors: list[str] = []
    expected_actions_sha256 = _captain_actions_sha256(actions)
    valid_action_sha256s = {str(action["action_sha256"]) for action in actions}
    valid_target_sha256s = {str(action["target_sha256"]) for action in actions}
    declared_actions = evidence.get("actions_sha256")
    if declared_actions is not None:
        if not _is_sha256_hex(declared_actions):
            errors.append(f"{evidence_name}.actions_sha256 must be a SHA-256 hex digest")
        elif declared_actions != expected_actions_sha256:
            errors.append(f"{evidence_name}.actions_sha256 mismatch")
    declared_action = evidence.get("action_sha256")
    if declared_action is not None:
        if not _is_sha256_hex(declared_action):
            errors.append(f"{evidence_name}.action_sha256 must be a SHA-256 hex digest")
        elif declared_action not in valid_action_sha256s:
            errors.append(f"{evidence_name}.action_sha256 mismatch")
    declared_target = evidence.get("target_sha256")
    if declared_target is not None:
        if not _is_sha256_hex(declared_target):
            errors.append(f"{evidence_name}.target_sha256 must be a SHA-256 hex digest")
        elif declared_target not in valid_target_sha256s:
            errors.append(f"{evidence_name}.target_sha256 mismatch")
    return errors


def _captain_evidence_digest_gate(parameters: dict[str, Any], actions: list[dict[str, Any]]) -> dict[str, Any]:
    problems: list[str] = []
    projection = parameters.get("status_projection")
    if isinstance(projection, dict):
        problems.extend(_captain_evidence_digest_binding_errors(projection, evidence_name="status_projection", actions=actions))
    for name in (
        "execution_authority",
        "review_evidence",
        "codex_review_evidence",
        "codex_review_exception",
        "ci_evidence",
        "human_authorization",
    ):
        evidence = parameters.get(name)
        if isinstance(evidence, dict):
            problems.extend(_captain_evidence_digest_binding_errors(evidence, evidence_name=name, actions=actions))
    if problems:
        return _captain_gate(
            "evidence-digest-bound",
            "blocked",
            "Captain evidence digest binding does not match the requested action envelope",
            problems,
        )
    bound_sources = []
    for name in (
        "status_projection",
        "execution_authority",
        "review_evidence",
        "codex_review_evidence",
        "codex_review_exception",
        "ci_evidence",
        "human_authorization",
    ):
        evidence = parameters.get(name)
        if isinstance(evidence, dict) and any(key in evidence for key in ("actions_sha256", "action_sha256", "target_sha256")):
            bound_sources.append(name)
    return _captain_gate(
        "evidence-digest-bound",
        "pass",
        "Captain evidence action/target digest bindings are absent or match the requested envelope",
        {
            "actions_sha256": _captain_actions_sha256(actions),
            "bound_sources": sorted(bound_sources),
            "target_sha256s": [action["target_sha256"] for action in actions],
        },
    )

def _captain_evidence_object(parameters: dict[str, Any], name: str) -> dict[str, Any] | None:
    value = parameters.get(name)
    if isinstance(value, dict) and value:
        return value
    return None


def _captain_execution_authority_gate(parameters: dict[str, Any], actions: list[dict[str, Any]]) -> dict[str, Any]:
    if _captain_trusted_owner_autonomy_ready(parameters, actions):
        return _captain_gate(
            "execution-authority-present",
            "pass",
            "trusted-owner autonomy supplies execution authority for reversible target-bound actions",
        )
    evidence = _captain_evidence_object(parameters, "execution_authority")
    if evidence is None:
        return _captain_gate(
            "execution-authority-present",
            "blocked",
            "execution_authority evidence object is missing; allow_execution alone never grants execution authority",
            ["execution_authority_missing"],
        )
    problems = []
    if not isinstance(evidence.get("granted_by"), str) or not evidence["granted_by"].strip():
        problems.append("execution_authority.granted_by must be a non-empty string")
    if not isinstance(evidence.get("reference"), str) or not evidence["reference"].strip():
        problems.append("execution_authority.reference must be a non-empty string")
    problems.extend(_captain_evidence_digest_binding_errors(evidence, evidence_name="execution_authority", actions=actions))
    if problems:
        return _captain_gate("execution-authority-present", "blocked", "execution_authority evidence is incomplete or digest-bound to another action", problems)
    return _captain_gate(
        "execution-authority-present",
        "pass",
        "execution authority evidence recorded as one execution prerequisite; it never grants execution by itself",
    )


def _captain_review_evidence_gate(parameters: dict[str, Any], actions: list[dict[str, Any]]) -> dict[str, Any]:
    evidence = parameters.get("review_evidence")
    expected_head = parameters.get("expected_head")
    if not _is_hex_sha(expected_head, lengths=(40,)):
        return _captain_gate(
            "review-evidence-present",
            "blocked",
            "expected_head must be present as a 40 character hex SHA for Captain evidence binding",
            ["expected_head_missing_or_invalid"],
        )
    if evidence is None:
        return _captain_gate(
            "review-evidence-present",
            "blocked",
            "review_evidence is missing",
            ["review_evidence_missing"],
        )
    expected_diff = parameters.get("diff_sha256")
    expected_base_sha = parameters.get("expected_base_sha")
    pr_merge_targets = [
        action.get("target")
        for action in actions
        if action.get("action") == "pr-merge" and isinstance(action.get("target"), dict)
    ]
    if not pr_merge_targets:
        return _captain_gate(
            "review-evidence-present",
            "pass",
            "self-review audit is not applicable because no pr-merge action is requested",
        )
    if len(pr_merge_targets) != 1:
        return _captain_gate(
            "review-evidence-present",
            "blocked",
            "one self-review audit can bind exactly one pr-merge action",
            ["pr_merge_review_target_count_invalid"],
        )
    if not _is_hex_sha(expected_base_sha, lengths=(40,)):
        return _captain_gate(
            "review-evidence-present",
            "blocked",
            "expected_base_sha must be present as a 40 character hex SHA for PR merge review binding",
            ["expected_base_sha_missing_or_invalid"],
        )
    pr_target = pr_merge_targets[0]
    expected_repo = pr_target.get("repo")
    expected_pr = pr_target.get("pr")
    errors = _self_review_audit_errors(
        evidence,
        expected_head=expected_head if isinstance(expected_head, str) else None,
        expected_diff_sha256=expected_diff if isinstance(expected_diff, str) else None,
        expected_base_sha=expected_base_sha if isinstance(expected_base_sha, str) else None,
        expected_repo=expected_repo if isinstance(expected_repo, str) else None,
        expected_pr=expected_pr if isinstance(expected_pr, int) and not isinstance(expected_pr, bool) else None,
    )
    errors.extend(_captain_evidence_digest_binding_errors(evidence, evidence_name="review_evidence", actions=actions))
    if errors:
        return _captain_gate("review-evidence-present", "blocked", "self-review audit is invalid or digest-bound to another action", errors)
    return _captain_gate(
        "review-evidence-present",
        "pass",
        "diff-bound self-review audit records sufficient review depth and terminal triage; it is not posted to the PR",
    )


def _captain_independent_review_gate(
    parameters: dict[str, Any], actions: list[dict[str, Any]]
) -> dict[str, Any]:
    # A trusted-owner deployment cannot inherit an independent R3 from a
    # GitHub merge that never passed the bound reviewer-authority contract.
    deployments = [
        action for action in actions if action.get("action") == "runtime-deploy"
    ]
    if deployments:
        if len(deployments) != 1 or len(actions) != 1:
            return _captain_gate(
                "independent-review-policy",
                "blocked",
                "one runtime release admission can bind exactly one action",
                ["runtime_deploy_admission_target_count_invalid"],
            )
        try:
            import grabowski_self_deploy as release_deploy

            expected_head = parameters.get("expected_head")
            # Never infer R3 from an absent Git object. This preview is a
            # policy check, not scheduling or effect-time authorization.
            release = release_deploy._require_release_source_admission(
                expected_head,
                release_review_pr=parameters.get("release_review_pr"),
                captain_preview=True,
            )
        except Exception as exc:
            # Unexpected dependency or Git errors must also fail closed.
            return _captain_gate(
                "independent-review-policy",
                "blocked",
                "runtime release review admission was not proven",
                [f"release_admission_blocked:{type(exc).__name__}: {str(exc)[:256]}"],
            )
        status = release.get("status") if isinstance(release, dict) else None
        if status == "authenticated-post-merge-r3-ci":
            review_pr = parameters.get("release_review_pr")
            valid_release = (
                isinstance(expected_head, str)
                and _is_hex_sha(expected_head, lengths=(40,))
                and isinstance(release, dict)
                and release.get("target_head") == expected_head
                and _is_hex_sha(release.get("serving_head"), lengths=(40,))
                and release.get("serving_head") != expected_head
                and isinstance(release.get("serving_release_id"), str)
                and bool(release["serving_release_id"])
                and release.get("critical_release_source") is True
                and release_deploy._critical_release_review_origin_valid(release, expected_head)
                and _is_hex_sha(
                    release.get("release_review_identity_sha256"), lengths=(64,)
                )
                and type(review_pr) is int
                and review_pr > 0
                and isinstance(release.get("review"), dict)
                and release["review"].get("review_pr") == review_pr
            )
            if not valid_release:
                return _captain_gate(
                    "independent-review-policy",
                    "blocked",
                    "authenticated runtime release review identity is incomplete or unbound",
                    ["runtime_deploy_release_admission_result_invalid"],
                )
            return _captain_gate(
                "independent-review-policy",
                "pass",
                "post-merge whole-release R3 and target CI provenance authenticated; "
                "Captain authorization still separately required",
                {
                    "required": True,
                    "release_source_status": status,
                    "release_review_identity_sha256": release[
                        "release_review_identity_sha256"
                    ],
                },
            )
        bound_target = (
            isinstance(expected_head, str)
            and _is_hex_sha(expected_head, lengths=(40,))
            and isinstance(release, dict)
            and release.get("target_repo_head") == expected_head
            and release.get("critical_release_source") is False
            and release.get("independent_review_required") is False
        )
        bound_serving = (
            bound_target
            and _is_hex_sha(release.get("serving_repo_head"), lengths=(40,))
        )
        valid_status = (
            (
                status == "already-serving-exact-source"
                and bound_serving
                and release.get("serving_repo_head") == expected_head
            )
            or (
                status == "non-runtime-documentation"
                and bound_serving
                and release.get("serving_repo_head") != expected_head
                and type(release.get("changed_path_count")) is int
                and 0 <= release["changed_path_count"] <= 8192
            )
        )
        if not valid_status:
            return _captain_gate(
                "independent-review-policy",
                "blocked",
                "runtime release source admission result is incomplete or unbound",
                ["runtime_deploy_release_admission_result_invalid"],
            )
        return _captain_gate(
            "independent-review-policy",
            "pass",
            "unchanged or documentation-only runtime source; R3 not implied",
            {"required": False, "release_source_status": status},
        )
    targets = [
        action.get("target")
        for action in actions
        if action.get("action") == "pr-merge"
        and isinstance(action.get("target"), dict)
    ]
    if not targets:
        return _captain_gate(
            "independent-review-policy",
            "pass",
            "independent review is not applicable because no pr-merge action is requested",
            {"required": False},
        )
    if len(targets) != 1:
        return _captain_gate(
            "independent-review-policy",
            "blocked",
            "one independent-review reconciliation can bind exactly one pr-merge action",
            ["pr_merge_independent_review_target_count_invalid"],
        )
    requirement = grabowski_merge_guard.independent_review_requirement(parameters)
    errors = list(requirement["errors"])
    target = targets[0]
    repo = target.get("repo")
    pr = target.get("pr")
    head = parameters.get("expected_head")
    base = parameters.get("expected_base_sha")
    diff = parameters.get("diff_sha256")
    if not isinstance(repo, str) or not repo.strip():
        errors.append("independent_review_repo_invalid")
    if isinstance(pr, bool) or not isinstance(pr, int) or pr <= 0:
        errors.append("independent_review_pr_invalid")
    if not _is_hex_sha(head, lengths=(40,)):
        errors.append("independent_review_head_invalid")
    if not _is_hex_sha(base, lengths=(40,)):
        errors.append("independent_review_base_invalid")
    if not _is_sha256_hex(diff):
        errors.append("independent_review_diff_invalid")
    reconciliation: dict[str, Any] | None = None
    if not errors:
        try:
            reconciliation = grabowski_merge_guard.decision_reviews.reconcile_for_captain(
                repo=repo,
                pr=pr,
                head_sha=head,
                base_sha=base,
                diff_sha256=diff,
                defer_diff_identity=True,
            )
        except Exception as exc:
            errors.append(
                f"independent_review_reconciliation_unavailable:{type(exc).__name__}"
            )
    pass_count = 0
    reconciliation_status = None
    reconciliation_attempt_count = 0
    reconciliation_slot_count = 0
    independent_summary = {
        "admissible_slots": [],
        "admissible_slot_count": 0,
        "ignored_pass_slots": [],
        "unverified_pass_slots": [],
        "pass_count": 0,
        "total_pass_count": 0,
        "errors": [],
    }
    if isinstance(reconciliation, dict):
        reconciliation_status = reconciliation.get("status")
        reconciliation_attempt_count = int(reconciliation.get("attempt_count", 0))
        reconciliation_slot_count = int(reconciliation.get("slot_count", 0))
        independent_summary = (
            grabowski_merge_guard.independent_review_reconciliation_summary(
                reconciliation
            )
        )
        pass_count = int(independent_summary["pass_count"])
        errors.extend(independent_summary["errors"])
        optional_review = grabowski_merge_guard.decision_review_blocking_errors(
            reconciliation, independent_required=requirement["required"],
        )
        errors.extend(optional_review["errors"])
        if reconciliation_status not in {"settled", "not_applicable", "blocked"}:
            errors.append("independent_review_reconciliation_status_invalid")
    if requirement["required"] and (
        reconciliation_status != "settled" or pass_count < 1
    ):
        errors.append("independent_review_pass_missing")
    errors = sorted(set(errors))
    details = {
        **requirement,
        **{
            key: value
            for key, value in independent_summary.items()
            if key != "errors"
        },
        "reconciliation_status": reconciliation_status,
        "attempt_count": reconciliation_attempt_count,
        "slot_count": reconciliation_slot_count,
        "deferred_diff_identity_count": (
            int(reconciliation.get("deferred_diff_identity_count", 0))
            if isinstance(reconciliation, dict)
            else 0
        ),
        "diff_identity_stage": (
            "deferred-to-atomic-merge-guard"
            if isinstance(reconciliation, dict)
            and int(reconciliation.get("deferred_diff_identity_count", 0)) > 0
            else "exact-request-digest"
        ),
        "settlement_stage": "captain-preflight-and-atomic-merge-guard",
        "optional_review_unavailability": (
            optional_review["ignored_unavailable"]
            if isinstance(reconciliation, dict) else []
        ),
        "errors": errors,
    }
    if errors:
        return _captain_gate(
            "independent-review-policy",
            "blocked",
            "independent review is missing, rejected, stale, unresolved or unavailable for the exact revision",
            errors,
        )
    return _captain_gate(
        "independent-review-policy",
        "pass",
        (
            "provider-neutral independent review role evidence is settled for the exact PR/head/base; "
            "diff-identity aliases are authoritative only after live atomic-guard revalidation"
            if requirement["required"]
            else "no independent-review floor applies and no blocking decision-bound review debt remains"
        ),
        details,
    )


def _captain_codex_review_gate(
    parameters: dict[str, Any], actions: list[dict[str, Any]]
) -> dict[str, Any]:
    review_evidence = parameters.get("review_evidence")
    review_tier = (
        review_evidence.get("review_tier")
        if isinstance(review_evidence, dict)
        else None
    )
    explicit_required = parameters.get("codex_review_required")
    if explicit_required is not None and not isinstance(explicit_required, bool):
        return _captain_gate(
            "codex-review-settled",
            "blocked",
            "codex_review_required must be a bool when provided",
            ["codex_review_required_invalid"],
        )
    policy_required = (
        isinstance(review_evidence, dict)
        and review_evidence.get("external_review_required") is True
    )
    required = policy_required or explicit_required is True
    targets = [
        action.get("target")
        for action in actions
        if action.get("action") == "pr-merge"
        and isinstance(action.get("target"), dict)
    ]
    if not targets:
        return _captain_gate(
            "codex-review-settled",
            "pass",
            "Codex review settlement is not applicable because no pr-merge action is requested",
        )
    if len(targets) != 1:
        return _captain_gate(
            "codex-review-settled",
            "blocked",
            "one Codex review settlement can bind exactly one pr-merge action",
            ["pr_merge_codex_review_target_count_invalid"],
        )
    evidence = parameters.get("codex_review_evidence")
    exception = parameters.get("codex_review_exception")
    if evidence is not None and exception is not None:
        return _captain_gate(
            "codex-review-settled",
            "blocked",
            "Codex review evidence and exception are mutually exclusive",
            ["codex_review_evidence_exception_ambiguous"],
        )
    if not required and exception is None:
        diagnostic_present = evidence is not None
        return _captain_gate(
            "codex-review-settled",
            "pass",
            "Codex review is optional; any supplied Codex evidence remains advisory and grants no merge authority",
            {
                "review_tier": review_tier,
                "external_review_required": policy_required,
                "explicitly_required": explicit_required is True,
                "required": False,
                "diagnostic_evidence_present": diagnostic_present,
                "diagnostic_evidence_ignored_for_authority": diagnostic_present,
            },
        )
    target = targets[0]
    expected_repo = target.get("repo")
    expected_pr = target.get("pr")
    expected_head = parameters.get("expected_head")
    expected_base_sha = parameters.get("expected_base_sha")
    expected_diff = parameters.get("diff_sha256")
    if exception is not None:
        errors = _codex_review_exception_errors(
            exception,
            expected_head=expected_head if isinstance(expected_head, str) else None,
            expected_base_sha=(
                expected_base_sha if isinstance(expected_base_sha, str) else None
            ),
            expected_diff_sha256=expected_diff if isinstance(expected_diff, str) else None,
            expected_repo=expected_repo if isinstance(expected_repo, str) else None,
            expected_pr=(
                expected_pr
                if isinstance(expected_pr, int) and not isinstance(expected_pr, bool)
                else None
            ),
        )
        errors.extend(
            _captain_evidence_digest_binding_errors(
                exception,
                evidence_name="codex_review_exception",
                actions=actions,
            )
        )
        if errors:
            return _captain_gate(
                "codex-review-settled",
                "blocked",
                "Codex review exception is invalid or bound to another action",
                errors,
            )
        return _captain_gate(
            "codex-review-settled",
            "pass",
            "explicit short-lived Codex review exception recorded",
            {
                "required": required,
                "review_tier": review_tier,
                "approved_by": exception.get("approved_by"),
                "expires_at": exception.get("expires_at"),
            },
        )
    if evidence is None:
        return _captain_gate(
            "codex-review-settled",
            "blocked",
            "current-head Codex review settlement evidence is required but missing",
            ["codex_review_evidence_missing"],
        )
    errors = _codex_review_evidence_errors(
        evidence,
        expected_head=expected_head if isinstance(expected_head, str) else None,
        expected_diff_sha256=expected_diff if isinstance(expected_diff, str) else None,
        expected_base_sha=(
            expected_base_sha if isinstance(expected_base_sha, str) else None
        ),
        expected_repo=expected_repo if isinstance(expected_repo, str) else None,
        expected_pr=(
            expected_pr
            if isinstance(expected_pr, int) and not isinstance(expected_pr, bool)
            else None
        ),
    )
    errors.extend(
        _captain_evidence_digest_binding_errors(
            evidence,
            evidence_name="codex_review_evidence",
            actions=actions,
        )
    )
    if errors:
        return _captain_gate(
            "codex-review-settled",
            "blocked",
            "current-head Codex review settlement evidence is invalid or stale",
            errors,
        )
    return _captain_gate(
        "codex-review-settled",
        "pass",
        "current-head Codex completion and terminal inline-thread triage are diff-bound",
        {
            "required": required,
            "review_tier": review_tier,
            "completion_mode": evidence.get("completion", {}).get("mode"),
            "finding_count": evidence.get("finding_count"),
        },
    )


def _captain_diff_bound_gate(parameters: dict[str, Any]) -> dict[str, Any]:
    diff_sha = parameters.get("diff_sha256")
    if not _is_sha256_hex(diff_sha):
        return _captain_gate(
            "diff-bound",
            "blocked",
            "diff_sha256 must be a valid SHA-256 hex digest binding the reviewed diff",
            ["diff_binding_missing_or_invalid"],
        )
    evidence = parameters.get("review_evidence")
    if isinstance(evidence, dict) and _is_sha256_hex(evidence.get("diff_sha256")) and evidence["diff_sha256"] != diff_sha:
        return _captain_gate("diff-bound", "blocked", "diff_sha256 does not match review_evidence.diff_sha256", ["diff_sha256_mismatch"])
    return _captain_gate("diff-bound", "pass", "decision is bound to one reviewed diff hash")


def _captain_ci_gate(parameters: dict[str, Any], actions: list[dict[str, Any]]) -> dict[str, Any]:
    evidence = _captain_evidence_object(parameters, "ci_evidence")
    if evidence is None:
        return _captain_gate("ci-green", "blocked", "ci_evidence is missing", ["ci_evidence_missing"])
    problems = []
    if evidence.get("state") != "passed":
        problems.append("ci_evidence.state must be passed")
    if not _is_hex_sha(evidence.get("head_sha"), lengths=(40,)):
        problems.append("ci_evidence.head_sha must be a 40 character hex SHA")
    if not isinstance(evidence.get("source"), str) or not evidence["source"].strip():
        problems.append("ci_evidence.source must be a non-empty string")
    review = parameters.get("review_evidence")
    expected_head = parameters.get("expected_head")
    if _is_hex_sha(expected_head, lengths=(40,)) and evidence.get("head_sha") != expected_head:
        problems.append("ci_evidence.head_sha does not match expected_head")
    if (
        not problems
        and isinstance(review, dict)
        and _is_hex_sha(review.get("head_sha"), lengths=(40,))
        and review["head_sha"] != evidence.get("head_sha")
    ):
        problems.append("ci_evidence.head_sha does not match review_evidence.head_sha")
    problems.extend(_captain_evidence_digest_binding_errors(evidence, evidence_name="ci_evidence", actions=actions))
    if problems:
        return _captain_gate("ci-green", "blocked", "CI evidence is missing or not green for the bound head", problems)
    return _captain_gate("ci-green", "pass", "CI is green for the bound head; CI proves those jobs only, not production safety")


def _captain_trusted_owner_autonomy_ready(parameters: dict[str, Any], actions: list[dict[str, Any]]) -> bool:
    return (
        parameters.get("trusted_owner_mode") is True
        and parameters.get("autonomy_policy") == CAPTAIN_TRUSTED_OWNER_AUTONOMY_POLICY
        and bool(actions)
        and all(action.get("irreversibility") == "reversible" for action in actions)
        and all(action.get("action") in CAPTAIN_EXECUTABLE_ACTIONS for action in actions)
    )


def _captain_autonomy_policy_gate(parameters: dict[str, Any], actions: list[dict[str, Any]]) -> dict[str, Any]:
    trusted_owner_mode = _mechanic_bool(parameters, "trusted_owner_mode", False)
    autonomy_policy = parameters.get("autonomy_policy")
    if autonomy_policy is not None and autonomy_policy != CAPTAIN_TRUSTED_OWNER_AUTONOMY_POLICY:
        return _captain_gate(
            "autonomy-policy",
            "blocked",
            "autonomy_policy is not an accepted trusted-owner policy",
            ["autonomy_policy_invalid"],
        )
    if not trusted_owner_mode:
        return _captain_gate(
            "autonomy-policy",
            "pass",
            "manual evidence mode; trusted-owner autonomy is not requested",
        )
    if autonomy_policy != CAPTAIN_TRUSTED_OWNER_AUTONOMY_POLICY:
        return _captain_gate(
            "autonomy-policy",
            "blocked",
            "trusted_owner_mode requires the explicit autonomy policy",
            ["trusted_owner_autonomy_policy_missing"],
        )
    unsupported = [str(action.get("action")) for action in actions if action.get("action") not in CAPTAIN_EXECUTABLE_ACTIONS]
    if unsupported:
        return _captain_gate(
            "autonomy-policy",
            "blocked",
            "trusted-owner autonomy requires an implemented Captain executor",
            [f"captain_executor_unavailable:{name}" for name in unsupported],
        )
    irreversible = [str(action.get("action")) for action in actions if action.get("irreversibility") == "irreversible"]
    if irreversible:
        return _captain_gate(
            "autonomy-policy",
            "blocked",
            "trusted-owner autonomy does not cover irreversible Captain actions",
            ["irreversible_action_requires_human_authorization"],
        )
    ambiguous = [
        str(action.get("action"))
        for action in actions
        if action.get("irreversibility") not in {"reversible", "irreversible"}
    ]
    if ambiguous:
        return _captain_gate(
            "autonomy-policy",
            "blocked",
            "trusted-owner autonomy requires explicit reversible irreversibility records",
            ["ambiguous_reversibility_requires_human_authorization"],
        )
    return _captain_gate(
        "autonomy-policy",
        "pass",
        "trusted-owner autonomy accepted for reversible, target-bound Captain actions",
        {"policy": CAPTAIN_TRUSTED_OWNER_AUTONOMY_POLICY},
    )


def _captain_human_authorization_gate(parameters: dict[str, Any], actions: list[dict[str, Any]]) -> dict[str, Any]:
    if _captain_trusted_owner_autonomy_ready(parameters, actions):
        return _captain_gate(
            "human-authorization-present",
            "pass",
            "trusted-owner autonomy supplies execution authority without a per-action human approval ritual",
        )
    evidence = _captain_evidence_object(parameters, "human_authorization")
    if evidence is None:
        return _captain_gate(
            "human-authorization-present",
            "blocked",
            "human_authorization evidence is missing",
            ["human_authorization_missing"],
        )
    problems = []
    if not isinstance(evidence.get("authorized_by"), str) or not evidence["authorized_by"].strip():
        problems.append("human_authorization.authorized_by must be a non-empty string")
    if not any(isinstance(evidence.get(key), str) and evidence[key].strip() for key in ("statement", "reference")):
        problems.append("human_authorization requires statement or reference")
    problems.extend(_captain_evidence_digest_binding_errors(evidence, evidence_name="human_authorization", actions=actions))
    if problems:
        return _captain_gate("human-authorization-present", "blocked", "human_authorization evidence is incomplete or digest-bound to another action", problems)
    return _captain_gate(
        "human-authorization-present",
        "pass",
        "human authorization is recorded as evidence; it is not an automatic execution release",
    )


def _captain_action_record(
    action: dict[str, Any],
    *,
    gate_decision: str,
    projection_info: dict[str, Any],
    status: str = "blocked",
    decision: str = "blocked",
    execution: str = "not-performed",
    execution_result: dict[str, Any] | None = None,
    execution_intent_sha256: str | None = None,
    does_not_establish: tuple[str, ...] = CAPTAIN_DOES_NOT_ESTABLISH,
) -> dict[str, Any]:
    captain_receipt = {
        "schema_version": 1,
        "role": "captain",
        "action": action["action"],
        "high_impact": True,
        "target": action["target"],
        "target_sha256": action["target_sha256"],
        "action_sha256": action["action_sha256"],
        "actions_sha256": action["actions_sha256"],
        "scope": action["scope"],
        "risk": action["risk"],
        "recovery_path": action["recovery_path"],
        "irreversibility": action["irreversibility"],
        "irreversibility_record": action["irreversibility_record"],
        "target_change_required": action["target_change_required"],
        "target_change": action["target_change"],
        "evidence_schema": action["evidence_schema"],
        "status_projection_sha256": projection_info.get("sha256"),
        "status": status,
        "decision": decision,
        "gate_decision": gate_decision,
        "execution": execution,
        "receipt_path": action["receipt_path"],
        "does_not_establish": list(does_not_establish),
    }
    if execution_result is not None:
        for key in (
            "configured_automatic_platform_effects",
            "automatic_platform_effects",
            "effect_scope_decision",
            "external_merge_reconciliation",
        ):
            if key in execution_result:
                captain_receipt[key] = execution_result[key]
        captain_receipt["execution_result_sha256"] = sha256_json(execution_result)
    if execution_intent_sha256 is not None:
        captain_receipt["execution_intent_sha256"] = execution_intent_sha256
    captain_receipt["receipt_sha256"] = _mechanic_record_sha256(captain_receipt)
    record = {**action, "captain_receipt": captain_receipt, "receipt_sha256": captain_receipt["receipt_sha256"], "execution": execution}
    if execution_result is not None:
        record["execution_result"] = execution_result
    return record


def _captain_authority_gates(
    parameters: dict[str, Any],
    actions: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    action_names = ", ".join(action["action"] for action in actions)
    target_findings = [finding for action in actions for finding in action.get("target_findings", [])]
    scope_findings = [finding for action in actions for finding in action.get("scope_findings", [])]
    risk_findings = [finding for action in actions for finding in action.get("risk_findings", [])]
    target_change_findings = [finding for action in actions for finding in action.get("target_change_findings", [])]
    projection_gate, projection_info = _captain_status_projection_gate(parameters, actions)
    gates = [
        _captain_gate("high-impact-marked", "pass", f"all requested actions are marked high-impact: {action_names}"),
        (
            _captain_gate("target-bound", "blocked", "target must be a concrete, action-specific record", target_findings)
            if target_findings
            else _captain_gate("target-bound", "pass", "every action carries a concrete, action-specific target")
        ),
        (
            _captain_gate("scope-bound", "blocked", "scope must declare visible effect boundaries", scope_findings)
            if scope_findings
            else _captain_gate("scope-bound", "pass", "every action declares a visible scope with effect boundaries")
        ),
        (
            _captain_gate("target-change-record", "blocked", "target change records must be explicit objects or null", target_change_findings)
            if target_change_findings
            else _captain_gate("target-change-record", "pass", "target changes are explicit records or null")
        ),
        (
            _captain_gate("recovery-or-irreversibility", "blocked", "risk records must include recovery or irreversibility evidence", risk_findings)
            if risk_findings
            else _captain_gate("recovery-or-irreversibility", "pass", "risk records include recovery or irreversibility; a precondition, not proof of safe execution")
        ),
        projection_gate,
        _captain_evidence_digest_gate(parameters, actions),
        _captain_execution_authority_gate(parameters, actions),
        _captain_review_evidence_gate(parameters, actions),
        _captain_independent_review_gate(parameters, actions),
        _captain_codex_review_gate(parameters, actions),
        _captain_diff_bound_gate(parameters),
        _captain_ci_gate(parameters, actions),
        _captain_autonomy_policy_gate(parameters, actions),
        _captain_human_authorization_gate(parameters, actions),
    ]
    return gates, projection_info


@dataclass(frozen=True)
class CaptainErrorRecord:
    code: str
    message: str
    phase: str
    severity: str = "error"
    context: dict[str, Any] | None = None

    def to_json(self) -> dict[str, Any]:
        record: dict[str, Any] = {
            "code": self.code,
            "message": self.message,
            "phase": self.phase,
            "severity": self.severity,
        }
        if self.context:
            record["context"] = self.context
        return record


def _captain_error_code(message: str) -> str:
    candidate = message.strip().split(";", 1)[0].split(":", 1)[0].strip()
    normalized = re.sub(r"[^a-z0-9_]+", "_", candidate.lower()).strip("_")
    return normalized or "captain_error"


def _captain_error_records(
    reasons: list[str],
    *,
    phase: str,
    severity: str = "error",
    context: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    return [
        CaptainErrorRecord(
            code=_captain_error_code(str(reason)),
            message=str(reason),
            phase=phase,
            severity=severity,
            context=context,
        ).to_json()
        for reason in reasons
    ]


def _captain_blocked_errors(gates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for gate in gates:
        if gate["status"] == "pass":
            continue
        details = gate.get("details")
        reasons = [str(entry) for entry in details] if isinstance(details, list) and details else [f"{gate['id']}: {gate['reason']}"]
        records.extend(_captain_error_records(reasons, phase="gate", context={"gate_id": str(gate["id"])}))
    return records


def _captain_blocked_reasons(gates: list[dict[str, Any]]) -> list[str]:
    return [record["message"] for record in _captain_blocked_errors(gates)]


def _captain_intent_canonical_hex_status(value: Any, *, length: int) -> str:
    if not isinstance(value, str) or len(value) != length:
        return "invalid"
    lowered = value.lower()
    if any(char not in "0123456789abcdef" for char in lowered):
        return "invalid"
    if value != lowered:
        return "not_canonical"
    return "ok"


def _captain_execution_intent_expected_base(action: dict[str, Any]) -> str | None:
    target = action.get("target")
    if not isinstance(target, dict):
        return None
    if action.get("action") == "pr-merge":
        base = target.get("base")
    elif action.get("action") == "runtime-deploy":
        base = next(
            (
                target.get(key)
                for key in ("environment", "runtime_target")
                if isinstance(target.get(key), str) and target.get(key).strip()
            ),
            None,
        )
    else:
        base = None
    if isinstance(base, str) and base.strip():
        return base
    return None


def _captain_execution_intent_authorization_sha256(parameters: dict[str, Any]) -> str:
    """Bind the complete authorization mode without exposing raw evidence."""
    return sha256_json(
        {
            "execution_authority": parameters.get("execution_authority"),
            "human_authorization": parameters.get("human_authorization"),
            "trusted_owner_mode": parameters.get("trusted_owner_mode") is True,
            "autonomy_policy": parameters.get("autonomy_policy"),
        }
    )


def _captain_execution_intent_expected_evidence(
    parameters: dict[str, Any],
    actions: list[dict[str, Any]],
) -> dict[str, str | None]:
    projection = parameters.get("status_projection")
    review = parameters.get("review_evidence")
    codex_review = parameters.get("codex_review_evidence")
    codex_exception = parameters.get("codex_review_exception")
    ci = parameters.get("ci_evidence")
    diff = parameters.get("diff_sha256")
    legacy_merge_delivery = parameters.get("merge_delivery_receipt_sha256")
    return {
        "actions_sha256": _captain_actions_sha256(actions),
        "status_projection_sha256": sha256_json(projection) if isinstance(projection, dict) and projection else None,
        "diff_sha256": diff if _is_sha256_hex(diff) else None,
        "review_evidence_sha256": sha256_json(review) if isinstance(review, dict) and review else None,
        "codex_review_evidence_sha256": (
            sha256_json(codex_review)
            if isinstance(codex_review, dict) and codex_review
            else sha256_json(None)
        ),
        "codex_review_exception_sha256": (
            sha256_json(codex_exception)
            if isinstance(codex_exception, dict) and codex_exception
            else sha256_json(None)
        ),
        "ci_evidence_sha256": sha256_json(ci) if isinstance(ci, dict) and ci else None,
        "authorization_sha256": _captain_execution_intent_authorization_sha256(parameters),
        "merge_delivery_receipt_sha256": (
            legacy_merge_delivery
            if _is_sha256_hex(legacy_merge_delivery)
            else None
        ),
    }


def _captain_execution_intent_review(
    parameters: dict[str, Any],
    actions: list[dict[str, Any]],
) -> tuple[dict[str, Any], list[str]]:
    """Validate the captain-run execution_intent binding fail-closed.

    Returns a receipt-safe info record plus error codes. The info record never
    echoes raw intent, actor or context values: only fixed error codes, digests
    and fields whose values were verified equal to the bound request.
    """
    intent = parameters.get("execution_intent")
    info: dict[str, Any] = {
        "required": True,
        "present": intent is not None,
        "valid": False,
        "kind": None,
        "schema_version": None,
        "intent_sha256": sha256_json(intent) if intent is not None else None,
        "action": None,
        "target_sha256": None,
        "expected_head": None,
        "expected_base": None,
        "expected_base_sha": None,
        "evidence_sha256": {key: None for key in CAPTAIN_EXECUTION_INTENT_EVIDENCE_KEYS},
        "actor_sha256": None,
        "context_sha256": None,
        "issued_at": None,
        "age_seconds": None,
        "max_age_seconds": CAPTAIN_EXECUTION_INTENT_MAX_AGE_SECONDS,
        "clock_skew_tolerance_seconds": CAPTAIN_EXECUTION_INTENT_CLOCK_SKEW_TOLERANCE_SECONDS,
        "errors": [],
    }
    errors: list[str] = []
    if intent is None:
        errors.append("execution_intent_missing")
        info["errors"] = list(errors)
        return info, errors
    if not isinstance(intent, dict) or not intent:
        errors.append("execution_intent_malformed")
        info["errors"] = list(errors)
        return info, errors
    action_name = (
        str(actions[0].get("action"))
        if len(actions) == 1 and isinstance(actions[0], dict)
        else ""
    )
    action_fields = CAPTAIN_EXECUTION_INTENT_ACTION_FIELDS.get(action_name, ())
    required_intent_fields = (*CAPTAIN_EXECUTION_INTENT_FIELDS, *action_fields)
    allowed_intent_fields = frozenset(required_intent_fields)
    for name in required_intent_fields:
        if name not in intent:
            errors.append(f"execution_intent_field_missing:{name}")
    if any(key not in allowed_intent_fields for key in intent):
        errors.append("execution_intent_unknown_fields_present")
    schema_version = intent.get("schema_version")
    if isinstance(schema_version, bool) or schema_version != CAPTAIN_EXECUTION_INTENT_SCHEMA_VERSION:
        if "schema_version" in intent:
            errors.append("execution_intent_schema_version_invalid")
    else:
        info["schema_version"] = CAPTAIN_EXECUTION_INTENT_SCHEMA_VERSION
    if intent.get("kind") != CAPTAIN_EXECUTION_INTENT_KIND:
        if "kind" in intent:
            errors.append("execution_intent_kind_invalid")
    else:
        info["kind"] = CAPTAIN_EXECUTION_INTENT_KIND
    if "actor" in intent:
        actor = intent.get("actor")
        info["actor_sha256"] = sha256_json(actor)
        if not isinstance(actor, dict) or not actor or not isinstance(actor.get("id"), str) or not actor["id"].strip():
            errors.append("execution_intent_actor_invalid")
    if "context" in intent:
        context = intent.get("context")
        info["context_sha256"] = sha256_json(context)
        if not isinstance(context, dict) or not context:
            errors.append("execution_intent_context_invalid")
    if "issued_at" in intent:
        issued_at = intent.get("issued_at")
        parsed_issued_at = (
            _parse_captain_projection_generated_at(issued_at)
            if isinstance(issued_at, str) and issued_at.strip()
            else None
        )
        if parsed_issued_at is None:
            errors.append("execution_intent_issued_at_invalid")
        else:
            info["issued_at"] = parsed_issued_at.isoformat().replace("+00:00", "Z")
            age_seconds = (_captain_now_utc() - parsed_issued_at).total_seconds()
            info["age_seconds"] = int(age_seconds)
            if age_seconds < -CAPTAIN_EXECUTION_INTENT_CLOCK_SKEW_TOLERANCE_SECONDS:
                errors.append("execution_intent_issued_at_in_future")
            elif age_seconds > CAPTAIN_EXECUTION_INTENT_MAX_AGE_SECONDS:
                errors.append("execution_intent_issued_at_stale")
    if len(actions) != 1:
        errors.append("execution_intent_requires_exactly_one_action")
        info["errors"] = list(errors)
        return info, errors
    action = actions[0]
    if "action" in intent:
        declared_action = intent.get("action")
        if not isinstance(declared_action, str) or not declared_action.strip():
            errors.append("execution_intent_field_invalid:action")
        elif declared_action != action["action"]:
            errors.append("execution_intent_action_drift")
        else:
            info["action"] = declared_action
    if "target_sha256" in intent:
        declared_target = intent.get("target_sha256")
        target_status = _captain_intent_canonical_hex_status(declared_target, length=64)
        if target_status == "invalid":
            errors.append("execution_intent_field_invalid:target_sha256")
        elif target_status == "not_canonical":
            errors.append("execution_intent_field_not_canonical:target_sha256")
        elif declared_target != action["target_sha256"]:
            errors.append("execution_intent_target_drift")
        else:
            info["target_sha256"] = declared_target
    if "expected_head" in intent:
        declared_head = intent.get("expected_head")
        head_status = _captain_intent_canonical_hex_status(declared_head, length=40)
        expected_head = _normalize_40_sha(parameters.get("expected_head"))
        if head_status == "invalid":
            errors.append("execution_intent_field_invalid:expected_head")
        elif head_status == "not_canonical":
            errors.append("execution_intent_field_not_canonical:expected_head")
        elif expected_head is None:
            errors.append("execution_intent_head_unverifiable")
        elif declared_head != expected_head:
            errors.append("execution_intent_head_drift")
        else:
            info["expected_head"] = declared_head
    if "expected_base" in intent:
        declared_base = intent.get("expected_base")
        expected_base = _captain_execution_intent_expected_base(action)
        if not isinstance(declared_base, str) or not declared_base.strip():
            errors.append("execution_intent_field_invalid:expected_base")
        elif expected_base is None:
            errors.append("execution_intent_base_unverifiable")
        elif declared_base != expected_base:
            errors.append("execution_intent_base_drift")
        else:
            info["expected_base"] = declared_base
    if action["action"] == "pr-merge" and "expected_base_sha" in intent:
        declared_base_sha = intent.get("expected_base_sha")
        base_sha_status = _captain_intent_canonical_hex_status(
            declared_base_sha, length=40
        )
        expected_base_sha = _normalize_40_sha(parameters.get("expected_base_sha"))
        if base_sha_status == "invalid":
            errors.append("execution_intent_field_invalid:expected_base_sha")
        elif base_sha_status == "not_canonical":
            errors.append("execution_intent_field_not_canonical:expected_base_sha")
        elif expected_base_sha is None:
            errors.append("execution_intent_base_sha_unverifiable")
        elif declared_base_sha != expected_base_sha:
            errors.append("execution_intent_base_sha_drift")
        else:
            info["expected_base_sha"] = declared_base_sha
    if "evidence_sha256" in intent:
        declared_evidence = intent.get("evidence_sha256")
        if not isinstance(declared_evidence, dict) or not declared_evidence:
            errors.append("execution_intent_field_invalid:evidence_sha256")
        else:
            if any(key not in CAPTAIN_EXECUTION_INTENT_ALLOWED_EVIDENCE_KEYS for key in declared_evidence):
                errors.append("execution_intent_evidence_unknown_keys_present")
            expected_evidence = _captain_execution_intent_expected_evidence(parameters, actions)
            required_evidence_keys = tuple(
                key
                for key in CAPTAIN_EXECUTION_INTENT_EVIDENCE_KEYS
                if (
                    action_name == "pr-merge"
                    or key not in CAPTAIN_EXECUTION_INTENT_CODEX_EVIDENCE_KEYS
                )
            )
            for key in CAPTAIN_EXECUTION_INTENT_ALLOWED_EVIDENCE_KEYS:
                if key not in declared_evidence:
                    if key in required_evidence_keys:
                        errors.append(f"execution_intent_evidence_missing:{key}")
                    continue
                declared_value = declared_evidence.get(key)
                value_status = _captain_intent_canonical_hex_status(declared_value, length=64)
                if value_status == "invalid":
                    errors.append(f"execution_intent_evidence_invalid:{key}")
                    continue
                if value_status == "not_canonical":
                    errors.append(f"execution_intent_evidence_not_canonical:{key}")
                    continue
                expected_value = expected_evidence.get(key)
                if (
                    expected_value is None
                    and key in CAPTAIN_EXECUTION_INTENT_LEGACY_OPTIONAL_EVIDENCE_KEYS
                ):
                    info["evidence_sha256"][key] = declared_value
                elif expected_value is None:
                    errors.append(f"execution_intent_evidence_unverifiable:{key}")
                elif declared_value != expected_value:
                    errors.append(f"execution_intent_evidence_drift:{key}")
                else:
                    info["evidence_sha256"][key] = declared_value
    info["valid"] = not errors
    info["errors"] = list(errors)
    return info, errors


def _captain_execution_cwd(parameters: dict[str, Any]) -> Path:
    raw = parameters.get("local_repo")
    if isinstance(raw, str) and raw.strip():
        return Path(raw).expanduser().resolve()
    return Path.cwd().resolve()


def _captain_pr_view(
    repo_path: Path,
    github_runner: GithubRunner,
    *,
    repo_slug: str,
    pr_number: str,
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    view_args = [
        "pr",
        "view",
        pr_number,
        "--repo",
        repo_slug,
        "--json",
        "number,state,mergedAt,mergeCommit,headRefName,headRefOid,headRepository,isCrossRepository,baseRefName,baseRefOid,isDraft,mergeable,mergeStateStatus",
    ]
    try:
        view_result = github_runner(repo_path, view_args)
    except Exception as exc:  # pragma: no cover - defensive receipt boundary
        view_result = {"returncode": 1, "stdout": "", "stderr": f"gh pr view runner exception: {type(exc).__name__}: {exc}"}
    info = {"command": ["gh", *view_args], **_command_result_info(view_result)}
    if info["returncode"] != 0:
        raw_error = info.get("stderr") or info.get("stdout")
        info["error"] = raw_error if raw_error else "gh pr view failed"
        return None, info
    try:
        viewed = _json_stdout(view_result)
    except GripActionError as exc:
        info["error"] = str(exc)
        return None, info
    if not isinstance(viewed, dict):
        info["error"] = "unexpected PR view output"
        return None, info
    return viewed, info


def _captain_pr_merge_queue_readback(
    repo_path: Path,
    github_runner: GithubRunner,
    *,
    repo_slug: str,
    pr_number: str,
    expected_head: str,
    expected_base: str,
    expected_base_sha: str,
) -> tuple[dict[str, Any] | None, dict[str, Any], list[str]]:
    owner, name = repo_slug.split("/", 1)
    query = (
        "query($owner:String!,$name:String!,$number:Int!){"
        "repository(owner:$owner,name:$name){pullRequest(number:$number){"
        "state headRefOid baseRefName baseRefOid "
        "mergeQueueEntry{id position estimatedTimeToMerge}}}}"
    )
    args = [
        "api",
        "graphql",
        "-f",
        f"query={query}",
        "-F",
        f"owner={owner}",
        "-F",
        f"name={name}",
        "-F",
        f"number={pr_number}",
    ]
    try:
        result = github_runner(repo_path, args)
    except Exception as exc:  # pragma: no cover - defensive receipt boundary
        result = {
            "returncode": 1,
            "stdout": "",
            "stderr": f"merge queue readback runner exception: {type(exc).__name__}: {exc}",
        }
    info = {"command": ["gh", *args], **_command_result_info(result)}
    if info["returncode"] != 0:
        return None, info, ["merge_queue_readback_unavailable"]
    try:
        payload = _json_stdout(result)
    except GripActionError:
        return None, info, ["merge_queue_readback_invalid"]
    if isinstance(payload, dict) and "errors" in payload:
        return (
            None,
            {**info, "graphql_errors_present": True},
            ["merge_queue_readback_graphql_errors"],
        )
    repository = payload.get("data", {}).get("repository") if isinstance(payload, dict) else None
    viewed = repository.get("pullRequest") if isinstance(repository, dict) else None
    if not isinstance(viewed, dict):
        return None, info, ["merge_queue_readback_invalid"]
    errors: list[str] = []
    if viewed.get("state") != "OPEN":
        errors.append("merge_queue_pr_state_not_open")
    if _normalize_40_sha(viewed.get("headRefOid")) != expected_head:
        errors.append("merge_queue_head_mismatch")
    if viewed.get("baseRefName") != expected_base:
        errors.append("merge_queue_base_mismatch")
    if _normalize_40_sha(viewed.get("baseRefOid")) != expected_base_sha:
        errors.append("merge_queue_base_sha_mismatch")
    entry = viewed.get("mergeQueueEntry")
    if entry is None:
        return None, {**info, "view": viewed}, errors
    if not isinstance(entry, dict):
        return None, {**info, "view": viewed}, [*errors, "merge_queue_entry_invalid"]
    entry_id = entry.get("id")
    position = entry.get("position")
    estimated = entry.get("estimatedTimeToMerge")
    if (
        not isinstance(entry_id, str)
        or not entry_id.strip()
        or isinstance(position, bool)
        or not isinstance(position, int)
        or position < 1
        or (
            estimated is not None
            and (isinstance(estimated, bool) or not isinstance(estimated, int) or estimated < 0)
        )
    ):
        return None, {**info, "view": viewed}, [*errors, "merge_queue_entry_invalid"]
    normalized = {"id": entry_id, "position": position}
    if estimated is not None:
        normalized["estimated_time_to_merge"] = estimated
    return normalized, {**info, "view": viewed}, errors


def _captain_pr_merge_preflight_errors(
    viewed: dict[str, Any],
    *,
    expected_head: str,
    expected_base: str,
    expected_base_sha: str,
) -> list[str]:
    errors: list[str] = []
    required = ("state", "isDraft", "headRefOid", "baseRefName", "baseRefOid", "mergeable", "mergeStateStatus")
    for key in required:
        if key not in viewed:
            errors.append(f"pr_view_missing_{key}")
    if errors:
        return errors
    if viewed.get("state") == "MERGED":
        errors.append("pr_already_merged_before_execution")
    elif viewed.get("state") != "OPEN":
        errors.append("pr_not_open_before_execution")
    if viewed.get("isDraft") is not False:
        errors.append("pr_draft_state_not_confirmed_before_execution")
    observed_head = _normalize_40_sha(viewed.get("headRefOid"))
    if observed_head != expected_head:
        errors.append("pr_head_does_not_match_expected_head_before_execution")
    if viewed.get("baseRefName") != expected_base:
        errors.append("pr_base_does_not_match_expected_base_before_execution")
    observed_base_sha = _normalize_40_sha(viewed.get("baseRefOid"))
    if observed_base_sha != expected_base_sha:
        errors.append("pr_base_sha_does_not_match_expected_base_sha_before_execution")
    if viewed.get("mergeable") != "MERGEABLE":
        errors.append("pr_mergeable_not_confirmed_before_execution")
    if viewed.get("mergeStateStatus") not in {"CLEAN", "UNSTABLE", "BLOCKED"}:
        errors.append("pr_merge_state_not_clean_before_execution")
    return errors


def _captain_required_pr_checks(
    repo_path: Path,
    github_runner: GithubRunner,
    *,
    repo_slug: str,
    pr_number: str,
) -> tuple[list[dict[str, Any]] | None, dict[str, Any], list[str]]:
    probe = grabowski_merge_guard.required_pr_checks_probe(
        repo_path,
        github_runner,
        repo_slug=repo_slug,
        pr_number=pr_number,
    )
    status = probe.get("status")
    if status == "green":
        return [], probe, []
    if status == "not_green":
        return None, probe, ["pr_required_checks_not_green_for_unstable_merge_state"]
    if status == "unparseable":
        return None, probe, ["pr_required_checks_unparseable_for_unstable_merge_state"]
    return None, probe, ["pr_required_checks_unavailable_for_unstable_merge_state"]


def _captain_pr_view_is_settling(viewed: dict[str, Any]) -> bool:
    return viewed.get("mergeable") == "UNKNOWN" or viewed.get("mergeStateStatus") == "UNKNOWN"




def _captain_retry_delay(delays: tuple[float, ...], attempt: int) -> float:
    if attempt <= 1 or not delays:
        return 0.0
    return delays[min(attempt - 2, len(delays) - 1)]


def _captain_preflight_errors_are_transient(viewed: dict[str, Any], errors: list[str]) -> bool:
    return bool(errors) and set(errors).issubset(CAPTAIN_PREFLIGHT_TRANSIENT_ERRORS) and _captain_pr_view_is_settling(viewed)

def _captain_pr_merge_preflight_view(
    repo_path: Path,
    github_runner: GithubRunner,
    *,
    repo_slug: str,
    pr_number: str,
    expected_head: str,
    expected_base: str,
    expected_base_sha: str,
) -> tuple[dict[str, Any] | None, dict[str, Any], list[str]]:
    attempts: list[dict[str, Any]] = []
    last_viewed: dict[str, Any] | None = None
    last_info: dict[str, Any] = {}
    last_errors: list[str] = ["pr_pre_execution_view_not_attempted"]
    for attempt in range(1, CAPTAIN_PREFLIGHT_SETTLE_ATTEMPTS + 1):
        if attempt > 1:
            _captain_sleep(_captain_retry_delay(CAPTAIN_PREFLIGHT_SETTLE_DELAYS_SECONDS, attempt))
        viewed, info = _captain_pr_view(repo_path, github_runner, repo_slug=repo_slug, pr_number=pr_number)
        attempt_record = dict(info)
        attempt_record["attempt"] = attempt
        attempts.append(attempt_record)
        last_info = info
        if viewed is None:
            last_errors = [str(info.get("error") or "pr_pre_execution_view_failed")]
            if attempt < CAPTAIN_PREFLIGHT_SETTLE_ATTEMPTS:
                continue
            break
        last_viewed = viewed
        last_errors = _captain_pr_merge_preflight_errors(
            viewed,
            expected_head=expected_head,
            expected_base=expected_base,
            expected_base_sha=expected_base_sha,
        )
        required_checks_probe: dict[str, Any] | None = None
        if not last_errors and viewed.get("mergeStateStatus") in {"UNSTABLE", "BLOCKED"}:
            _, required_checks_probe, required_check_errors = _captain_required_pr_checks(
                repo_path,
                github_runner,
                repo_slug=repo_slug,
                pr_number=pr_number,
            )
            last_errors.extend(required_check_errors)
            if (viewed.get("mergeStateStatus") == "BLOCKED"
                    and required_checks_probe.get("status") == "green"
                    and required_checks_probe.get("required_check_count", 0) < 1):
                # Do not accept a non-clean GitHub state without at least one
                # enforced required check to verify. The provider may still
                # reject for reviews or other rules; no --admin is ever used.
                last_errors.append("pr_required_checks_absent_for_blocked_merge_state")
        if not last_errors:
            summary = {
                "attempt_count": len(attempts),
                "attempts": attempts,
                "settled": True,
                "last_error": None,
                "error_codes_seen": [],
            }
            if required_checks_probe is not None:
                summary["required_checks_probe"] = required_checks_probe
            return viewed, summary, []
        if not _captain_preflight_errors_are_transient(viewed, last_errors):
            break
    summary = {
        "attempt_count": len(attempts),
        "attempts": attempts,
        "settled": False,
        "last_error": "; ".join(last_errors),
        "error_codes_seen": sorted(set(last_errors)),
        "last_viewed": last_viewed,
        "last_view_result": last_info,
    }
    return last_viewed, summary, last_errors


def _captain_merge_commit_oid(viewed: dict[str, Any]) -> str | None:
    merge_commit = viewed.get("mergeCommit")
    if not isinstance(merge_commit, dict):
        return None
    return _normalize_40_sha(merge_commit.get("oid"))


def _captain_pr_merge_verify_errors(viewed: dict[str, Any], *, expected_head: str, expected_base: str) -> list[str]:
    errors: list[str] = []
    required = ("state", "headRefOid", "baseRefName")
    for key in required:
        if key not in viewed:
            errors.append(f"pr_verify_missing_{key}")
    if errors:
        return errors
    if viewed.get("state") != "MERGED":
        errors.append("pr_not_merged_after_execution")
        return errors
    if "mergeCommit" not in viewed:
        errors.append("pr_verify_missing_mergeCommit")
        return errors
    observed_head = _normalize_40_sha(viewed.get("headRefOid"))
    if observed_head != expected_head:
        errors.append("merged_pr_head_does_not_match_expected_head")
    if viewed.get("baseRefName") != expected_base:
        errors.append("merged_pr_base_does_not_match_expected_base")
    if _captain_merge_commit_oid(viewed) is None:
        errors.append("merged_pr_merge_commit_oid_missing_or_invalid")
    return errors


def _captain_pr_merge_post_view(
    repo_path: Path,
    github_runner: GithubRunner,
    *,
    repo_slug: str,
    pr_number: str,
    expected_head: str,
    expected_base: str,
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], list[str], dict[str, Any]]:
    attempts: list[dict[str, Any]] = []
    last_viewed: dict[str, Any] | None = None
    last_errors: list[str] = ["post_merge_view_not_attempted"]
    all_errors: set[str] = set()
    for attempt in range(1, CAPTAIN_POST_MERGE_VERIFY_ATTEMPTS + 1):
        if attempt > 1:
            _captain_sleep(_captain_retry_delay(CAPTAIN_POST_MERGE_VERIFY_DELAYS_SECONDS, attempt))
        viewed, info = _captain_pr_view(repo_path, github_runner, repo_slug=repo_slug, pr_number=pr_number)
        attempt_record = dict(info)
        attempt_record["attempt"] = attempt
        attempts.append(attempt_record)
        if viewed is None:
            last_errors = [str(info.get("error") or "gh pr view failed after merge")]
            all_errors.update(last_errors)
            continue
        last_viewed = viewed
        last_errors = _captain_pr_merge_verify_errors(viewed, expected_head=expected_head, expected_base=expected_base)
        all_errors.update(last_errors)
        if not last_errors:
            summary = {
                "attempt_count": len(attempts),
                "last_error": None,
                "error_codes_seen": sorted(all_errors),
                "last_viewed": viewed,
                "verified": True,
            }
            return viewed, attempts, [], summary
    summary = {
        "attempt_count": len(attempts),
        "last_error": "; ".join(last_errors),
        "error_codes_seen": sorted(all_errors or set(last_errors)),
        "last_viewed": last_viewed,
        "verified": False,
    }
    return last_viewed, attempts, last_errors, summary


CAPTAIN_PR_MERGE_METHOD_PREFERENCE = (
    ("merge", "allow_merge_commit", "--merge"),
    ("squash", "allow_squash_merge", "--squash"),
    ("rebase", "allow_rebase_merge", "--rebase"),
)
CAPTAIN_PR_MERGE_AUTOMATIC_EFFECT_BRANCH_DELETION = "branch-deletion"
CAPTAIN_REPOSITORY_MERGE_POLICY_BOOLEAN_FIELDS = tuple(
    field for _method, field, _flag in CAPTAIN_PR_MERGE_METHOD_PREFERENCE
)
CAPTAIN_EFFECT_SCOPE_MATCHING = "exact_casefolded_token"
CAPTAIN_EFFECT_SCOPE_DOES_NOT_ESTABLISH = (
    "that_github_will_apply_the_configured_effect",
    "permission_to_change_repository_settings",
    "permission_to_restore_or_delete_branches_outside_the_merge",
)


def _captain_effect_scope_not_evaluated() -> dict[str, Any]:
    return {
        "decision": "not_evaluated",
        "reasons": ["automatic_effect_scope_not_evaluated"],
        "configured_automatic_effects": [],
        "required_effect_authorizations": [],
        "allowed_effects": [],
        "forbidden_effects": [],
        "matching": CAPTAIN_EFFECT_SCOPE_MATCHING,
        "does_not_establish": list(CAPTAIN_EFFECT_SCOPE_DOES_NOT_ESTABLISH),
    }


def _captain_active_branch_merge_policy(
    repo_path: Path,
    github_runner: GithubRunner,
    *,
    repo_slug: str,
    base_branch: str,
) -> tuple[dict[str, Any] | None, dict[str, Any], list[str]]:
    encoded_branch = quote(base_branch, safe="")
    rules_args = [
        "api",
        "--method",
        "GET",
        "--paginate",
        "--slurp",
        "-f",
        "per_page=100",
        f"repos/{repo_slug}/rules/branches/{encoded_branch}",
    ]
    try:
        rules_result = github_runner(repo_path, rules_args)
    except Exception as exc:  # pragma: no cover - defensive receipt boundary
        rules_result = {
            "returncode": 1,
            "stdout": "",
            "stderr": f"gh api runner exception: {type(exc).__name__}: {exc}",
        }
    info = {"command": ["gh", *rules_args], **_command_result_info(rules_result)}
    if info["returncode"] != 0:
        info["error"] = (
            info.get("stderr")
            or info.get("stdout")
            or "gh api active branch rules failed"
        )
        return None, info, ["repository_branch_merge_rules_query_failed"]
    try:
        raw_rules = _json_stdout(rules_result)
    except GripActionError as exc:
        info["error"] = str(exc)
        return None, info, ["repository_branch_merge_rules_invalid_json"]

    if not isinstance(raw_rules, list):
        return None, info, ["repository_branch_merge_rules_not_list"]
    if raw_rules and all(isinstance(item, dict) for item in raw_rules):
        active_rules = list(raw_rules)
    elif all(isinstance(page, list) for page in raw_rules):
        active_rules = [item for page in raw_rules for item in page]
    else:
        return None, info, ["repository_branch_merge_rules_invalid_pages"]
    if len(active_rules) > 1000:
        return None, info, ["repository_branch_merge_rules_exceed_limit"]
    if any(not isinstance(rule, dict) for rule in active_rules):
        return None, info, ["repository_branch_merge_rule_invalid"]

    supported_methods = {
        method for method, _field, _flag in CAPTAIN_PR_MERGE_METHOD_PREFERENCE
    }
    pull_request_method_sets: list[set[str]] = []
    merge_queue_methods: list[str] = []
    for rule in active_rules:
        rule_type = rule.get("type")
        if rule_type == "pull_request":
            parameters = rule.get("parameters")
            methods = (
                parameters.get("allowed_merge_methods")
                if isinstance(parameters, dict)
                else None
            )
            if (
                not isinstance(methods, list)
                or not methods
                or any(
                    not isinstance(method, str) or method not in supported_methods
                    for method in methods
                )
            ):
                return None, info, ["repository_branch_allowed_merge_methods_invalid"]
            pull_request_method_sets.append(set(methods))
        elif rule_type == "merge_queue":
            parameters = rule.get("parameters")
            queue_method = (
                parameters.get("merge_method")
                if isinstance(parameters, dict)
                else None
            )
            normalized_queue_method = (
                queue_method.lower() if isinstance(queue_method, str) else None
            )
            if normalized_queue_method not in supported_methods:
                return None, info, ["repository_merge_queue_method_invalid"]
            merge_queue_methods.append(normalized_queue_method)

    branch_allowed_methods: list[str] | None = None
    if pull_request_method_sets:
        allowed = set.intersection(*pull_request_method_sets)
        branch_allowed_methods = [
            method
            for method, _field, _flag in CAPTAIN_PR_MERGE_METHOD_PREFERENCE
            if method in allowed
        ]
        if not branch_allowed_methods:
            return None, info, ["repository_branch_all_merge_methods_disabled"]

    queue_methods = sorted(set(merge_queue_methods))
    if len(queue_methods) > 1:
        return None, info, ["repository_merge_queue_methods_conflict"]
    policy = {
        "base_branch": base_branch,
        "active_rules_sha256": sha256_json(active_rules),
        "pull_request_allowed_methods": branch_allowed_methods,
        "merge_queue_present": bool(queue_methods),
        "merge_queue_method": queue_methods[0] if queue_methods else None,
    }
    return policy, info, []


def _captain_repository_merge_policy(
    repo_path: Path,
    github_runner: GithubRunner,
    *,
    repo_slug: str,
    requested_method: str | None = None,
    base_branch: str | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any], list[str]]:
    policy_jq = "{" + ",".join(CAPTAIN_REPOSITORY_MERGE_POLICY_BOOLEAN_FIELDS) + "}"
    policy_args = [
        "api",
        f"repos/{repo_slug}",
        "--jq",
        policy_jq,
    ]
    try:
        policy_result = github_runner(repo_path, policy_args)
    except Exception as exc:  # pragma: no cover - defensive receipt boundary
        policy_result = {
            "returncode": 1,
            "stdout": "",
            "stderr": f"gh api runner exception: {type(exc).__name__}: {exc}",
        }
    info = {"command": ["gh", *policy_args], **_command_result_info(policy_result)}
    if info["returncode"] != 0:
        raw_error = info.get("stderr") or info.get("stdout") or "gh api repository policy failed"
        info["error"] = raw_error
        return None, info, ["repository_merge_policy_query_failed"]
    try:
        raw_policy = _json_stdout(policy_result)
    except GripActionError as exc:
        info["error"] = str(exc)
        return None, info, ["repository_merge_policy_invalid_json"]
    if not isinstance(raw_policy, dict):
        info["error"] = "unexpected repository merge policy output"
        return None, info, ["repository_merge_policy_not_mapping"]

    settings: dict[str, bool] = {}
    invalid_fields: list[str] = []
    for field in CAPTAIN_REPOSITORY_MERGE_POLICY_BOOLEAN_FIELDS:
        value = raw_policy.get(field)
        if not isinstance(value, bool):
            invalid_fields.append(field)
        else:
            settings[field] = value
    if invalid_fields:
        info["invalid_fields"] = invalid_fields
        return None, info, [f"repository_merge_policy_invalid_fields:{','.join(invalid_fields)}"]

    allowed_methods = [
        method
        for method, field, _flag in CAPTAIN_PR_MERGE_METHOD_PREFERENCE
        if settings[field]
    ]
    if not allowed_methods:
        return None, info, ["repository_all_merge_methods_disabled"]

    requested_entry = next(
        (entry for entry in CAPTAIN_PR_MERGE_METHOD_PREFERENCE if entry[0] == requested_method),
        None,
    )
    if requested_method is not None and requested_entry is None:
        return None, info, [f"repository_merge_method_invalid:{requested_method}"]

    branch_policy: dict[str, Any] | None = None
    if requested_method is not None:
        if not isinstance(base_branch, str) or not base_branch:
            return None, info, ["repository_merge_method_base_branch_missing"]
        branch_policy, branch_query, branch_errors = _captain_active_branch_merge_policy(
            repo_path,
            github_runner,
            repo_slug=repo_slug,
            base_branch=base_branch,
        )
        info["branch_merge_rules"] = branch_query
        if branch_errors or branch_policy is None:
            # Explicit merge commits have the same CAS semantics as implicit
            # merge selection when GitHub paywalls branch rules.
            if not (
                requested_method == "merge"
                and grabowski_merge_guard._github_rules_plan_limit_error(
                    str(branch_query.get("stderr") or "")
                )
            ):
                return None, info, branch_errors or ["repository_branch_merge_policy_unavailable"]
            branch_policy = {
                "base_branch": base_branch,
                "active_rules_state": "github_plan_limit_403",
                "pull_request_allowed_methods": None,
                "merge_queue_present": None,
                "merge_queue_method": None,
            }
            info["branch_merge_rules"]["plan_limit_cas_fallback_candidate"] = True

    if requested_entry is not None:
        selected_method, selected_field, selected_flag = requested_entry
    else:
        selected_method, selected_field, selected_flag = next(
            (method, field, flag)
            for method, field, flag in CAPTAIN_PR_MERGE_METHOD_PREFERENCE
            if settings[field]
        )

    policy = {
        "settings": settings,
        "allowed_methods": allowed_methods,
        "selected_method": selected_method,
        "selected_policy_field": selected_field,
        "selected_flag": selected_flag,
        "preference_order": [method for method, _field, _flag in CAPTAIN_PR_MERGE_METHOD_PREFERENCE],
    }
    if requested_method is not None:
        assert branch_policy is not None
        policy["requested_method"] = requested_method
        policy["selection_source"] = "explicit_target"
        policy["branch_merge_policy"] = branch_policy
        if requested_method not in allowed_methods:
            return policy, info, [f"repository_merge_method_not_allowed:{requested_method}"]
        branch_allowed = branch_policy["pull_request_allowed_methods"]
        if branch_allowed is not None and requested_method not in branch_allowed:
            return policy, info, [
                f"repository_branch_merge_method_not_allowed:{requested_method}"
            ]
        queue_method = branch_policy["merge_queue_method"]
        if queue_method is not None and queue_method != requested_method:
            return policy, info, [
                f"repository_merge_queue_method_mismatch:{requested_method}:{queue_method}"
            ]
    return policy, info, []



def _captain_pr_merge_configured_automatic_effects(
    repo_path: Path,
    github_runner: GithubRunner,
    *,
    repo_slug: str,
    action: dict[str, Any],
    pre_view: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    args = [
        "api",
        f"repos/{repo_slug}",
        "--jq",
        ".delete_branch_on_merge",
    ]
    try:
        result = github_runner(repo_path, args)
    except Exception as exc:  # pragma: no cover - defensive observation boundary
        return [], {
            "command": ["gh", *args],
            "observed": False,
            "error": f"github automatic-effect observation raised: {type(exc).__name__}",
        }
    info = {"command": ["gh", *args], **_command_result_info(result)}
    if info["returncode"] != 0:
        info["observed"] = False
        return [], info
    try:
        raw = _json_stdout(result)
    except GripActionError as exc:
        info["observed"] = False
        info["error"] = str(exc)
        return [], info
    value = raw.get("delete_branch_on_merge") if isinstance(raw, dict) else raw
    if not isinstance(value, bool):
        info["observed"] = False
        info["error"] = "delete_branch_on_merge observation is not boolean"
        return [], info
    info["observed"] = True
    info["delete_branch_on_merge"] = value
    if not value:
        return [], info
    head_repository_value = pre_view.get("headRepository")
    head_repository = (
        head_repository_value.get("nameWithOwner")
        if isinstance(head_repository_value, dict)
        else None
    )
    head_branch = pre_view.get("headRefName")
    head_oid = _normalize_40_sha(pre_view.get("headRefOid"))
    is_cross_repository = pre_view.get("isCrossRepository")
    return [
        {
            "effect": CAPTAIN_PR_MERGE_AUTOMATIC_EFFECT_BRANCH_DELETION,
            "automatic": True,
            "source": "github_repository_setting",
            "setting": "delete_branch_on_merge",
            "configured": True,
            "target": {
                "base_repository": action["target"].get("repo"),
                "pull_request": action["target"].get("pr"),
                "repository": head_repository,
                "ref": (
                    f"refs/heads/{head_branch}"
                    if isinstance(head_branch, str) and head_branch
                    else None
                ),
                "head_branch": head_branch,
                "head_oid": head_oid,
                "cross_repository": is_cross_repository,
            },
            "application": "after successful merge when GitHub considers the head branch eligible",
        }
    ], info


def _run_captain_pr_merge(
    repo_path: Path,
    action: dict[str, Any],
    parameters: dict[str, Any],
    github_runner: GithubRunner,
) -> dict[str, Any]:
    expected_head = _normalize_40_sha(_string_parameter(parameters, "expected_head"))
    if expected_head is None:
        raise GripPreflightError("expected_head must be a 40 character hex SHA for pr-merge execution")
    expected_base_sha = _normalize_40_sha(_string_parameter(parameters, "expected_base_sha"))
    if expected_base_sha is None:
        raise GripPreflightError("expected_base_sha must be a 40 character hex SHA for pr-merge execution")
    target = action["target"]
    repo_slug = str(target["repo"])
    pr_number = str(target["pr"])
    expected_base = str(target["base"])
    execution_result: dict[str, Any] = {
        "action": "pr-merge",
        "repo": repo_slug,
        "pr": target["pr"],
        "expected_head": expected_head,
        "expected_base": expected_base,
        "expected_base_sha": expected_base_sha,
        "execution_attempted": False,
        "execution_invoked": False,
        "command_returned": False,
        "remote_mutation_observed": False,
        "preflight_passed": False,
        "preflight_errors": [],
        "configured_automatic_platform_effects": [],
        "automatic_platform_effects": [],
        "effect_scope_decision": _captain_effect_scope_not_evaluated(),
        "verification_passed": False,
    }
    if target.get("merge_method") is not None:
        execution_result["requested_merge_method"] = target["merge_method"]
    pre_view, preflight_summary, preflight_errors = _captain_pr_merge_preflight_view(
        repo_path,
        github_runner,
        repo_slug=repo_slug,
        pr_number=pr_number,
        expected_head=expected_head,
        expected_base=expected_base,
        expected_base_sha=expected_base_sha,
    )
    execution_result["pre_view"] = pre_view
    execution_result["preflight_view_summary"] = preflight_summary
    if pre_view is None:
        execution_result["preflight_errors"].extend(preflight_errors)
        detail = "; ".join(preflight_errors) if preflight_errors else "pr_pre_execution_view_failed"
        execution_result["verification_error"] = f"pre-execution PR view failed; merge not attempted: {detail}"
        return execution_result
    if preflight_errors:
        execution_result["preflight_errors"].extend(preflight_errors)
        if "pr_already_merged_before_execution" in preflight_errors:
            execution_result["external_merge_reconciliation"] = {
                "schema_version": 1,
                "kind": "grabowski_external_merge_reconciliation",
                "external_merge_observed": True,
                "dispatch_called": False,
                "duplicate_dispatch_prevented": True,
                "does_not_establish": [
                    "identity_of_external_merger",
                    "review_or_ci_completeness",
                    "absence_of_external_side_effects",
                ],
            }
        execution_result["verification_error"] = "pre-execution PR state did not match the bound target; merge not attempted"
        return execution_result
    merge_policy, merge_policy_query, merge_policy_errors = _captain_repository_merge_policy(
        repo_path,
        github_runner,
        repo_slug=repo_slug,
        requested_method=target.get("merge_method"),
        base_branch=expected_base,
    )
    execution_result["merge_policy_query"] = merge_policy_query
    execution_result["merge_policy"] = merge_policy
    if merge_policy_errors or merge_policy is None:
        execution_result["preflight_errors"].extend(merge_policy_errors)
        detail = "; ".join(merge_policy_errors) if merge_policy_errors else "repository_merge_policy_unavailable"
        execution_result["verification_error"] = f"repository merge policy unavailable; merge not attempted: {detail}"
        return execution_result
    configured_effects, effect_observation = (
        _captain_pr_merge_configured_automatic_effects(
            repo_path,
            github_runner,
            repo_slug=repo_slug,
            action=action,
            pre_view=pre_view,
        )
    )
    execution_result["automatic_platform_effect_observation"] = effect_observation
    execution_result["configured_automatic_platform_effects"] = configured_effects
    execution_result["automatic_platform_effects"] = configured_effects
    effect_scope_decision = _captain_effect_scope_not_evaluated()
    effect_scope_decision["reasons"] = [
        (
            "repository_configured_automatic_effects_are_observational"
            if effect_observation.get("observed") is True
            else "repository_configured_automatic_effect_observation_unavailable"
        )
    ]
    effect_scope_decision["configured_automatic_effects"] = configured_effects
    execution_result["effect_scope_decision"] = effect_scope_decision
    (
        base_update_guard,
        base_update_guard_evidence,
        base_update_guard_errors,
    ) = grabowski_merge_guard.verify_github_base_update_guard(
        repo_path,
        github_runner,
        repo_slug=repo_slug,
        base_branch=expected_base,
    )
    execution_result["base_update_guard"] = base_update_guard
    execution_result["base_update_guard_evidence"] = base_update_guard_evidence
    if base_update_guard_errors or base_update_guard is None:
        execution_result["preflight_errors"].extend(base_update_guard_errors)
        detail = (
            "; ".join(base_update_guard_errors)
            if base_update_guard_errors
            else "base_update_guard_unavailable"
        )
        execution_result["verification_error"] = (
            "GitHub cannot enforce the reviewed base revision for this merge; "
            f"merge not attempted: {detail}"
        )
        return execution_result
    if (
        base_update_guard.get("mode") == "strict_required_status_checks_ruleset"
        and base_update_guard_evidence.get("merge_queue_present") is False
        and merge_policy.get("branch_merge_policy", {"merge_queue_present": False}).get(
            "merge_queue_present"
        ) is False
    ):
        queue_entry, queue_info, queue_errors = None, {
            "state": "not_applicable_queue_absent",
            "active_rules_sha256": base_update_guard["active_rules_sha256"],
            "errors": [],
        }, []
    else:
        queue_entry, queue_info, queue_errors = _captain_pr_merge_queue_readback(
            repo_path,
            github_runner,
            repo_slug=repo_slug,
            pr_number=pr_number,
            expected_head=expected_head,
            expected_base=expected_base,
            expected_base_sha=expected_base_sha,
        )
    execution_result["pre_dispatch_merge_queue_readback"] = queue_info
    pre_queue_view = queue_info.get("view") if isinstance(queue_info, dict) else None
    pre_queue_binding_errors = [
        error
        for error in queue_errors
        if error != "merge_queue_pr_state_not_open"
    ]
    base_update_guard_mode = base_update_guard.get("mode")
    server_enforced_base_update_guard = (
        base_update_guard_mode == "strict_required_status_checks_ruleset"
    )
    execution_result["base_update_guard_mode"] = base_update_guard_mode
    if (
        isinstance(pre_queue_view, dict)
        and pre_queue_view.get("state") == "MERGED"
        and not pre_queue_binding_errors
    ):
        (
            reconciled_view,
            reconciliation_attempts,
            reconciliation_errors,
            reconciliation_summary,
        ) = _captain_pr_merge_post_view(
            repo_path,
            github_runner,
            repo_slug=repo_slug,
            pr_number=pr_number,
            expected_head=expected_head,
            expected_base=expected_base,
        )
        execution_result["pre_queue_merge_verify_view_attempts"] = (
            reconciliation_attempts
        )
        execution_result["pre_queue_merge_verify_summary"] = reconciliation_summary
        if reconciliation_errors or reconciled_view is None:
            reconciliation_failures = (
                reconciliation_errors
                if reconciliation_errors
                else ["pre_dispatch_merged_pr_verification_failed"]
            )
            execution_result["preflight_errors"].extend(reconciliation_failures)
            execution_result["verification_error"] = (
                "merge completed during pre-dispatch queue readback but canonical "
                "merged identity could not be verified: "
                + "; ".join(reconciliation_failures)
            )
            return execution_result
        execution_result.update(
            {
                "preflight_passed": True,
                "remote_mutation_observed": True,
                "merge_completion_verified": True,
                "duplicate_dispatch_prevented": True,
                "verified_pr": reconciled_view,
            }
        )
        if not server_enforced_base_update_guard:
            error = "merge_queue_requires_server_enforced_base_update_guard"
            execution_result["preflight_errors"].append(error)
            execution_result["verification_error"] = (
                "external queue merge cannot prove the reviewed exact base under "
                f"{base_update_guard_mode or 'unknown'}: {error}"
            )
            execution_result["merge_queue_reconciliation"] = (
                "blocked_merged_queue_without_server_base_guard"
            )
            return execution_result
        execution_result["verification_passed"] = True
        execution_result["merge_queue_reconciliation"] = (
            "merged_during_pre_dispatch_queue_readback"
        )
        return execution_result
    if queue_errors:
        execution_result["preflight_errors"].extend(queue_errors)
        execution_result["verification_error"] = (
            "merge queue state is not safely reconcilable before dispatch: "
            + "; ".join(queue_errors)
        )
        return execution_result
    if queue_entry is not None:
        execution_result["merge_queue_entry"] = queue_entry
        execution_result["duplicate_dispatch_prevented"] = True
        if not server_enforced_base_update_guard:
            error = "merge_queue_requires_server_enforced_base_update_guard"
            execution_result["preflight_errors"].append(error)
            execution_result["verification_error"] = (
                "existing merge queue entry cannot satisfy the reviewed exact-base "
                f"fallback under {base_update_guard_mode or 'unknown'}: {error}"
            )
            execution_result["merge_queue_reconciliation"] = (
                "blocked_existing_queue_without_server_base_guard"
            )
            return execution_result
        execution_result.update(
            {
                "preflight_passed": True,
                "remote_mutation_observed": False,
                "verification_passed": True,
                "merge_queued": True,
                "merge_completion_verified": False,
                "merge_queue_reconciliation": "already_queued_before_dispatch",
            }
        )
        return execution_result
    execution_result["preflight_passed"] = True
    merge_args = [
        "pr",
        "merge",
        pr_number,
        "--repo",
        repo_slug,
        merge_policy["selected_flag"],
        "--match-head-commit",
        expected_head,
    ]
    execution_result["execution_invoked"] = True
    execution_result["merge_command"] = ["gh", *merge_args]
    try:
        merge_result = github_runner(repo_path, merge_args)
        execution_result["command_returned"] = True
        execution_result["execution_attempted"] = True
    except grabowski_merge_guard.CaptainMergeQueueObservedUnderGuard as exc:
        execution_result.update(
            {
                "execution_invoked": False,
                "execution_attempted": False,
                "command_returned": False,
                "merge_queue_entry": dict(exc.entry),
                "merge_queue_base_guard_mode": exc.base_update_guard_mode,
                "duplicate_dispatch_prevented": True,
            }
        )
        if exc.safely_reconcilable:
            execution_result.update(
                {
                    "verification_passed": True,
                    "merge_queued": True,
                    "merge_completion_verified": False,
                    "merge_queue_reconciliation": "queued_during_dispatch_guard",
                }
            )
        else:
            error = "merge_queue_requires_server_enforced_base_update_guard"
            execution_result["preflight_errors"].append(error)
            execution_result["verification_error"] = (
                "merge queue entry appeared inside the atomic dispatch guard but "
                f"{exc.base_update_guard_mode or 'unknown'} cannot preserve the "
                f"reviewed exact base: {error}"
            )
            execution_result["merge_queue_reconciliation"] = (
                "blocked_queue_during_dispatch_guard_without_server_base_guard"
            )
        return execution_result
    except Exception as exc:  # pragma: no cover - defensive receipt boundary
        execution_result["runner_exception"] = f"{type(exc).__name__}: {_bounded_command_output(str(exc), limit=512)}"
        merge_result = {"returncode": 1, "stdout": "", "stderr": f"gh pr merge runner exception: {type(exc).__name__}: {exc}"}
    merge_info = _command_result_info(merge_result)
    execution_result["merge_result"] = merge_info
    execution_result["merge_returncode"] = merge_info["returncode"]
    execution_result["merge_stdout"] = merge_info["stdout"]
    execution_result["merge_stderr"] = merge_info["stderr"]
    viewed, view_attempts, verify_errors, verify_summary = _captain_pr_merge_post_view(
        repo_path,
        github_runner,
        repo_slug=repo_slug,
        pr_number=pr_number,
        expected_head=expected_head,
        expected_base=expected_base,
    )
    execution_result["verify_view_attempts"] = view_attempts
    execution_result["verify_view_summary"] = verify_summary
    execution_result["verified_pr"] = viewed
    execution_result["remote_mutation_observed"] = not verify_errors and viewed is not None
    if verify_errors:
        queue_entry, queue_info, queue_errors = _captain_pr_merge_queue_readback(
            repo_path,
            github_runner,
            repo_slug=repo_slug,
            pr_number=pr_number,
            expected_head=expected_head,
            expected_base=expected_base,
            expected_base_sha=expected_base_sha,
        )
        execution_result["post_dispatch_merge_queue_readback"] = queue_info
        queue_view = queue_info.get("view") if isinstance(queue_info, dict) else None
        queue_binding_errors = [
            error
            for error in queue_errors
            if error != "merge_queue_pr_state_not_open"
        ]
        prior_verify_race = (
            isinstance(verify_summary.get("last_viewed"), dict)
            and verify_summary["last_viewed"].get("state") == "OPEN"
            and verify_summary.get("error_codes_seen")
            == ["pr_not_merged_after_execution"]
        )
        if (
            prior_verify_race
            and isinstance(queue_view, dict)
            and queue_view.get("state") == "MERGED"
            and not queue_binding_errors
        ):
            (
                reconciled_view,
                reconciliation_attempts,
                reconciliation_errors,
                reconciliation_summary,
            ) = _captain_pr_merge_post_view(
                repo_path,
                github_runner,
                repo_slug=repo_slug,
                pr_number=pr_number,
                expected_head=expected_head,
                expected_base=expected_base,
            )
            execution_result["post_queue_merge_verify_view_attempts"] = (
                reconciliation_attempts
            )
            execution_result["post_queue_merge_verify_summary"] = (
                reconciliation_summary
            )
            if not reconciliation_errors and reconciled_view is not None:
                execution_result.update(
                    {
                        "remote_mutation_observed": True,
                        "verification_passed": True,
                        "merge_completion_verified": True,
                        "merge_queue_reconciliation": "merged_during_queue_readback",
                        "verified_pr": reconciled_view,
                    }
                )
                return execution_result
        if queue_errors:
            execution_result["post_dispatch_merge_queue_errors"] = queue_errors
        elif queue_entry is not None:
            execution_result.update(
                {
                    "remote_mutation_observed": True,
                    "verification_passed": True,
                    "merge_queued": True,
                    "merge_completion_verified": False,
                    "duplicate_dispatch_prevented": False,
                    "merge_queue_entry": queue_entry,
                    "merge_queue_reconciliation": "queued_after_dispatch",
                }
            )
            return execution_result
        if (
            merge_info["returncode"] == 0
            and base_update_guard_mode == "exact_base_git_cas"
            and isinstance(github_runner, grabowski_merge_guard.CaptainMergeGuardRunner)
        ):
            reconciliation, reconciliation_errors = (
                github_runner.reconcile_exact_base_git_cas_closed_pr(
                    viewed=viewed,
                    verify_errors=verify_errors,
                    queue_errors=queue_errors,
                    repo_slug=repo_slug,
                    pr_number=int(pr_number),
                    expected_head=expected_head,
                    expected_base=expected_base,
                    expected_base_sha=expected_base_sha,
                )
            )
            execution_result["exact_base_git_cas_closed_pr_reconciliation"] = {
                "status": (
                    reconciliation.get("status")
                    if isinstance(reconciliation, dict)
                    else "rejected"
                ),
                "errors": list(reconciliation_errors),
            }
            if reconciliation is not None and not reconciliation_errors:
                execution_result.update(
                    {
                        "remote_mutation_observed": True,
                        "verification_passed": True,
                        "merge_completion_verified": True,
                        "duplicate_dispatch_prevented": True,
                        "verified_pr": viewed,
                        "merge_reconciliation": (
                            "exact_base_git_cas_base_readback_after_closed_pr_metadata"
                        ),
                        "post_merge_reconciliation": reconciliation,
                    }
                )
                return execution_result
    if merge_info["returncode"] != 0:
        if verify_errors:
            execution_result["post_verify_errors"] = ["merge_command_failed", *verify_errors]
            execution_result["verification_error"] = "merge_command_failed; " + "; ".join(verify_errors)
        else:
            execution_result["verification_error"] = "merge_command_failed_but_pr_observed_merged"
            execution_result["post_verify_errors"] = ["merge_command_failed_but_pr_observed_merged"]
        return execution_result
    if verify_errors:
        execution_result["post_verify_errors"] = verify_errors
        execution_result["verification_error"] = "; ".join(verify_errors)
        return execution_result
    execution_result["verification_passed"] = True
    execution_result["merge_completion_verified"] = True
    return execution_result


def _captain_runtime_deploy_target_errors(
    action: dict[str, Any],
    parameters: dict[str, Any],
) -> list[str]:
    target = action["target"]
    origin_key = "repo" if isinstance(target.get("repo"), str) and target.get("repo") else "service"
    runtime_key = (
        "environment"
        if isinstance(target.get("environment"), str) and target.get("environment")
        else "runtime_target"
    )
    errors = _captain_runtime_deploy_binding_errors(
        adapter=target.get("adapter"),
        origin_key=origin_key,
        origin_value=target.get(origin_key),
        runtime_value=target.get(runtime_key),
    )
    try:
        source_repository, source_owner = _runtime_deploy_source_parameters(parameters)
    except GripPreflightError as exc:
        errors.append(str(exc))
        return errors
    if target.get("source_repository") != source_repository:
        errors.append("runtime_deploy_source_repository_target_mismatch")
    if target.get("source_lease_owner_id") != source_owner:
        errors.append("runtime_deploy_source_lease_owner_target_mismatch")
    return errors


def _runtime_deploy_pending_unit_promotion_valid(
    evidence: Any,
    *,
    expected_job_prefix: str,
) -> bool:
    fields = {
        "schema_version",
        "kind",
        "unit",
        "deploy_index_updated",
        "index_updated_at_unix",
        "evidence_sha256",
    }
    if not isinstance(evidence, dict) or set(evidence) != fields:
        return False
    material = {
        key: value for key, value in evidence.items() if key != "evidence_sha256"
    }
    return bool(
        type(evidence.get("schema_version")) is int
        and evidence["schema_version"] == 1
        and evidence.get("kind") == "grabowski_runtime_deploy_pending_unit_promotion"
        and evidence.get("deploy_index_updated") is True
        and type(evidence.get("index_updated_at_unix")) is int
        and evidence["index_updated_at_unix"] >= 0
        and isinstance(evidence.get("unit"), str)
        and re.fullmatch(
            rf"{re.escape(expected_job_prefix)}[0-9a-f]{{12}}", evidence["unit"]
        ) is not None
        and evidence.get("evidence_sha256") == sha256_json(material)
    )


def _runtime_deploy_stale_pending_reconciliation_valid(
    evidence: Any,
    *,
    expected_job_prefix: str,
) -> bool:
    evidence_fields = {
        "schema_version",
        "kind",
        "unit",
        "dispatch_outcome",
        "deploy_index_updated",
        "audit_recorded",
        "index_updated_at_unix",
        "evidence_sha256",
    }
    if not isinstance(evidence, dict) or set(evidence) != evidence_fields:
        return False
    material = {
        key: value
        for key, value in evidence.items()
        if key != "evidence_sha256"
    }
    return bool(
        evidence.get("schema_version") == 1
        and evidence.get("kind")
        == "grabowski_runtime_deploy_stale_pending_reconciliation"
        and evidence.get("dispatch_outcome") == "not_started"
        and evidence.get("deploy_index_updated") is True
        and isinstance(evidence.get("audit_recorded"), bool)
        and not isinstance(evidence.get("index_updated_at_unix"), bool)
        and isinstance(evidence.get("index_updated_at_unix"), int)
        and evidence.get("index_updated_at_unix", -1) >= 0
        and isinstance(evidence.get("unit"), str)
        and re.fullmatch(
            rf"{re.escape(expected_job_prefix)}[0-9a-f]{{12}}",
            evidence.get("unit", ""),
        )
        is not None
        and evidence.get("evidence_sha256") == sha256_json(material)
    )


def _runtime_deploy_origin_main_refresh_evidence_valid(
    evidence: Any,
    *,
    expected_head: str,
) -> bool:
    fields = {
        "schema_version",
        "kind",
        "canonical_repository",
        "expected_head",
        "previous_head",
        "previous_branch",
        "previous_origin_main",
        "observed_origin_main",
        "owner_id",
        "operation_resource_key",
        "canonical_resource_key",
        "common_dir_resource_key",
        "objects_resource_key",
        "origin_main_ref_resource_key",
        "fetch",
        "update_ref",
        "public_github_main",
        "receipt_sha256",
    }
    if not isinstance(evidence, dict) or set(evidence) != fields:
        return False
    material = {
        key: value
        for key, value in evidence.items()
        if key != "receipt_sha256"
    }
    fetch = evidence.get("fetch")
    update_ref = evidence.get("update_ref")
    public = evidence.get("public_github_main")
    resource_fields = (
        "operation_resource_key",
        "canonical_resource_key",
        "common_dir_resource_key",
        "objects_resource_key",
        "origin_main_ref_resource_key",
    )
    return bool(
        evidence.get("schema_version") == 1
        and evidence.get("kind")
        == "grabowski_runtime_deploy_origin_main_refresh"
        and evidence.get("expected_head") == expected_head
        and evidence.get("observed_origin_main") == expected_head
        and isinstance(evidence.get("canonical_repository"), str)
        and str(evidence.get("canonical_repository")).startswith("/")
        and isinstance(evidence.get("previous_head"), str)
        and re.fullmatch(r"[0-9a-f]{40}", evidence.get("previous_head", "")) is not None
        and isinstance(evidence.get("previous_origin_main"), str)
        and re.fullmatch(r"[0-9a-f]{40}", evidence.get("previous_origin_main", ""))
        is not None
        and (
            evidence.get("previous_branch") is None
            or isinstance(evidence.get("previous_branch"), str)
        )
        and isinstance(evidence.get("owner_id"), str)
        and bool(evidence.get("owner_id"))
        and all(
            isinstance(evidence.get(key), str) and bool(evidence.get(key))
            for key in resource_fields
        )
        and isinstance(fetch, dict)
        and set(fetch) == {"returncode", "timed_out"}
        and fetch.get("returncode") == 0
        and fetch.get("timed_out") is False
        and isinstance(update_ref, dict)
        and set(update_ref) == {"returncode", "timed_out", "reported_success"}
        and (
            update_ref.get("returncode") is None
            or (
                isinstance(update_ref.get("returncode"), int)
                and not isinstance(update_ref.get("returncode"), bool)
            )
        )
        and isinstance(update_ref.get("timed_out"), bool)
        and isinstance(update_ref.get("reported_success"), bool)
        and update_ref.get("reported_success")
        == (
            update_ref.get("timed_out") is False
            and update_ref.get("returncode") == 0
        )
        and isinstance(public, dict)
        and set(public) == {"before_fetch", "after_fetch", "after_cas"}
        and public.get("before_fetch") == expected_head
        and public.get("after_fetch") == expected_head
        and public.get("after_cas") == expected_head
        and evidence.get("receipt_sha256") == sha256_json(material)
    )


def _runtime_deploy_origin_main_fetch_effect_evidence_valid(
    evidence: Any,
    *,
    expected_head: str,
) -> bool:
    fields = {
        "schema_version",
        "kind",
        "canonical_repository",
        "expected_head",
        "previous_head",
        "previous_branch",
        "previous_origin_main",
        "owner_id",
        "operation_resource_key",
        "canonical_resource_key",
        "common_dir_resource_key",
        "objects_resource_key",
        "origin_main_ref_resource_key",
        "target_object",
        "fetch",
        "public_github_main",
        "effect_observed",
        "evidence_sha256",
    }
    if not isinstance(evidence, dict) or set(evidence) != fields:
        return False
    material = {k:v for k,v in evidence.items() if k != "evidence_sha256"}
    fetch = evidence.get("fetch")
    target_object = evidence.get("target_object")
    public = evidence.get("public_github_main")
    resource_fields = (
        "operation_resource_key",
        "canonical_resource_key",
        "common_dir_resource_key",
        "objects_resource_key",
        "origin_main_ref_resource_key",
    )
    return bool(
        evidence.get("schema_version") == 1
        and evidence.get("kind") in {
            "grabowski_runtime_deploy_origin_main_fetch_effect",
            "grabowski_runtime_deploy_origin_main_refresh_fetch_effect",
        }
        and evidence.get("expected_head") == expected_head
        and evidence.get("effect_observed") is True
        and isinstance(evidence.get("canonical_repository"), str)
        and str(evidence.get("canonical_repository")).startswith("/")
        and isinstance(evidence.get("previous_head"), str)
        and re.fullmatch(r"[0-9a-f]{40}", evidence.get("previous_head", "")) is not None
        and isinstance(evidence.get("previous_origin_main"), str)
        and re.fullmatch(r"[0-9a-f]{40}", evidence.get("previous_origin_main", "")) is not None
        and (
            evidence.get("previous_branch") is None
            or isinstance(evidence.get("previous_branch"), str)
        )
        and isinstance(evidence.get("owner_id"), str)
        and bool(evidence.get("owner_id"))
        and all(
            isinstance(evidence.get(k), str) and bool(evidence.get(k))
            for k in resource_fields
        )
        and isinstance(fetch, dict)
        and set(fetch) == {"returncode", "timed_out"}
        and fetch.get("returncode") == 0
        and fetch.get("timed_out") is False
        and isinstance(target_object, dict)
        and set(target_object) == {"before_fetch_present", "after_fetch_commit"}
        and target_object.get("before_fetch_present") is False
        and target_object.get("after_fetch_commit") == expected_head
        and isinstance(public, dict)
        and set(public) == {"before_fetch"}
        and public.get("before_fetch") == expected_head
        and evidence.get("evidence_sha256") == sha256_json(material)
    )


def _runtime_deploy_origin_main_refresh_effect_evidence_valid(
    evidence: Any,
    *,
    expected_head: str,
) -> bool:
    fields = {
        "schema_version",
        "kind",
        "canonical_repository",
        "expected_head",
        "previous_head",
        "previous_branch",
        "previous_origin_main",
        "observed_origin_main",
        "owner_id",
        "operation_resource_key",
        "canonical_resource_key",
        "common_dir_resource_key",
        "objects_resource_key",
        "origin_main_ref_resource_key",
        "fetch",
        "update_ref",
        "public_github_main",
        "effect_observed",
        "evidence_sha256",
    }
    if not isinstance(evidence, dict) or set(evidence) != fields:
        return False
    material = {
        key: value
        for key, value in evidence.items()
        if key != "evidence_sha256"
    }
    fetch = evidence.get("fetch")
    update_ref = evidence.get("update_ref")
    public = evidence.get("public_github_main")
    resource_fields = (
        "operation_resource_key",
        "canonical_resource_key",
        "common_dir_resource_key",
        "objects_resource_key",
        "origin_main_ref_resource_key",
    )
    return bool(
        evidence.get("schema_version") == 1
        and evidence.get("kind")
        == "grabowski_runtime_deploy_origin_main_refresh_effect"
        and evidence.get("expected_head") == expected_head
        and evidence.get("observed_origin_main") == expected_head
        and evidence.get("effect_observed") is True
        and isinstance(evidence.get("canonical_repository"), str)
        and str(evidence.get("canonical_repository")).startswith("/")
        and isinstance(evidence.get("previous_head"), str)
        and re.fullmatch(r"[0-9a-f]{40}", evidence.get("previous_head", "")) is not None
        and isinstance(evidence.get("previous_origin_main"), str)
        and re.fullmatch(r"[0-9a-f]{40}", evidence.get("previous_origin_main", ""))
        is not None
        and (
            evidence.get("previous_branch") is None
            or isinstance(evidence.get("previous_branch"), str)
        )
        and isinstance(evidence.get("owner_id"), str)
        and bool(evidence.get("owner_id"))
        and all(
            isinstance(evidence.get(key), str) and bool(evidence.get(key))
            for key in resource_fields
        )
        and isinstance(fetch, dict)
        and set(fetch) == {"returncode", "timed_out"}
        and fetch.get("returncode") == 0
        and fetch.get("timed_out") is False
        and isinstance(update_ref, dict)
        and set(update_ref) == {"returncode", "timed_out", "reported_success"}
        and (
            update_ref.get("returncode") is None
            or (
                isinstance(update_ref.get("returncode"), int)
                and not isinstance(update_ref.get("returncode"), bool)
            )
        )
        and isinstance(update_ref.get("timed_out"), bool)
        and isinstance(update_ref.get("reported_success"), bool)
        and update_ref.get("reported_success")
        == (
            update_ref.get("timed_out") is False
            and update_ref.get("returncode") == 0
        )
        and isinstance(public, dict)
        and set(public) == {"before_fetch", "after_fetch"}
        and public.get("before_fetch") == expected_head
        and public.get("after_fetch") == expected_head
        and evidence.get("evidence_sha256") == sha256_json(material)
    )


def _runtime_deploy_rootbroker_authority_evidence_valid(
    evidence: Any,
    *,
    expected_head: str,
) -> bool:
    fields = {
        "schema_version",
        "kind",
        "expected_head",
        "outcome",
        "attested_head",
        "effect_started",
        "request_id",
        "reference_sha256",
        "evidence_sha256",
    }
    if not isinstance(evidence, dict) or set(evidence) != fields:
        return False
    material = {
        key: value
        for key, value in evidence.items()
        if key != "evidence_sha256"
    }
    attested_head = evidence.get("attested_head")
    request_id = evidence.get("request_id")
    reference_sha256 = evidence.get("reference_sha256")
    return bool(
        evidence.get("schema_version") == 1
        and evidence.get("kind")
        == "grabowski_runtime_deploy_rootbroker_authority_effect"
        and evidence.get("expected_head") == expected_head
        and isinstance(evidence.get("outcome"), str)
        and bool(evidence.get("outcome"))
        and evidence.get("effect_started") is True
        and attested_head == expected_head
        and (
            request_id is None
            or (isinstance(request_id, str) and 0 < len(request_id) <= 256)
        )
        and (
            reference_sha256 is None
            or (
                isinstance(reference_sha256, str)
                and re.fullmatch(r"[0-9a-f]{64}", reference_sha256) is not None
            )
        )
        and evidence.get("evidence_sha256") == sha256_json(material)
    )


def _runtime_deploy_auto_source_effect_evidence_valid(
    evidence: Any,
    *,
    expected_head: str,
) -> bool:
    fields = {
        "schema_version",
        "kind",
        "expected_head",
        "repository",
        "owner_id",
        "generation",
        "path_resource_key",
        "source_identity_sha256",
        "lifecycle_checkout_key",
        "uncertainty_fence_id",
        "uncertainty_evidence_sha256",
        "effect_observed",
        "evidence_sha256",
    }
    if not isinstance(evidence, dict) or set(evidence) != fields:
        return False
    repository = evidence.get("repository")
    owner_id = evidence.get("owner_id")
    generation = evidence.get("generation")
    material = {
        key: value
        for key, value in evidence.items()
        if key != "evidence_sha256"
    }
    return bool(
        evidence.get("schema_version") == 1
        and evidence.get("kind")
        == "grabowski_runtime_deploy_auto_source_effect"
        and evidence.get("expected_head") == expected_head
        and isinstance(repository, str)
        and repository.startswith("/")
        and isinstance(owner_id, str)
        and isinstance(generation, str)
        and re.fullmatch(r"[0-9a-f]{12}", generation) is not None
        and owner_id
        == f"runtime-deploy-source:{expected_head[:12]}:{generation}"
        and evidence.get("path_resource_key") == f"path:{repository}"
        and isinstance(evidence.get("source_identity_sha256"), str)
        and re.fullmatch(
            r"[0-9a-f]{64}", evidence["source_identity_sha256"]
        )
        is not None
        and isinstance(evidence.get("lifecycle_checkout_key"), str)
        and re.fullmatch(
            r"[0-9a-f]{64}", evidence["lifecycle_checkout_key"]
        )
        is not None
        and isinstance(evidence.get("uncertainty_fence_id"), str)
        and re.fullmatch(r"[0-9a-f]{32}", evidence["uncertainty_fence_id"])
        is not None
        and isinstance(evidence.get("uncertainty_evidence_sha256"), str)
        and re.fullmatch(
            r"[0-9a-f]{64}", evidence["uncertainty_evidence_sha256"]
        )
        is not None
        and evidence.get("effect_observed") is True
        and evidence.get("evidence_sha256") == sha256_json(material)
    )


def _runtime_deploy_local_mutation_evidence_valid(
    evidence: Any,
    *,
    expected_job_prefix: str,
    expected_head: str,
) -> bool:
    if _runtime_deploy_pending_unit_promotion_valid(
        evidence,
        expected_job_prefix=expected_job_prefix,
    ):
        return True
    if _runtime_deploy_stale_pending_reconciliation_valid(
        evidence,
        expected_job_prefix=expected_job_prefix,
    ):
        return True
    if _runtime_deploy_origin_main_refresh_evidence_valid(
        evidence,
        expected_head=expected_head,
    ):
        return True
    if _runtime_deploy_origin_main_fetch_effect_evidence_valid(
        evidence,
        expected_head=expected_head,
    ):
        return True
    if _runtime_deploy_origin_main_refresh_effect_evidence_valid(
        evidence,
        expected_head=expected_head,
    ):
        return True
    if _runtime_deploy_rootbroker_authority_evidence_valid(
        evidence,
        expected_head=expected_head,
    ):
        return True
    if _runtime_deploy_auto_source_effect_evidence_valid(
        evidence,
        expected_head=expected_head,
    ):
        return True
    if not isinstance(evidence, dict) or set(evidence) != {
        "schema_version",
        "kind",
        "effects",
        "evidence_sha256",
    }:
        return False
    if (
        evidence.get("schema_version") != 1
        or evidence.get("kind")
        != "grabowski_runtime_deploy_local_mutation_bundle"
    ):
        return False
    effects = evidence.get("effects")
    if not isinstance(effects, list) or not 2 <= len(effects) <= 5:
        return False
    expected_order = {
        "grabowski_runtime_deploy_pending_unit_promotion": -1,
        "grabowski_runtime_deploy_stale_pending_reconciliation": 0,
        # Object import precedes the separate origin/main ref update. They
        # can both occur in one legitimate schedule attempt and must preserve
        # two individually checked, digest-bound mutation receipts. The two
        # alternative refresh representations remain mutually exclusive.
        "grabowski_runtime_deploy_origin_main_fetch_effect": -2,
        # A target object can disappear after early admission leases close.
        # Ref-refresh may then legitimately import the same OID only after
        # pending-unit promotion / stale index reconciliation.
        "grabowski_runtime_deploy_origin_main_refresh_fetch_effect": 1,
        "grabowski_runtime_deploy_origin_main_refresh": 2,
        "grabowski_runtime_deploy_origin_main_refresh_effect": 2,
        "grabowski_runtime_deploy_rootbroker_authority_effect": 3,
        "grabowski_runtime_deploy_auto_source_effect": 4,
    }
    observed_order: list[int] = []
    for effect in effects:
        kind = effect.get("kind") if isinstance(effect, dict) else None
        order = expected_order.get(kind)
        if order is None:
            return False
        observed_order.append(order)
        if kind == "grabowski_runtime_deploy_pending_unit_promotion":
            valid = _runtime_deploy_pending_unit_promotion_valid(
                effect,
                expected_job_prefix=expected_job_prefix,
            )
        elif kind == "grabowski_runtime_deploy_stale_pending_reconciliation":
            valid = _runtime_deploy_stale_pending_reconciliation_valid(
                effect,
                expected_job_prefix=expected_job_prefix,
            )
        elif kind == "grabowski_runtime_deploy_origin_main_refresh":
            valid = _runtime_deploy_origin_main_refresh_evidence_valid(
                effect,
                expected_head=expected_head,
            )
        elif kind in {
            "grabowski_runtime_deploy_origin_main_fetch_effect",
            "grabowski_runtime_deploy_origin_main_refresh_fetch_effect",
        }:
            valid = _runtime_deploy_origin_main_fetch_effect_evidence_valid(
                effect,
                expected_head=expected_head,
            )
        elif kind == "grabowski_runtime_deploy_origin_main_refresh_effect":
            valid = _runtime_deploy_origin_main_refresh_effect_evidence_valid(
                effect,
                expected_head=expected_head,
            )
        elif kind == "grabowski_runtime_deploy_rootbroker_authority_effect":
            valid = _runtime_deploy_rootbroker_authority_evidence_valid(
                effect,
                expected_head=expected_head,
            )
        else:
            valid = _runtime_deploy_auto_source_effect_evidence_valid(
                effect,
                expected_head=expected_head,
            )
        if not valid:
            return False
    if observed_order != sorted(set(observed_order)):
        return False
    material = {
        key: value
        for key, value in evidence.items()
        if key != "evidence_sha256"
    }
    return evidence.get("evidence_sha256") == sha256_json(material)


def _runtime_deploy_local_mutation_uncertainty_evidence_valid(
    evidence: Any, *, expected_job_prefix: str, expected_head: str,
) -> bool:
    """Recognize a hash-bound possible Git effect without claiming it succeeded."""
    del expected_job_prefix
    fields = {
        "schema_version", "kind", "expected_head", "previous_origin_main",
        "operation_resource_key", "status", "effect_may_have_started",
        "evidence_sha256",
    }
    if not isinstance(evidence, dict) or set(evidence) != fields:
        return False
    material = {k: v for k, v in evidence.items() if k != "evidence_sha256"}
    resource = evidence.get("operation_resource_key")
    return bool(
        type(evidence.get("schema_version")) is int
        and evidence["schema_version"] == 1
        and evidence.get("kind") == "grabowski_runtime_deploy_admission_target_fetch_attempt"
        and evidence.get("expected_head") == expected_head
        and isinstance(expected_head, str)
        and re.fullmatch(r"[0-9a-f]{40}", expected_head) is not None
        and isinstance(evidence.get("previous_origin_main"), str)
        and re.fullmatch(r"[0-9a-f]{40}", evidence["previous_origin_main"]) is not None
        and isinstance(resource, str)
        and resource.startswith("repo:/")
        and resource.endswith(":operation:runtime-deploy-origin-main-refresh")
        and len(resource) <= 4096
        and evidence.get("status") == "outcome_unknown"
        and evidence.get("effect_may_have_started") is True
        and evidence.get("evidence_sha256") == sha256_json(material)
    )


def _runtime_deploy_schedule_errors(
    schedule: Any,
    *,
    expected_head: str,
    expected_delay_seconds: int,
    expected_argv_sha256: str,
    expected_job_root: str,
    expected_job_prefix: str,
    expected_source_identity_sha256: str,
) -> list[str]:
    if not isinstance(schedule, dict):
        return ["runtime_deploy_scheduler_returned_non_object"]
    errors: list[str] = []
    if schedule.get("scheduled") is not True:
        errors.append("runtime_deploy_not_scheduled")
    if schedule.get("expected_head") != expected_head:
        errors.append("runtime_deploy_schedule_head_mismatch")
    already_scheduled = schedule.get("already_scheduled")
    if not isinstance(already_scheduled, bool):
        errors.append("runtime_deploy_schedule_reuse_state_missing")
    if schedule.get("requested_delay_seconds") != expected_delay_seconds:
        errors.append("runtime_deploy_schedule_requested_delay_mismatch")
    effective_delay_seconds = schedule.get("delay_seconds")
    if isinstance(effective_delay_seconds, bool) or not isinstance(effective_delay_seconds, int):
        errors.append("runtime_deploy_schedule_effective_delay_invalid")
    elif not RUNTIME_DEPLOY_MIN_DELAY_SECONDS <= effective_delay_seconds <= RUNTIME_DEPLOY_MAX_DELAY_SECONDS:
        errors.append("runtime_deploy_schedule_effective_delay_invalid")
    elif already_scheduled is False and effective_delay_seconds != expected_delay_seconds:
        errors.append("runtime_deploy_schedule_delay_mismatch")
    unit = schedule.get("unit")
    unit_pattern = rf"{re.escape(expected_job_prefix)}[0-9a-f]{{12}}"
    if not isinstance(unit, str) or re.fullmatch(unit_pattern, unit) is None:
        errors.append("runtime_deploy_schedule_unit_missing_or_unbound")
    argv_sha256 = schedule.get("argv_sha256")
    if not isinstance(argv_sha256, str) or re.fullmatch(r"[0-9a-f]{64}", argv_sha256) is None:
        errors.append("runtime_deploy_schedule_argv_hash_missing_or_invalid")
    elif argv_sha256 != expected_argv_sha256:
        errors.append("runtime_deploy_schedule_argv_hash_mismatch")
    if schedule.get("source_identity_sha256") != expected_source_identity_sha256:
        errors.append("runtime_deploy_schedule_source_identity_mismatch")
    if schedule.get("reused_across_source_identity") is True:
        errors.append("runtime_deploy_schedule_reused_across_source_identity")
    effective_source_identity_sha256 = schedule.get("effective_source_identity_sha256")
    if (
        effective_source_identity_sha256 is not None
        and effective_source_identity_sha256 != expected_source_identity_sha256
    ):
        errors.append("runtime_deploy_schedule_effective_source_identity_mismatch")
    source_identity = schedule.get("source_identity")
    if not isinstance(source_identity, dict) or source_identity.get("identity_sha256") != expected_source_identity_sha256:
        errors.append("runtime_deploy_schedule_source_identity_missing_or_unbound")
    if schedule.get("expected_connector_disconnect") is not True:
        errors.append("runtime_deploy_disconnect_contract_missing")
    if schedule.get("status_tool") != "grabowski_job_status":
        errors.append("runtime_deploy_status_tool_missing")
    if schedule.get("logs_tool") != "grabowski_job_logs":
        errors.append("runtime_deploy_logs_tool_missing")
    local_mutation_evidence = schedule.get("local_mutation_evidence")
    if (
        local_mutation_evidence is not None
        and not _runtime_deploy_local_mutation_evidence_valid(
            local_mutation_evidence,
            expected_job_prefix=expected_job_prefix,
            expected_head=expected_head,
        )
    ):
        errors.append("runtime_deploy_schedule_local_mutation_evidence_invalid")
    path_values: dict[str, Path] = {}
    for key in ("metadata_path", "stdout_path", "stderr_path"):
        value = schedule.get(key)
        if not isinstance(value, str) or not value.startswith("/"):
            errors.append(f"runtime_deploy_{key}_missing_or_unbound")
            continue
        path_values[key] = Path(value)
    if isinstance(unit, str) and len(path_values) == 3:
        expected_names = {
            "metadata_path": "metadata.json",
            "stdout_path": "stdout.log",
            "stderr_path": "stderr.log",
        }
        expected_parent = Path(expected_job_root) / unit
        if any(path.parent != expected_parent for path in path_values.values()):
            errors.append("runtime_deploy_schedule_paths_not_bound_to_unit")
        for key, expected_name in expected_names.items():
            if path_values[key].name != expected_name:
                errors.append(f"runtime_deploy_{key}_filename_invalid")
    return errors



def _run_captain_runtime_deploy(
    action: dict[str, Any],
    parameters: dict[str, Any],
) -> dict[str, Any]:
    expected_head = _runtime_deploy_expected_head(parameters)
    delay_seconds = _runtime_deploy_delay_seconds(parameters)
    target = action["target"]
    execution_result: dict[str, Any] = {
        "action": "runtime-deploy",
        "adapter": target.get("adapter"),
        "target": target,
        "expected_head": expected_head,
        "delay_seconds": delay_seconds,
        "execution_attempted": False,
        "execution_invoked": False,
        "command_returned": False,
        "remote_mutation_observed": False,
        "local_mutation_observed": False,
        "preflight_passed": False,
        "verification_passed": False,
        "verification_scope": "schedule-registration",
        "deployment_completion_verified": False,
    }
    source_repository, source_lease_owner_id = _runtime_deploy_source_parameters(
        parameters
    )
    target_errors = _captain_runtime_deploy_target_errors(action, parameters)
    if target_errors:
        execution_result["preflight_errors"] = target_errors
        execution_result["verification_error"] = "; ".join(target_errors)
        return execution_result
    review_pr = parameters.get("release_review_pr")
    from grabowski_self_deploy import (
        DeploySchedulePreEffectRefusal,
        _accepted_captain_origin_matches,
        _require_release_source_admission,
    )
    if review_pr is not None and (type(review_pr) is not int or review_pr <= 0):
        execution_result["preflight_errors"] = ["release_review_pr_invalid"]
        execution_result["verification_error"] = (
            "runtime deploy refused: release_review_pr must be a positive integer"
        )
        return execution_result
    if review_pr is None:
        # A missing review id is valid only for a server-proven non-critical
        # documentation/already-serving delta. Unknown/critical releases block
        # before any deployment preflight or local effect.
        try:
            noncritical = _require_release_source_admission(
                expected_head, captain_preview=True,
            )
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            execution_result["preflight_errors"] = [
                f"release_review_pr_required:{type(exc).__name__}"
            ]
            execution_result["verification_error"] = (
                "runtime deploy refused: critical or unknown source requires an "
                "authenticated review PR and Captain action"
            )
            return execution_result
        if (
            not isinstance(noncritical, dict)
            or noncritical.get("critical_release_source") is not False
            or noncritical.get("independent_review_required") is not False
            or noncritical.get("status") not in {
                "already-serving-exact-source", "non-runtime-documentation",
            }
        ):
            execution_result["preflight_errors"] = ["release_review_pr_required"]
            execution_result["verification_error"] = (
                "runtime deploy refused: no proven noncritical source exemption"
            )
            return execution_result
    elif not _accepted_captain_origin_matches(expected_head, review_pr):
        execution_result["preflight_errors"] = ["accepted_captain_action_origin_missing"]
        execution_result["verification_error"] = (
            "runtime deploy refused before scheduling: no authenticated "
            "accepted Captain action origin"
        )
        return execution_result
    try:
        preflight = (
            _runtime_deploy_self_preflight(expected_head)
            if source_repository is None
            else _runtime_deploy_self_preflight(
                expected_head,
                source_repository,
                source_lease_owner_id,
            )
        )
    except (GripPreflightError, OSError, RuntimeError, ValueError) as exc:
        execution_result["preflight_errors"] = [str(exc)]
        execution_result["verification_error"] = (
            "runtime deploy preflight failed; deployment not scheduled: "
            f"{exc}"
        )
        return execution_result
    execution_result["preflight"] = preflight
    execution_result["preflight_passed"] = True
    try:
        # A positive release-review record is not a direct scheduler
        # capability. Only this Captain-dispatched call may hold the short
        # in-process scope after all Captain authority gates have passed.
        review_pr = parameters.get("release_review_pr")
        if type(review_pr) is int and review_pr > 0:
            from grabowski_self_deploy import _captain_release_scope

            release_scope = _captain_release_scope(expected_head, review_pr)
        else:
            from contextlib import nullcontext

            release_scope = nullcontext()
        with release_scope:
            # Scope enter revalidates R3/CI/identity and may refuse before
            # any schedule invocation. Do not classify that as an unknown job.
            execution_result["execution_invoked"] = True
            execution_result["execution_attempted"] = True
            schedule = (
                _runtime_deploy_self_schedule(expected_head, delay_seconds)
                if source_repository is None
                else _runtime_deploy_self_schedule(
                    expected_head,
                    delay_seconds,
                    source_repository,
                    source_lease_owner_id,
                )
            )
        execution_result["command_returned"] = True
    except (RuntimeDeployPreEffectRefusal, DeploySchedulePreEffectRefusal) as exc:
        local_mutation_evidence = getattr(exc, "local_mutation_evidence", None)
        if local_mutation_evidence is None:
            execution_result["execution_invoked"] = False
            execution_result["execution_attempted"] = False
        elif _runtime_deploy_local_mutation_evidence_valid(
            local_mutation_evidence,
            expected_job_prefix=str(preflight.get("job_prefix") or ""),
            expected_head=expected_head,
        ):
            execution_result["local_mutation_observed"] = True
            execution_result["local_mutation_evidence"] = dict(local_mutation_evidence)
        else:
            execution_result["local_mutation_outcome_unknown"] = True
            execution_result["mutation_outcome_unknown"] = True
            if _runtime_deploy_local_mutation_uncertainty_evidence_valid(
                local_mutation_evidence,
                expected_job_prefix=str(preflight.get("job_prefix") or ""),
                expected_head=expected_head,
            ):
                execution_result["local_mutation_uncertainty_evidence"] = dict(
                    local_mutation_evidence
                )
        execution_result["pre_effect_refusal"] = True
        execution_result["definitely_not_scheduled"] = True
        execution_result["verification_error"] = (
            "runtime deploy scheduling refused before job registration: " + str(exc)
        )
        return execution_result
    except Exception as exc:
        execution_result["runner_exception"] = (
            f"{type(exc).__name__}: {_bounded_command_output(str(exc), limit=512)}"
        )
        local_mutation_evidence = getattr(exc, "local_mutation_evidence", None)
        expected_job_prefix = str(preflight.get("job_prefix") or "")
        if _runtime_deploy_local_mutation_evidence_valid(
            local_mutation_evidence,
            expected_job_prefix=expected_job_prefix,
            expected_head=expected_head,
        ):
            execution_result["local_mutation_observed"] = True
            execution_result["local_mutation_evidence"] = dict(
                local_mutation_evidence
            )
        elif _runtime_deploy_local_mutation_uncertainty_evidence_valid(
            local_mutation_evidence,
            expected_job_prefix=expected_job_prefix,
            expected_head=expected_head,
        ):
            execution_result["local_mutation_uncertainty_evidence"] = dict(
                local_mutation_evidence
            )
        execution_result["mutation_outcome_unknown"] = True
        execution_result["local_mutation_outcome_unknown"] = True
        execution_result["verification_error"] = (
            "runtime deploy scheduling raised an exception; a job may already "
            "have been registered"
        )
        return execution_result
    execution_result["schedule"] = schedule
    returned_local_mutation_evidence = (
        schedule.get("local_mutation_evidence")
        if isinstance(schedule, dict)
        else None
    )
    if (
        returned_local_mutation_evidence is not None
        and _runtime_deploy_local_mutation_evidence_valid(
            returned_local_mutation_evidence,
            expected_job_prefix=str(preflight.get("job_prefix") or ""),
            expected_head=expected_head,
        )
    ):
        execution_result["local_mutation_observed"] = True
        execution_result["local_mutation_evidence"] = dict(
            returned_local_mutation_evidence
        )
    try:
        source_readback = _runtime_deploy_self_schedule_source_preflight(
            schedule,
            expected_head,
        )
    except (GripPreflightError, OSError, RuntimeError, ValueError) as exc:
        message = (
            "runtime deploy schedule source readback failed after scheduling: "
            f"{exc}"
        )
        execution_result["post_verify_errors"] = [message]
        execution_result["mutation_outcome_unknown"] = True
        execution_result["local_mutation_outcome_unknown"] = True
        execution_result["verification_error"] = message
        return execution_result
    execution_result["source_readback"] = source_readback
    effective_delay = schedule.get("delay_seconds") if isinstance(schedule, dict) else None
    expected_schedule_hash = (
        _runtime_deploy_self_expected_argv_sha256(
            {**preflight, **source_readback},
            expected_head,
            effective_delay,
        )
        if isinstance(effective_delay, int) and not isinstance(effective_delay, bool)
        else ""
    )
    schedule_errors = _runtime_deploy_schedule_errors(
        schedule,
        expected_head=expected_head,
        expected_delay_seconds=delay_seconds,
        expected_argv_sha256=expected_schedule_hash,
        expected_job_root=str(preflight["job_root"]),
        expected_job_prefix=str(preflight["job_prefix"]),
        expected_source_identity_sha256=str(
            source_readback["source_identity_sha256"]
        ),
    )
    if schedule_errors:
        execution_result["post_verify_errors"] = schedule_errors
        execution_result["mutation_outcome_unknown"] = True
        execution_result["local_mutation_outcome_unknown"] = True
        execution_result["verification_error"] = "; ".join(schedule_errors)
        return execution_result
    execution_result["deployment_scheduled"] = True
    execution_result["scheduled_unit"] = schedule["unit"]
    execution_result["already_scheduled"] = schedule["already_scheduled"]
    execution_result["new_job_registered"] = not schedule["already_scheduled"]
    local_mutation_evidence = schedule.get("local_mutation_evidence")
    execution_result["local_mutation_observed"] = (
        not schedule["already_scheduled"] or local_mutation_evidence is not None
    )
    if local_mutation_evidence is not None:
        execution_result["local_mutation_evidence"] = dict(local_mutation_evidence)
    execution_result["verification_passed"] = True
    execution_result["next_verification"] = {
        "status_tool": schedule["status_tool"],
        "logs_tool": schedule["logs_tool"],
        "unit": schedule["unit"],
        "expected_head": expected_head,
        "source_identity_sha256": source_readback["source_identity_sha256"],
    }
    execution_result["non_claims"] = [
        "schedule verification does not claim that the delayed deployment has completed",
        "remote_mutation_observed refers to deployment completion, not local durable-job registration",
        "runtime identity must be checked after the connector reconnects",
    ]
    return execution_result

def _run_runtime_refresh_lease_release(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    import grabowski_resources as resources

    target_sha256 = parameters.get("target_sha256")
    result_sha256 = parameters.get("result_sha256")
    if (
        not isinstance(target_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", target_sha256) is None
        or not isinstance(result_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", result_sha256) is None
    ):
        _check(
            receipt,
            "canonical-terminal-receipt",
            "fail",
            "target_sha256 and result_sha256 must be lowercase SHA-256 values",
        )
        raise GripPreflightError("runtime-refresh receipt digests are invalid")
    try:
        output = resources.grabowski_runtime_refresh_lease_release(
            target_sha256=target_sha256,
            result_sha256=result_sha256,
        )
    except (ValueError, PermissionError, resources.nonconflict.NonConflictDenied) as exc:
        _check(receipt, "canonical-terminal-receipt", "fail", str(exc))
        return {
            "receipt_status": "blocked",
            "decision": "blocked",
            "blocked_reasons": ["runtime_refresh_lease_release_rejected"],
            "error": str(exc),
        }
    terminal = output.get("terminal_evidence")
    resources_bound = output.get("resource_keys")

    def _canonical_runtime_refresh_resource_key(value: object) -> bool:
        if not isinstance(value, str):
            return False
        resource_kind = value.split(":", 1)[0] if ":" in value else ""
        if resource_kind not in {"path", "service"}:
            return False
        try:
            return resources.normalize_resource_key(value) == value
        except ValueError:
            return False

    exact_binding = (
        isinstance(resources_bound, list)
        and bool(resources_bound)
        and resources_bound == sorted(set(resources_bound))
        and all(
            _canonical_runtime_refresh_resource_key(item) for item in resources_bound
        )
    )
    resource_count = len(resources_bound) if isinstance(resources_bound, list) else 0
    retained = output.get("retained", [])
    absent_count = (
        sum(
            1
            for item in retained
            if isinstance(item, dict) and item.get("reason") == "already_absent"
        )
        if isinstance(retained, list)
        else 0
    )
    harmful_retained = (
        [
            item
            for item in retained
            if not isinstance(item, dict) or item.get("reason") != "already_absent"
        ]
        if isinstance(retained, list)
        else [retained]
    )
    complete = (
        output.get("state") == "complete"
        and not retained
        or output.get("state") == "no_change"
        and absent_count == resource_count
        and not harmful_retained
    )
    replay_ready = (
        complete
        and resource_count > 0
        and len(output.get("released", [])) + absent_count == resource_count
    )
    _check(
        receipt,
        "canonical-terminal-receipt",
        "pass" if isinstance(terminal, dict) else "fail",
        str(terminal.get("result_sha256") if isinstance(terminal, dict) else "missing"),
    )
    _check(
        receipt,
        "exact-intent-resource-binding",
        "pass" if exact_binding else "fail",
        f"resources={len(resources_bound) if isinstance(resources_bound, list) else 'invalid'}",
    )
    _check(
        receipt,
        "unchanged-owner-release",
        "pass" if complete else "fail",
        f"released={len(output.get('released', []))}; harmful_retained={len(harmful_retained)}",
    )
    _check(
        receipt,
        "idempotent-reacquire-ready",
        "pass" if replay_ready else "fail",
        f"released_or_absent={len(output.get('released', [])) + len(output.get('already_absent', []))}",
    )
    if not (isinstance(terminal, dict) and exact_binding and complete and replay_ready):
        return {
            **output,
            "receipt_status": "failed",
            "error": "runtime-refresh lease release returned an incomplete post-state",
        }
    return {**output, "receipt_status": "passed"}

def _run_task_attention_decision(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    import grabowski_task_attention

    try:
        output = grabowski_task_attention.record_decision(parameters)
    except grabowski_task_attention.TaskAttentionInputError as exc:
        raise GripPreflightError(str(exc)) from exc
    except grabowski_task_attention.TaskAttentionConflictError as exc:
        _check(receipt, "current-task-outcome-bound", "fail", str(exc))
        return {
            "receipt_status": "blocked",
            "decision": "blocked",
            "blocked_reasons": ["attention_decision_conflict"],
            "error": str(exc),
        }
    except (
        grabowski_task_attention.TaskAttentionIntegrityError,
        grabowski_task_attention.TaskAttentionError,
        OSError,
    ) as exc:
        _check(receipt, "current-task-outcome-bound", "fail", type(exc).__name__)
        raise GripActionError("task attention decision evidence is invalid or unavailable") from exc
    _check(receipt, "current-task-outcome-bound", "pass", output["outcome_receipt_sha256"])
    _check(receipt, "create-only-decision", "pass", output["file_sha256"])
    _check(
        receipt,
        "idempotent-replay",
        "pass",
        "replayed" if output["replayed"] else "created",
    )
    _check(receipt, "task-store-unchanged", "pass", output["task_binding"]["argv_sha256"])
    return {**output, "receipt_status": "passed"}


def _run_task_attention_reconciliation(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    import grabowski_task_attention

    try:
        output = grabowski_task_attention.reconcile_attention(parameters)
    except grabowski_task_attention.TaskAttentionInputError as exc:
        raise GripPreflightError(str(exc)) from exc
    except (grabowski_task_attention.TaskAttentionError, OSError) as exc:
        raise GripActionError("task attention reconciliation failed closed") from exc
    _check(
        receipt,
        "bounded-task-snapshot",
        "pass",
        f"returned={output['pagination']['returned']};total={output['total_attention']}",
    )
    _check(
        receipt,
        "decision-evidence-validated",
        "pass",
        sha256_json(output["records"]),
    )
    _check(
        receipt,
        "conservative-classification",
        "pass",
        sha256_json(output["classification_counts"]),
    )
    _check(receipt, "no-probes-or-mutation", "pass", "read_only_task_snapshot_and_receipts")
    return {**output, "receipt_status": "passed"}


def _run_task_closeout_archive(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    import grabowski_task_attention

    try:
        output = grabowski_task_attention.execute_closeout_archive(parameters)
    except grabowski_task_attention.TaskAttentionInputError as exc:
        raise GripPreflightError(str(exc)) from exc
    except grabowski_task_attention.TaskAttentionConflictError as exc:
        _check(receipt, "closeout-ready", "fail", str(exc))
        return {
            "receipt_status": "blocked",
            "decision": "blocked",
            "blocked_reasons": ["task_closeout_archive_conflict"],
            "error": str(exc),
        }
    except (
        grabowski_task_attention.TaskAttentionIntegrityError,
        grabowski_task_attention.TaskAttentionError,
        OSError,
    ) as exc:
        _check(receipt, "archive-effect-receipt", "fail", type(exc).__name__)
        raise GripActionError("task closeout archive failed closed") from exc
    _check(receipt, "closeout-ready", "pass", output["closeout"]["closeout_state"])
    _check(
        receipt,
        "retention-revalidated",
        "pass",
        str(output.get("retention_boundary_unix", "already-archived")),
    )
    archive_segment = output.get("archive_segment")
    if isinstance(archive_segment, dict):
        archive_detail = str(archive_segment.get("manifest_sha256"))
    else:
        archive_detail = "existing-projection-readback"
    _check(receipt, "archive-effect-receipt", "pass", archive_detail)
    _check(
        receipt,
        "projection-readback",
        "pass",
        str(output["projection"]["projection_sha256"]),
    )
    release = output.get("resource_release", {})
    release_status = release.get("status") if isinstance(release, dict) else None
    if release_status not in {"released", "not_required"}:
        _check(
            receipt,
            "exact-resource-leases-released",
            "fail",
            str(release_status or "unknown"),
        )
        return {**output, "receipt_status": "failed"}
    _check(
        receipt,
        "exact-resource-leases-released",
        "pass",
        str(release_status),
    )
    return {**output, "receipt_status": "passed"}


def _run_operator_obligation_open(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    try:
        output = grabowski_operator_obligation.open_obligation(parameters)
    except grabowski_operator_obligation.OperatorObligationInputError as exc:
        raise GripPreflightError(str(exc)) from exc
    except grabowski_operator_obligation.OperatorObligationConflictError as exc:
        _check(receipt, "durable_open", "fail", str(exc))
        return {
            "receipt_status": "blocked",
            "decision": "blocked",
            "blocked_reasons": ["obligation_id_conflict"],
            "error": str(exc),
        }
    except grabowski_operator_obligation.OperatorObligationError as exc:
        raise GripActionError(str(exc)) from exc
    _check(receipt, "durable_open", "pass", output["open_file_sha256"])
    _check(receipt, "acceptance_bound", "pass", output["material_sha256"])
    _check(receipt, "response_remains_open", "pass", "response_may_end=false")
    return {**output, "receipt_status": "passed"}


def _run_operator_obligation_list(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    try:
        output = grabowski_operator_obligation.list_obligations(parameters)
    except grabowski_operator_obligation.OperatorObligationInputError as exc:
        raise GripPreflightError(str(exc)) from exc
    except grabowski_operator_obligation.OperatorObligationError as exc:
        raise GripActionError(str(exc)) from exc
    _check(receipt, "bounded_list", "pass", f"record_count={output['record_count']}")
    _check(
        receipt,
        "origin_filter",
        "pass",
        f"repo={output['repo_filter'] is not None}; thread={output['thread_id_filter'] is not None}",
    )
    _check(
        receipt,
        "continuation_attention",
        "warn" if output["attention_required"] else "pass",
        output["recommended_next_action"],
    )
    return {**output, "receipt_status": "passed"}


def _run_operator_obligation_status(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    if set(parameters) != {"obligation_id"}:
        raise GripPreflightError("operator-obligation-status accepts only obligation_id")
    try:
        output = grabowski_operator_obligation.status_obligation(parameters["obligation_id"])
    except grabowski_operator_obligation.OperatorObligationInputError as exc:
        raise GripPreflightError(str(exc)) from exc
    except FileNotFoundError as exc:
        _check(receipt, "obligation_exists", "fail", "obligation record not found")
        return {
            "receipt_status": "blocked",
            "decision": "blocked",
            "blocked_reasons": ["obligation_not_found"],
            "error": str(exc),
        }
    except grabowski_operator_obligation.OperatorObligationError as exc:
        raise GripActionError(str(exc)) from exc
    _check(receipt, "integrity_bound_read", "pass", output["open_file_sha256"])
    _check(
        receipt,
        "continuation_decision",
        "pass",
        f"state={output['state']}; response_may_end={str(output['response_may_end']).lower()}",
    )
    _check(
        receipt,
        "no_completion_inference",
        "pass",
        f"work_complete={str(output['work_complete']).lower()}",
    )
    return {**output, "receipt_status": "passed"}


def _run_operator_obligation_evidence_assess(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    mode = parameters.get("mode")
    try:
        if mode == "exact":
            if set(parameters) != {"mode", "obligation_id"}:
                raise GripPreflightError("exact evidence assessment requires only mode and obligation_id")
            output = grabowski_operator_obligation_evidence.assess_obligation(
                parameters["obligation_id"]
            )
        elif mode == "sample":
            if set(parameters) - {"mode", "limit"}:
                raise GripPreflightError("sample evidence assessment accepts only mode and optional limit")
            output = grabowski_operator_obligation_evidence.sample_completed(
                parameters.get("limit", grabowski_operator_obligation_evidence.MIN_ROLLOUT_SAMPLE)
            )
        elif mode == "prepare":
            if set(parameters) != {"mode", "acceptance_id", "source", "selectors"}:
                raise GripPreflightError(
                    "prepare evidence assessment requires exactly mode, acceptance_id, source, and selectors"
                )
            output = grabowski_operator_obligation_evidence.prepare_evidence(
                parameters["acceptance_id"],
                parameters["source"],
                parameters["selectors"],
            )
        else:
            raise GripPreflightError("mode must be exact, sample, or prepare")
    except grabowski_operator_obligation_evidence.EvidenceAssessmentError as exc:
        raise GripPreflightError(str(exc)) from exc
    except grabowski_operator_obligation.OperatorObligationInputError as exc:
        raise GripPreflightError(str(exc)) from exc
    except FileNotFoundError as exc:
        _check(receipt, "bounded_assessment", "fail", "obligation record not found")
        return {
            "receipt_status": "blocked",
            "decision": "blocked",
            "blocked_reasons": ["obligation_not_found"],
            "error": str(exc),
        }
    except grabowski_operator_obligation.OperatorObligationError as exc:
        raise GripActionError(str(exc)) from exc
    _check(receipt, "read_only_shadow", "pass", f"mode={mode}")
    digest = (
        output.get("assessment_sha256")
        or output.get("sample_sha256")
        or output.get("preparation_sha256")
    )
    if not _is_sha256_hex(digest):
        raise GripActionError("evidence assessment lacks a canonical SHA-256 digest")
    _check(receipt, "bounded_assessment", "pass", digest)
    _check(
        receipt,
        "no_completion_authority",
        "pass",
        "assessment does not mutate or establish operator-obligation completion",
    )
    return {**output, "receipt_status": "passed"}


def _run_operator_obligation_resolve(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    dispatch_parameters = dict(parameters)
    try:
        current = grabowski_operator_obligation.status_obligation(
            dispatch_parameters.get("obligation_id")
        )
    except grabowski_operator_obligation.OperatorObligationInputError as exc:
        raise GripPreflightError(str(exc)) from exc
    except FileNotFoundError as exc:
        _check(receipt, "open_and_close_binding", "fail", "obligation record not found")
        return {
            "receipt_status": "blocked",
            "decision": "blocked",
            "blocked_reasons": ["obligation_not_found"],
            "error": str(exc),
        }
    except grabowski_operator_obligation.OperatorObligationError as exc:
        raise GripActionError(str(exc)) from exc

    requested_disposition = dispatch_parameters.get("disposition")
    existing_disposition = current.get("resolution_disposition")
    stored_terminal_replay = False
    if existing_disposition in {"resolved", "superseded"}:
        if requested_disposition != existing_disposition:
            _check(
                receipt,
                "create_only_resolution",
                "fail",
                "terminal resolution already exists",
            )
            return {
                "receipt_status": "blocked",
                "decision": "blocked",
                "blocked_reasons": ["resolution_conflict"],
                "error": "operator obligation already has a terminal resolution",
            }
        stored_terminal_replay = True
    output = None

    if output is None:
        terminal_disposition = requested_disposition in {"resolved", "superseded"}
        if stored_terminal_replay:
            stored_observation = current.get("resolution_delegation_observation") or {}
            if not isinstance(stored_observation, dict):
                raise GripActionError("stored terminal delegation observation is invalid")
            if stored_observation:
                dispatch_parameters["delegation_observation"] = stored_observation
                stored_receipt = {
                    "source": "receipt",
                    "reference": (
                        f"delegation:{stored_observation['kind']}:"
                        f"{stored_observation['id']}"
                    ),
                    "sha256": stored_observation["observation_receipt_sha256"],
                }
                evidence = list(dispatch_parameters.get("evidence") or [])
                if stored_receipt not in evidence:
                    evidence.append(stored_receipt)
                dispatch_parameters["evidence"] = evidence
            _check(
                receipt,
                "delegation_terminal_observation",
                "pass",
                "stored_resolution_replay",
            )
        elif current.get("state") == "delegated" and terminal_disposition:
            delegation = current.get("delegation")
            delegation_request = {
                "kind": delegation.get("kind")
                if isinstance(delegation, dict)
                else None,
                "id": delegation.get("id")
                if isinstance(delegation, dict)
                else None,
            }
            try:
                terminal_observation = _operator_delegation_terminal_observation(
                    delegation_request
                )
            except (GripPreflightError, OSError, RuntimeError, ValueError) as exc:
                _check(receipt, "delegation_terminal_observation", "fail", str(exc))
                return {
                    "receipt_status": "blocked",
                    "decision": "blocked",
                    "blocked_reasons": ["delegation_not_terminal_or_unverifiable"],
                    "error": str(exc),
                    "continuation_required": True,
                    "response_may_end": False,
                    "work_complete": False,
                }
            dispatch_parameters["delegation_observation"] = terminal_observation
            evidence = list(dispatch_parameters.get("evidence") or [])
            evidence.append(
                {
                    "source": "receipt",
                    "reference": (
                        f"delegation:{terminal_observation['kind']}:"
                        f"{terminal_observation['id']}"
                    ),
                    "sha256": terminal_observation[
                        "observation_receipt_sha256"
                    ],
                }
            )
            dispatch_parameters["evidence"] = evidence
            _check(
                receipt,
                "delegation_terminal_observation",
                "pass",
                terminal_observation["observation_receipt_sha256"],
            )
        else:
            _check(
                receipt,
                "delegation_terminal_observation",
                "pass",
                "not_applicable",
            )
        try:
            output = grabowski_operator_obligation.resolve_obligation(
                dispatch_parameters
            )
        except grabowski_operator_obligation.OperatorObligationInputError as exc:
            raise GripPreflightError(str(exc)) from exc
        except FileNotFoundError as exc:
            _check(
                receipt,
                "open_and_close_binding",
                "fail",
                "obligation record not found",
            )
            return {
                "receipt_status": "blocked",
                "decision": "blocked",
                "blocked_reasons": ["obligation_not_found"],
                "error": str(exc),
            }
        except grabowski_operator_obligation.OperatorObligationConflictError as exc:
            _check(receipt, "create_only_resolution", "fail", str(exc))
            return {
                "receipt_status": "blocked",
                "decision": "blocked",
                "blocked_reasons": ["resolution_conflict"],
                "error": str(exc),
            }
        except grabowski_operator_obligation.OperatorObligationError as exc:
            raise GripActionError(str(exc)) from exc

    _check(
        receipt,
        "open_and_close_binding",
        "pass",
        f"open={output['open_file_sha256']}; close={output['close_file_sha256']}",
    )
    _check(
        receipt,
        "resolution_evidence_bound",
        "pass",
        output["resolution_file_sha256"],
    )
    _check(
        receipt,
        "create_only_resolution",
        "pass",
        "created" if output["created"] else "replayed",
    )
    _check(
        receipt,
        "attention_projection",
        "warn" if output["continuation_required"] else "pass",
        f"attention_class={output['attention_class']}; disposition={output['resolution_disposition']}",
    )
    return {**output, "receipt_status": "passed"}


def _observe_operator_systemd_job(identifier: str) -> dict[str, Any]:
    import grabowski_operator_core as operator

    return operator.grabowski_job_status(identifier)


def _observe_operator_task(identifier: str) -> dict[str, Any]:
    import grabowski_tasks as tasks

    return tasks.grabowski_task_status(identifier)


def _observe_operator_workspace(identifier: str) -> dict[str, Any]:
    import grabowski_agent_workspace as workspace

    return workspace.grabowski_agent_workspace_status(identifier)


def _operator_delegation_observation(value: Any) -> dict[str, str]:
    if not isinstance(value, dict) or set(value) != {"kind", "id"}:
        raise GripPreflightError("delegated close requires delegation with exactly kind and id")
    kind = value.get("kind")
    identifier = value.get("id")
    if not isinstance(identifier, str) or not identifier.strip():
        raise GripPreflightError("delegation.id must be a non-empty string")
    identifier = identifier.strip()

    observation_tool: str
    live_status: str
    identity_material: dict[str, Any]
    if kind == "systemd_job":
        observation_tool = "grabowski_job_status"
        observed = _observe_operator_systemd_job(identifier)
        if not isinstance(observed, dict):
            raise GripPreflightError("delegation observation returned a non-object")
        live_status = str(observed.get("final_status") or "")
        metadata = observed.get("metadata")
        metadata = metadata if isinstance(metadata, dict) else {}
        identity_material = {
            "kind": kind,
            "id": identifier,
            "unit": observed.get("unit"),
            "job_id": metadata.get("job_id"),
            "origin_sha256": metadata.get("origin_sha256"),
            "argv_sha256": metadata.get("argv_sha256"),
            "status": live_status,
        }
        if live_status not in {"launch_submitted", "running"}:
            raise GripPreflightError(
                f"delegated systemd job is not live: status={live_status or 'unknown'}"
            )
        for field in ("unit", "job_id", "origin_sha256", "argv_sha256"):
            if not isinstance(identity_material[field], str) or not identity_material[field]:
                raise GripPreflightError(f"delegated systemd job observation lacks {field}")
        if not _is_sha256_hex(identity_material["origin_sha256"]):
            raise GripPreflightError("delegated systemd job origin receipt is invalid")
        if not _is_sha256_hex(identity_material["argv_sha256"]):
            raise GripPreflightError("delegated systemd job argv identity is invalid")
    elif kind == "grabowski_task":
        observation_tool = "grabowski_task_status"
        observed = _observe_operator_task(identifier)
        if not isinstance(observed, dict):
            raise GripPreflightError("delegation observation returned a non-object")
        live_status = str(observed.get("state") or "")
        identity_material = {
            "kind": kind,
            "id": identifier,
            "task_id": observed.get("task_id"),
            "unit": observed.get("unit"),
            "attempt": observed.get("attempt"),
            "argv_sha256": observed.get("argv_sha256"),
            "updated_at_unix": observed.get("updated_at_unix"),
            "status": live_status,
        }
        if live_status not in {"launching", "running"}:
            raise GripPreflightError(
                f"delegated Grabowski task is not live: status={live_status or 'unknown'}"
            )
        if identity_material["task_id"] != identifier:
            raise GripPreflightError("delegated Grabowski task identity mismatch")
        if not isinstance(identity_material["unit"], str) or not identity_material["unit"]:
            raise GripPreflightError("delegated Grabowski task unit is missing")
        if not isinstance(identity_material["attempt"], int) or isinstance(identity_material["attempt"], bool):
            raise GripPreflightError("delegated Grabowski task attempt is invalid")
        if not _is_sha256_hex(identity_material["argv_sha256"]):
            raise GripPreflightError("delegated Grabowski task argv identity is invalid")
        if not isinstance(identity_material["updated_at_unix"], int) or isinstance(identity_material["updated_at_unix"], bool):
            raise GripPreflightError("delegated Grabowski task observation time is invalid")
    elif kind == "agent_workspace":
        observation_tool = "grabowski_agent_workspace_status"
        observed = _observe_operator_workspace(identifier)
        if not isinstance(observed, dict):
            raise GripPreflightError("delegation observation returned a non-object")
        raw_tasks = observed.get("tasks")
        raw_tasks = raw_tasks if isinstance(raw_tasks, dict) else {}
        task_states: dict[str, dict[str, Any]] = {}
        active_roles: list[str] = []
        for role in ("writer", "tests", "review"):
            task = raw_tasks.get(role)
            task = task if isinstance(task, dict) else {}
            state = str(task.get("state") or "")
            task_states[role] = {
                "task_id": task.get("task_id"),
                "state": state,
                "terminal": task.get("terminal"),
            }
            if state in {"launching", "running"}:
                active_roles.append(role)
        live_status = "running"
        identity_material = {
            "kind": kind,
            "id": identifier,
            "workspace_id": observed.get("workspace_id"),
            "creation_state": observed.get("creation_state"),
            "expected_base_head": observed.get("expected_base_head"),
            "closed": observed.get("closed"),
            "writer_terminal_failure": observed.get("writer_terminal_failure"),
            "active_roles": active_roles,
            "tasks": task_states,
            "status": live_status,
        }
        if identity_material["workspace_id"] != identifier:
            raise GripPreflightError("delegated workspace identity mismatch")
        if identity_material["creation_state"] != "ready":
            raise GripPreflightError("delegated workspace is not ready")
        if identity_material["closed"] is not False:
            raise GripPreflightError("delegated workspace is already closed or its state is unclear")
        if identity_material["writer_terminal_failure"] is True:
            raise GripPreflightError("delegated workspace has a terminal writer failure")
        if not active_roles:
            raise GripPreflightError("delegated workspace has no live role task")
        expected_base_head = identity_material["expected_base_head"]
        if not isinstance(expected_base_head, str) or _normalize_40_sha(expected_base_head) is None:
            raise GripPreflightError("delegated workspace base identity is invalid")
    else:
        raise GripPreflightError("delegation.kind must be systemd_job, grabowski_task, or agent_workspace")

    observed_at = utc_now()
    identity_sha256 = sha256_json(identity_material)
    delegation_material = {
        "kind": str(kind),
        "id": identifier,
        "observation_tool": observation_tool,
        "status": live_status,
        "observed_at": observed_at,
        "identity_sha256": identity_sha256,
    }
    return {
        **delegation_material,
        "observation_receipt_sha256": sha256_json(delegation_material),
    }


def _operator_delegation_terminal_observation(value: Any) -> dict[str, str]:
    if not isinstance(value, dict) or set(value) != {"kind", "id"}:
        raise GripPreflightError(
            "delegated resolution requires delegation with exactly kind and id"
        )
    kind = value.get("kind")
    identifier = value.get("id")
    if not isinstance(identifier, str) or not identifier.strip():
        raise GripPreflightError("delegation.id must be a non-empty string")
    identifier = identifier.strip()

    observation_tool: str
    terminal_status: str
    identity_material: dict[str, Any]
    if kind == "systemd_job":
        observation_tool = "grabowski_job_status"
        observed = _observe_operator_systemd_job(identifier)
        if not isinstance(observed, dict):
            raise GripPreflightError("delegation observation returned a non-object")
        terminal_status = str(observed.get("final_status") or "")
        if terminal_status not in {
            "completed",
            "succeeded",
            "failed",
            "timed_out",
            "signalled",
            "terminated_unclear",
        }:
            raise GripPreflightError(
                f"delegated systemd job is not terminal: status={terminal_status or 'unknown'}"
            )
        metadata = observed.get("metadata")
        metadata = metadata if isinstance(metadata, dict) else {}
        finalization = observed.get("finalization_receipt")
        finalization = finalization if isinstance(finalization, dict) else {}
        identity_material = {
            "kind": kind,
            "id": identifier,
            "unit": observed.get("unit"),
            "job_id": metadata.get("job_id"),
            "origin_sha256": metadata.get("origin_sha256"),
            "argv_sha256": metadata.get("argv_sha256"),
            "final_status": terminal_status,
            "finalization_receipt_sha256": finalization.get("receipt_sha256"),
        }
        expected_job_id = identifier.removeprefix("grabowski-job-")
        if (
            identity_material["unit"] != identifier
            or identity_material["job_id"] != expected_job_id
        ):
            raise GripPreflightError("delegated systemd job identity mismatch")
        for field in ("origin_sha256", "argv_sha256"):
            if not _is_sha256_hex(identity_material[field]):
                raise GripPreflightError(
                    f"delegated systemd job {field} is invalid"
                )
        finalization_receipt = identity_material["finalization_receipt_sha256"]
        if finalization_receipt is not None and not _is_sha256_hex(
            finalization_receipt
        ):
            raise GripPreflightError(
                "delegated systemd job finalization receipt is invalid"
            )
    elif kind == "grabowski_task":
        observation_tool = "grabowski_task_status"
        observed = _observe_operator_task(identifier)
        if not isinstance(observed, dict):
            raise GripPreflightError("delegation observation returned a non-object")
        terminal_status = str(observed.get("state") or "")
        if terminal_status not in {
            "completed",
            "failed",
            "cancelled",
            "timed_out",
            "signalled",
        }:
            raise GripPreflightError(
                f"delegated Grabowski task is not terminal: status={terminal_status or 'unknown'}"
            )
        identity_material = {
            "kind": kind,
            "id": identifier,
            "task_id": observed.get("task_id"),
            "unit": observed.get("unit"),
            "attempt": observed.get("attempt"),
            "argv_sha256": observed.get("argv_sha256"),
            "terminalization_sha256": observed.get("terminalization_sha256"),
            "lifecycle_receipt_sha256": observed.get("lifecycle_receipt_sha256"),
            "updated_at_unix": observed.get("updated_at_unix"),
            "status": terminal_status,
        }
        if identity_material["task_id"] != identifier:
            raise GripPreflightError("delegated Grabowski task identity mismatch")
        if not isinstance(identity_material["unit"], str) or not identity_material["unit"]:
            raise GripPreflightError("delegated Grabowski task unit is missing")
        if not isinstance(identity_material["attempt"], int) or isinstance(
            identity_material["attempt"], bool
        ):
            raise GripPreflightError("delegated Grabowski task attempt is invalid")
        for field in (
            "argv_sha256",
            "terminalization_sha256",
            "lifecycle_receipt_sha256",
        ):
            if not _is_sha256_hex(identity_material[field]):
                raise GripPreflightError(
                    f"delegated Grabowski task {field} is invalid"
                )
        if not isinstance(identity_material["updated_at_unix"], int) or isinstance(
            identity_material["updated_at_unix"], bool
        ):
            raise GripPreflightError(
                "delegated Grabowski task observation time is invalid"
            )
    elif kind == "agent_workspace":
        observation_tool = "grabowski_agent_workspace_status"
        observed = _observe_operator_workspace(identifier)
        if not isinstance(observed, dict):
            raise GripPreflightError("delegation observation returned a non-object")
        raw_tasks = observed.get("tasks")
        raw_tasks = raw_tasks if isinstance(raw_tasks, dict) else {}
        task_states: dict[str, dict[str, Any]] = {}
        active_roles: list[str] = []
        for role in ("writer", "tests", "review"):
            task = raw_tasks.get(role)
            task = task if isinstance(task, dict) else {}
            state = str(task.get("state") or "")
            task_states[role] = {
                "task_id": task.get("task_id"),
                "state": state,
                "terminal": task.get("terminal"),
            }
            if state in {"launching", "running"}:
                active_roles.append(role)
        if observed.get("workspace_id") != identifier:
            raise GripPreflightError("delegated workspace identity mismatch")
        if observed.get("closed") is not True or active_roles:
            raise GripPreflightError("delegated workspace is not terminal")
        terminal_status = "closed"
        identity_material = {
            "kind": kind,
            "id": identifier,
            "workspace_id": observed.get("workspace_id"),
            "creation_state": observed.get("creation_state"),
            "expected_base_head": observed.get("expected_base_head"),
            "closed": observed.get("closed"),
            "writer_terminal_failure": observed.get("writer_terminal_failure"),
            "tasks": task_states,
            "status": terminal_status,
        }
        expected_base_head = identity_material["expected_base_head"]
        if not isinstance(expected_base_head, str) or _normalize_40_sha(
            expected_base_head
        ) is None:
            raise GripPreflightError(
                "delegated workspace base identity is invalid"
            )
    else:
        raise GripPreflightError(
            "delegation.kind must be systemd_job, grabowski_task, or agent_workspace"
        )

    observed_at = utc_now()
    identity_sha256 = sha256_json(identity_material)
    observation_material = {
        "kind": str(kind),
        "id": identifier,
        "observation_tool": observation_tool,
        "status": terminal_status,
        "observed_at": observed_at,
        "identity_sha256": identity_sha256,
    }
    return {
        **observation_material,
        "observation_receipt_sha256": sha256_json(observation_material),
    }


def _revalidate_operator_obligation_systemic_convergence(
    dispatch_parameters: dict[str, Any],
    runner: CommandRunner,
) -> dict[str, Any] | None:
    if dispatch_parameters.get("outcome") != "completed":
        return None
    obligation_id = dispatch_parameters.get("obligation_id")
    if not isinstance(obligation_id, str):
        return None
    replay_classification = (
        grabowski_operator_obligation.exact_completion_replay_classification(
            dispatch_parameters
        )
    )
    if replay_classification is not None:
        return replay_classification
    classification = grabowski_operator_obligation.validate_completion_classification(
        dispatch_parameters.get("closure_classification"),
        obligation_id=obligation_id,
    )
    if classification.get("convergence_required") is not True:
        return classification
    assess_parameters = {
        "request_path": classification["request_path"],
        "expected_request_sha256": classification["request_sha256"],
        "expected_protocol_head": classification["protocol_head"],
    }
    try:
        live_output = grabowski_convergence.assess(assess_parameters, runner)
    except (
        grabowski_convergence.ConvergenceInputError,
        grabowski_convergence.ConvergenceExecutionError,
    ) as exc:
        raise grabowski_operator_obligation.OperatorObligationCompletionClassificationError(
            f"systemic convergence live revalidation failed: {exc}"
        ) from exc
    live_receipt_output = {
        **live_output,
        "receipt_status": (
            "passed" if live_output.get("closure_allowed") is True else "blocked"
        ),
    }
    if (
        live_output.get("closure_allowed") is not True
        or live_output.get("decision") != "allow_closure"
    ):
        raise grabowski_operator_obligation.OperatorObligationCompletionClassificationError(
            "systemic convergence is no longer terminally closed at close time"
        )
    if sha256_json(live_receipt_output) != classification["output_sha256"]:
        raise grabowski_operator_obligation.OperatorObligationCompletionClassificationError(
            "systemic convergence live output differs from the supplied convergence receipt"
        )
    return classification


def _run_operator_obligation_close(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec
    dispatch_parameters = dict(parameters)
    if dispatch_parameters.get("outcome") == "delegated":
        try:
            dispatch_parameters["delegation"] = _operator_delegation_observation(
                dispatch_parameters.get("delegation")
            )
        except (GripPreflightError, OSError, RuntimeError, ValueError) as exc:
            _check(receipt, "delegation_live_observation", "fail", str(exc))
            return {
                "receipt_status": "blocked",
                "decision": "blocked",
                "blocked_reasons": ["delegation_not_live_or_unverifiable"],
                "error": str(exc),
                "continuation_required": True,
                "response_may_end": False,
                "work_complete": False,
            }
        _check(
            receipt,
            "delegation_live_observation",
            "pass",
            dispatch_parameters["delegation"]["observation_receipt_sha256"],
        )
    else:
        _check(receipt, "delegation_live_observation", "skip", "outcome is not delegated")
    if dispatch_parameters.get("outcome") != "completed":
        _check(receipt, "completion_classification", "skip", "outcome is not completed")
        _check(receipt, "systemic_convergence_gate", "skip", "outcome is not completed")
    try:
        replay_classification = None
        if dispatch_parameters.get("outcome") == "completed":
            replay_classification = (
                grabowski_operator_obligation.exact_completion_replay_classification(
                    dispatch_parameters
                )
            )
        if replay_classification is None:
            _revalidate_operator_obligation_systemic_convergence(
                dispatch_parameters,
                runner,
            )
        archive_result = {
            "status": "not_applicable",
            "archived_count": 0,
            "archived_sha256s": [],
            "skipped_count": 0,
        }
        if dispatch_parameters.get("outcome") == "completed":
            if replay_classification is not None:
                archive_result = {
                    "status": "exact_close_replay",
                    "archived_count": 0,
                    "archived_sha256s": [],
                    "skipped_count": 0,
                }
            else:
                archive_result = grabowski_operator_obligation_evidence.archive_close_github_evidence(
                    dispatch_parameters.get("evidence")
                )
        output = grabowski_operator_obligation.close_obligation(dispatch_parameters)
    except grabowski_operator_obligation_evidence.EvidenceAssessmentError as exc:
        _check(receipt, "durable_github_evidence", "fail", str(exc))
        return {
            "receipt_status": "blocked",
            "decision": "blocked",
            "blocked_reasons": ["durable_github_evidence_unavailable"],
            "error": str(exc),
            "continuation_required": True,
            "response_may_end": False,
            "work_complete": False,
        }
    except grabowski_operator_obligation.OperatorObligationCompletionClassificationError as exc:
        _check(receipt, "completion_classification", "fail", str(exc))
        _check(receipt, "systemic_convergence_gate", "fail", str(exc))
        return {
            "receipt_status": "blocked",
            "decision": "blocked",
            "blocked_reasons": ["completion_classification_invalid"],
            "error": str(exc),
            "continuation_required": True,
            "response_may_end": False,
            "work_complete": False,
            "convergence_gate_outcome": "blocked",
        }
    except grabowski_operator_obligation.OperatorObligationInputError as exc:
        raise GripPreflightError(str(exc)) from exc
    except FileNotFoundError as exc:
        _check(receipt, "open_binding", "fail", "obligation open record not found")
        return {
            "receipt_status": "blocked",
            "decision": "blocked",
            "blocked_reasons": ["obligation_not_found"],
            "error": str(exc),
        }
    except grabowski_operator_obligation.OperatorObligationConflictError as exc:
        _check(receipt, "create_only_close", "fail", str(exc))
        return {
            "receipt_status": "blocked",
            "decision": "blocked",
            "blocked_reasons": ["terminal_close_conflict"],
            "error": str(exc),
        }
    except grabowski_operator_obligation.OperatorObligationError as exc:
        raise GripActionError(str(exc)) from exc
    _check(receipt, "open_binding", "pass", output["open_file_sha256"])
    _check(
        receipt,
        "durable_github_evidence",
        "pass" if archive_result.get("archived_count", 0) else "skip",
        (
            f"archived={archive_result.get('archived_count', 0)};"
            f"status={archive_result.get('status')}"
        ),
    )
    if dispatch_parameters.get("outcome") == "completed":
        classification = output.get("completion_classification")
        if not isinstance(classification, dict):
            raise GripActionError("completed obligation close did not return completion classification")
        _check(
            receipt,
            "completion_classification",
            "pass",
            f"reason={classification.get('reason')}; convergence_required={str(classification.get('convergence_required')).lower()}",
        )
        if classification.get("convergence_required") is True:
            _check(
                receipt,
                "systemic_convergence_gate",
                "pass",
                str(classification.get("convergence_receipt_sha256", "")),
            )
        else:
            _check(
                receipt,
                "systemic_convergence_gate",
                "skip",
                "process_only completion explicitly makes no systemic-convergence claim",
            )
    _check(receipt, "terminal_shape", "pass", output["state"])
    _check(receipt, "create_only_close", "pass", output["close_file_sha256"])
    _check(
        receipt,
        "response_end_decision",
        "pass",
        f"response_may_end={str(output['response_may_end']).lower()}; work_complete={str(output['work_complete']).lower()}",
    )
    return {**output, "receipt_status": "passed"}


def _run_captain_preflight(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    if "prepare_pr_settlement" in parameters:
        raise GripPreflightError("use captain-settlement-prepare for GitHub-backed request preparation")
    return grabowski_grip_orchestration.run_captain_preflight(sys.modules[__name__], spec, parameters, receipt, runner)


def _run_captain_settlement_prepare(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
    github_runner: GithubRunner,
) -> dict[str, Any]:
    from grabowski_mcp import _normalize_captain_transport_integer_fields

    return grabowski_grip_orchestration.prepare_captain_pr_settlement(
        sys.modules[__name__], spec,
        _normalize_captain_transport_integer_fields(parameters),
        receipt, runner, github_runner,
    )


# The authenticated Captain-run path, not a caller-supplied digest or the
# general operator actor, owns issuance after *all* action gates pass.
# Tickets are Python object identities and can be consumed exactly once.
_CAPTAIN_ACCEPTED_RUNTIME_TICKETS: dict[object, tuple[str, int, str]] = {}

# The MCP admission frontdoor issues this origin *after* session policy and
# durable Captain intent audit succeed. A generic server-signed operator actor,
# a caller-hashable PR payload or valid R3 alone never constitutes acceptance.
_SERVER_CAPTAIN_INGRESS: ContextVar[tuple[object, str, str, str] | None] = ContextVar(
    "grabowski_server_captain_ingress", default=None
)
_SERVER_CAPTAIN_INGRESS_ACTIVE: set[object] = set()
# Consuming an MCP dispatch must be atomic across copied ContextVars, sibling
# threads and nested Captain calls. The server ingress authorizes one ticket,
# not an arbitrary number of later Captain origins from that same context.
_SERVER_CAPTAIN_INGRESS_CLAIM_LOCK = threading.Lock()
# A non-serializable, single-use ticket is minted by the accepted MCP dispatch,
# not by this contextmanager from hashable actor/audit metadata.
_CAPTAIN_MCP_INGRESS_TICKETS: dict[object, tuple[str, str, str]] = {}


@contextmanager
def _server_captain_dispatch_scope(
    parameters: dict[str, Any],
    server_actor_identity: dict[str, Any],
    intent_audit: dict[str, Any],
    *,
    mcp_ticket: object | None = None,
) -> Iterator[None]:
    """Server-only ingress, never serialized as user-controlled parameters."""
    actor = grabowski_merge_guard.verify_server_runtime_actor_identity(
        server_actor_identity
    )
    audit_digest = (
        intent_audit.get("audit_record_sha256")
        if isinstance(intent_audit, dict)
        and intent_audit.get("audit_chain_valid") is True
        else None
    )
    if not _is_hex_sha(audit_digest, lengths=(64,)):
        raise GripPreflightError(
            "accepted Captain dispatch requires server intent audit"
        )
    request_digest = grabowski_merge_guard.captain_request_sha256(parameters)
    # An internal caller can invent an audit-looking mapping and request its
    # own generic signed actor identity. Only the actual server-frontdoor
    # accepted action may mint a ticket, once, for this exact request.
    if type(mcp_ticket) is not object:
        raise GripPreflightError(
            "accepted Captain MCP ingress ticket is missing"
        )
    issued = _CAPTAIN_MCP_INGRESS_TICKETS.pop(mcp_ticket, None)
    if issued != (
        actor["identity_sha256"], request_digest, audit_digest
    ):
        raise GripPreflightError(
            "accepted Captain MCP ingress ticket is invalid or already consumed"
        )
    marker = object()
    with _SERVER_CAPTAIN_INGRESS_CLAIM_LOCK:
        _SERVER_CAPTAIN_INGRESS_ACTIVE.add(marker)
    reset = _SERVER_CAPTAIN_INGRESS.set((
        marker, actor["identity_sha256"], request_digest, audit_digest
    ))
    try:
        yield
    finally:
        _SERVER_CAPTAIN_INGRESS.reset(reset)
        with _SERVER_CAPTAIN_INGRESS_CLAIM_LOCK:
            _SERVER_CAPTAIN_INGRESS_ACTIVE.discard(marker)


def _server_captain_dispatch_admitted(parameters: dict[str, Any]) -> bool:
    scope = _SERVER_CAPTAIN_INGRESS.get()
    if not isinstance(scope, tuple) or len(scope) != 4:
        return False
    try:
        if scope[0] not in _SERVER_CAPTAIN_INGRESS_ACTIVE:
            return False
        actor = grabowski_merge_guard.verify_server_runtime_actor_identity(
            parameters.get("_server_runtime_actor_identity")
        )
        request_digest = grabowski_merge_guard.captain_request_sha256(parameters)
    except (TypeError, ValueError):
        return False
    return bool(
        scope[1] == actor["identity_sha256"]
        and scope[2] == request_digest
        and _is_hex_sha(scope[3], lengths=(64,))
    )


def _claim_server_captain_ingress_once(parameters: dict[str, Any]) -> bool:
    """Consume the authenticated ingress before issuing a runtime origin.

    ContextVar snapshots carry the marker, but cannot claim it twice. This
    check and the shared-set removal are performed under a single lock.
    """
    with _SERVER_CAPTAIN_INGRESS_CLAIM_LOCK:
        if not _server_captain_dispatch_admitted(parameters):
            return False
        scope = _SERVER_CAPTAIN_INGRESS.get()
        assert scope is not None
        _SERVER_CAPTAIN_INGRESS_ACTIVE.remove(scope[0])
        return True


def _consume_accepted_runtime_ticket(
    ticket: object | None,
    expected_head: str,
    release_review_pr: int,
    execution_intent_sha256: str,
) -> bool:
    if ticket is None:
        return False
    try:
        recorded = _CAPTAIN_ACCEPTED_RUNTIME_TICKETS.pop(ticket, None)
    except TypeError:
        return False
    return recorded == (
        expected_head, release_review_pr, execution_intent_sha256
    )


def _run_captain_run(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
    github_runner: GithubRunner,
) -> dict[str, Any]:
    import grabowski_resources as resources
    from contextlib import nullcontext

    # Only an authenticated accepted Captain invocation can mint an ephemeral
    # release origin. The real Captain executor independently repeats every
    # gate before it dispatches; a preview, CI, R3 record, or ordinary
    # operator action is never a release capability.
    origin = nullcontext()
    ticket: object | None = None
    try:
        actions = _captain_actions(parameters)
        if (
            len(actions) == 1
            and actions[0]["action"] == "runtime-deploy"
            and parameters.get("allow_execution") is True
            and type(parameters.get("release_review_pr")) is int
            and parameters["release_review_pr"] > 0
        ):
            gates, _projection = _captain_authority_gates(parameters, actions)
            intent, errors = _captain_execution_intent_review(parameters, actions)
            if (
                not _captain_blocked_reasons(gates)
                and not errors
                and _claim_server_captain_ingress_once(parameters)
            ):
                from grabowski_self_deploy import _accepted_captain_runtime_action

                target_head = _runtime_deploy_expected_head(parameters)
                ticket = object()
                _CAPTAIN_ACCEPTED_RUNTIME_TICKETS[ticket] = (
                    target_head,
                    parameters["release_review_pr"],
                    intent["intent_sha256"],
                )
                origin = _accepted_captain_runtime_action(
                    target_head,
                    parameters["release_review_pr"],
                    server_actor_identity=parameters.get(
                        "_server_runtime_actor_identity"
                    ),
                    execution_intent_sha256=intent["intent_sha256"],
                    accepted_dispatch_ticket=ticket,
                )
    except (GripPreflightError, RuntimeError, TypeError, ValueError):
        # No origin is issued on uncertainty. The canonical Captain runner
        # remains responsible for reporting its authoritative gate verdict.
        origin = nullcontext()

    try:
        with origin:
            return grabowski_grip_orchestration.run_captain_run(
                sys.modules[__name__],
                spec,
                parameters,
                receipt,
                runner,
                github_runner,
                resources,
            )
    finally:
        # A blocked/rejected/unknown run can never leave a reusable Captain
        # capability for a later unrelated operator action.
        if ticket is not None:
            _CAPTAIN_ACCEPTED_RUNTIME_TICKETS.pop(ticket, None)


def _run_forrest_server_exit_apply(
    spec: GripSpec,
    parameters: dict[str, Any],
    receipt: Receipt,
    runner: CommandRunner,
) -> dict[str, Any]:
    del spec, runner
    unknown = sorted(parameters)
    if unknown:
        raise GripPreflightError(
            "forrest-server-exit-apply accepts no caller parameters: " + ", ".join(unknown)
        )
    import grabowski_forrest_server_exit

    _check(receipt, "fixed-target-bound", "pass", "commonserver:https:443")
    try:
        output = grabowski_forrest_server_exit.apply()
    except (OSError, PermissionError, RuntimeError, TypeError, ValueError) as exc:
        _check(receipt, "provider-post-readback", "fail", type(exc).__name__)
        raise GripActionError(
            "Forrest server-exit apply failed; fresh Tailscale/port readback is required before any retry"
        ) from exc
    if not isinstance(output, dict) or output.get("ok") is not True:
        _check(receipt, "provider-post-readback", "fail", "invalid-output")
        raise GripActionError("Forrest server-exit apply returned invalid output")
    before = output.get("before") if isinstance(output.get("before"), dict) else {}
    after = output.get("after") if isinstance(output.get("after"), dict) else {}
    pre_route = (before.get("routes") or {}).get("443") == "http://127.0.0.1:18000"
    pre_ports = before.get("port18000Listening") is False and before.get("port18090Listening") is True
    removed = "443" not in (after.get("routes") or {})
    preserved = (after.get("routes") or {}).get("8443") == "http://127.0.0.1:18090"
    post_ports = after.get("port18000Listening") is False and after.get("port18090Listening") is True
    _check(receipt, "forrest-route-precondition", "pass" if pre_route else "fail", "443->18000")
    _check(receipt, "backend-port-precondition", "pass" if pre_ports else "fail", "18000 closed; 18090 open")
    _check(receipt, "https-443-only", "pass" if removed else "fail", "443 absent")
    _check(receipt, "protected-8443-preserved", "pass" if preserved and post_ports else "fail", "8443->18090 unchanged")
    _check(receipt, "provider-post-readback", "pass" if removed and preserved and post_ports else "fail", str(after.get("stateSha256") or "missing"))
    if not all((pre_route, pre_ports, removed, preserved, post_ports)):
        return {
            "receipt_status": "failed",
            "error": "Forrest server-exit apply violated its fixed-target contract",
        }
    return output


_RUNNERS = {
    "repo_orient": _run_repo_orient,
    "pr_check_readiness": _run_pr_check_readiness,
    "worktree_orient": _run_worktree_orient,
    "work_acquire": _run_work_acquire,
    "worktree_ensure": _run_worktree_ensure,
    "worktree_hygiene_reconcile": _run_worktree_hygiene_reconcile,
    "checkout_binding_terminal_preview": _run_checkout_binding_terminal_preview,
    "checkout_binding_terminal_apply": _run_checkout_binding_terminal_apply,
    "checkout_binding_identity_rebind_preview": _run_checkout_binding_identity_rebind_preview,
    "checkout_binding_identity_rebind_apply": _run_checkout_binding_identity_rebind_apply,
    "checkout_owner_handoff_preview": _run_checkout_owner_handoff_preview,
    "checkout_owner_handoff_apply": _run_checkout_owner_handoff_apply,
    "post_merge_sync": _run_post_merge_sync,
    "post_merge_sync_apply": _run_post_merge_sync_apply,
    "situation": _run_situation,
    "scout": _run_scout,
    "runtime_deploy_check": _run_runtime_deploy_check,
    "runtime_refresh_lease_release": _run_runtime_refresh_lease_release,
    "task_attention_decision": _run_task_attention_decision,
    "task_attention_reconciliation": _run_task_attention_reconciliation,
    "task_closeout_archive": _run_task_closeout_archive,
    "bureau_pickup_execute": _run_bureau_pickup_execute,
    "bureau_pickup_status": _run_bureau_pickup_status,
    "bureau_pickup_release": _run_bureau_pickup_release,
    "bureau_pickup_orphan_reconcile": _run_bureau_pickup_orphan_reconcile,
    "browser_semantic_observe": _run_browser_semantic_observe,
    "browser_semantic_act": _run_browser_semantic_act,
    "connector_snapshot_bind": _run_connector_snapshot_bind,
    "reposkop_retirement_surface_observe": _run_reposkop_retirement_surface_observe,
    "n8n_workflow_edge_verify": _run_n8n_workflow_edge_verify,
    "n8n_workflow_edge_apply": _run_n8n_workflow_edge_apply,
    "secret_pty_getpass_probe": _run_secret_pty_getpass_probe,
    "grip_result_readback": _run_grip_result_readback,
    "forrest_server_exit_apply": _run_forrest_server_exit_apply,
    "transport_roundtrip": _run_transport_roundtrip,
    "convergence_assess": _run_convergence_assess,
    "gate_evidence_preflight": _run_gate_evidence_preflight,
    "convergence_state_classify": _run_convergence_state_classify,
    "operator_obligation_open": _run_operator_obligation_open,
    "operator_obligation_list": _run_operator_obligation_list,
    "operator_obligation_status": _run_operator_obligation_status,
    "operator_obligation_evidence_assess": _run_operator_obligation_evidence_assess,
    "operator_obligation_close": _run_operator_obligation_close,
    "operator_obligation_resolve": _run_operator_obligation_resolve,
    "mechanic_loop": _run_mechanic_loop,
    "saga_plan": _run_saga_plan,
    "saga_run": _run_saga_run,
    "saga_settle": _run_saga_settle,
    "saga_external_merge_closeout": _run_saga_external_merge_closeout,
    "captain_preflight": _run_captain_preflight,
    "captain_settlement_prepare": _run_captain_settlement_prepare,
    "captain_run": _run_captain_run,
    "branch_publish": _run_branch_publish,
    "remote_head_materialize": _run_remote_head_materialize,
    "pr_base_converge": _run_pr_base_converge,
    "pr_create_or_update": _run_pr_create_or_update,
    "candidate_integration_ready": _run_candidate_integration_ready,
    "agent_execution_happy_path": _run_agent_execution_happy_path,
}


def run_grip(
    name: str,
    parameters: dict[str, Any] | None = None,
    *,
    allow_mutation: bool = False,
    command_runner: CommandRunner | None = None,
    github_runner: GithubRunner | None = None,
    transport_target_dispatcher: TransportTargetDispatcher | None = None,
    n8n_provider_dispatcher: N8nProviderDispatcher | None = None,
    secret_pty_dispatcher: SecretPtyDispatcher | None = None,
) -> dict[str, Any]:
    parameters = dict(parameters or {})
    spec = GRIP_SPECS.get(name)
    if spec is None:
        fallback = GripSpec(
            name=name,
            version="0",
            summary="unknown grip",
            effect=READ_ONLY,
            required_parameters=(),
            acceptance_ids=(),
            runner="unknown",
        )
        receipt = _new_receipt(fallback, parameters)
        _check(receipt, "known_grip", "fail", f"unknown grip: {name}")
        return _finish(receipt, "blocked", "preflight", {"error": f"unknown grip: {name}"})

    receipt = _new_receipt(spec, parameters)
    _check(receipt, "known_grip", "pass", spec.summary)
    try:
        _require_parameters(spec, parameters)
        _check(receipt, "required_parameters", "pass", ", ".join(spec.required_parameters))
        if spec.effect == MUTATING and not allow_mutation:
            _check(receipt, "mutation_allowed", "fail", "allow_mutation is false")
            output: dict[str, Any] = {
                "error": "mutating grip requires allow_mutation=true",
                "decision": "blocked",
                "blocked_reasons": ["mutation_permission_missing"],
                "requires_allow_mutation": True,
            }
            if spec.name == "captain-run":
                output["authority_contract"] = _captain_authority_contract("captain-run")
            return _finish(receipt, "blocked", "preflight", output)
        _check(receipt, "mutation_allowed", "pass", f"effect={spec.effect}")
        action = _RUNNERS[spec.runner]
        command = command_runner or _default_command_runner
        if spec.uses_github:
            output = action(
                spec,
                parameters,
                receipt,
                command,
                github_runner or _default_github_runner,
            )
        elif spec.runner == "transport_roundtrip":
            output = action(
                spec,
                parameters,
                receipt,
                command,
                transport_target_dispatcher,
            )
        elif spec.runner in {"n8n_workflow_edge_verify", "n8n_workflow_edge_apply"}:
            output = action(
                spec,
                parameters,
                receipt,
                command,
                n8n_provider_dispatcher,
            )
        elif spec.runner == "secret_pty_getpass_probe":
            output = action(
                spec,
                parameters,
                receipt,
                command,
                secret_pty_dispatcher,
            )
        else:
            output = action(spec, parameters, receipt, command)
        final_status = "passed"
        if isinstance(output, dict) and output.get("receipt_status") is not None:
            requested_status = output["receipt_status"]
            if isinstance(requested_status, str) and requested_status in {
                "passed", "blocked", "failed",
            }:
                final_status = requested_status
            else:
                # A requested status outside the closed set is producer drift:
                # never a passed receipt, never an escaping TypeError.
                final_status = "failed"
                _check(
                    receipt,
                    "receipt_status_closed_type",
                    "fail",
                    "action requested a receipt status outside passed/blocked/failed",
                )
        return _finish(receipt, final_status, "action", output)
    except GripPreflightError as exc:
        return _finish(receipt, "blocked", "preflight", {"error": str(exc)})
    except GripActionError as exc:
        return _finish(receipt, "failed", "action", {"error": str(exc)})


def _surface_availability(spec: GripSpec, profile: str) -> dict[str, Any]:
    if spec.name not in GRIP_SURFACE_ALLOWLIST:
        return {
            "available": False,
            "reason": "not exposed by grip surface allowlist",
            "requires_allow_mutation": False,
        }
    if spec.name in GRIP_SURFACE_CAPTAIN_ONLY and profile != "captain":
        return {
            "available": False,
            "reason": f"profile {profile} cannot run captain-only grips",
            "requires_allow_mutation": False,
        }
    if spec.effect == MUTATING and profile not in GRIP_SURFACE_MUTATING_PROFILES:
        return {
            "available": False,
            "reason": f"profile {profile} cannot run mutating grips",
            "requires_allow_mutation": True,
        }
    return {
        "available": True,
        "reason": "allowed by current grip surface profile",
        "requires_allow_mutation": spec.effect == MUTATING,
    }


def _surface_grip_contract(spec: GripSpec, profile: str) -> dict[str, Any]:
    availability = _surface_availability(spec, profile)
    required = ", ".join(spec.required_parameters) or "none"
    return {
        "name": spec.name,
        "version": spec.version,
        "summary": spec.summary,
        "purpose": spec.summary,
        "target": GRIP_SURFACE_TARGETS.get(spec.name, "narrow Grabowski grip target"),
        "scope": "observation only" if spec.effect == READ_ONLY else "bounded write through a named grip runner",
        "effect": spec.effect,
        "effect_class": "read-only" if spec.effect == READ_ONLY else "mutating",
        "risk": GRIP_RISK_LEVELS.get(spec.name, "medium"),
        "recovery_path": GRIP_RECOVERY_PATHS_BY_NAME.get(
            spec.name, GRIP_SURFACE_RECOVERY_PATHS[spec.effect]
        ),
        "preconditions": [
            f"required parameters: {required}",
            *GRIP_CONDITIONAL_PRECONDITIONS.get(spec.name, ()),
            "grip name is present in GRIP_SURFACE_ALLOWLIST",
            f"session capability required: {spec.capability}",
            "mutating grips require allow_mutation=true and an eligible profile",
        ],
        "required_parameters": list(spec.required_parameters),
        "acceptance_ids": list(spec.acceptance_ids),
        "uses_github": spec.uses_github,
        "operation_effect_class": spec.operation_effect_class,
        "operation_class": spec.operation_class,
        "required_capability": spec.capability,
        "operation_lease_parallelism": (
            "merge-disjointness-eligible"
            if spec.operation_effect_class == "publication"
            else "fail-closed-with-merge"
        ),
        "profile": profile,
        "availability": availability,
        "expected_receipt_shape": {
            "kind": GRIP_RECEIPT_KIND,
            "schema_version": GRIP_RECEIPT_SCHEMA_VERSION,
            "required_top_level_fields": [
                "kind",
                "schema_version",
                "grip",
                "parameters_sha256",
                "status",
                "phase",
                "checks",
                "output",
            ],
            "mutating_receipt_contract": "mutating grips must return a blocked, failed or passed receipt; they may not bypass run_grip",
        },
    }


def grip_risk_level(name: str) -> str:
    return GRIP_RISK_LEVELS.get(name, "medium")


def grip_required_capability(name: str) -> str:
    """Return the authority capability for one grip; unknown names stay conservative."""

    spec = GRIP_SPECS.get(name)
    if spec is None:
        return "terminal_execute"
    capability = spec.capability
    if not isinstance(capability, str) or not capability:
        raise RuntimeError(f"grip {name} has an invalid capability contract")
    return capability


def _validate_surface_profile(profile: str) -> str:
    if profile not in GRIP_SURFACE_PROFILES:
        raise GripPreflightError(
            f"unknown grip surface profile: {profile}; expected one of {sorted(GRIP_SURFACE_PROFILES)}"
        )
    return profile


def list_grips(profile: str = "operator") -> list[dict[str, Any]]:
    profile = _validate_surface_profile(profile)
    return [
        _surface_grip_contract(spec, profile)
        for spec in sorted(GRIP_SPECS.values(), key=lambda item: item.name)
        if spec.name in GRIP_SURFACE_ALLOWLIST
    ]


def grip_list(profile: str = "operator") -> dict[str, Any]:
    profile = _validate_surface_profile(profile)
    return {
        "profile": profile,
        "allowlist": sorted(GRIP_SURFACE_ALLOWLIST),
        "grips": list_grips(profile),
        "non_claims": [
            "does not expose generic shell execution",
            "does not grant mutation without allow_mutation",
            "does not replace receipt review",
        ],
    }


def _blocked_surface_receipt(name: str, parameters: dict[str, Any], reason: str) -> dict[str, Any]:
    spec = GripSpec(
        name=name,
        version="0",
        summary="grip surface dispatch rejected",
        effect=READ_ONLY,
        required_parameters=(),
        acceptance_ids=("grip-run-allowlist",),
        runner="surface_reject",
    )
    receipt = _new_receipt(spec, parameters)
    _check(receipt, "surface_allowlist", "fail", reason)
    return _finish(receipt, "blocked", "preflight", {"error": reason})


def _failed_surface_receipt(
    name: str,
    parameters: dict[str, Any],
    reason: str,
) -> dict[str, Any]:
    spec = GRIP_SPECS.get(name)
    if spec is None:
        spec = GripSpec(
            name=name,
            version="0",
            summary="grip surface dispatch failed",
            effect=READ_ONLY,
            required_parameters=(),
            acceptance_ids=("grip-run-allowlist",),
            runner="surface_failure",
        )
    receipt = _new_receipt(spec, parameters)
    _check(receipt, "surface_dispatch", "fail", reason)
    return _finish(receipt, "failed", "action", {"error": reason})


def grip_run(
    name: str,
    parameters: dict[str, Any] | None = None,
    *,
    profile: str = "operator",
    allow_mutation: bool = False,
    command_runner: CommandRunner | None = None,
    github_runner: GithubRunner | None = None,
    transport_target_dispatcher: TransportTargetDispatcher | None = None,
    n8n_provider_dispatcher: N8nProviderDispatcher | None = None,
    secret_pty_dispatcher: SecretPtyDispatcher | None = None,
) -> dict[str, Any]:
    parameters = dict(parameters or {})
    try:
        profile = _validate_surface_profile(profile)
    except GripPreflightError as exc:
        return _blocked_surface_receipt(name, parameters, str(exc))
    spec = GRIP_SPECS.get(name)
    if spec is None or name not in GRIP_SURFACE_ALLOWLIST:
        return _blocked_surface_receipt(name, parameters, f"grip is not exposed by surface allowlist: {name}")
    availability = _surface_availability(spec, profile)
    if not availability["available"]:
        return _blocked_surface_receipt(name, parameters, str(availability["reason"]))
    return run_grip(
        name,
        parameters,
        allow_mutation=allow_mutation,
        command_runner=command_runner,
        github_runner=github_runner,
        transport_target_dispatcher=transport_target_dispatcher,
        n8n_provider_dispatcher=n8n_provider_dispatcher,
        secret_pty_dispatcher=secret_pty_dispatcher,
    )


if __name__ == "__main__":  # pragma: no cover - exercised by durable continuation jobs
    raise SystemExit(_agent_execution_continuation_cli())
