from __future__ import annotations

from contextlib import closing, nullcontext
from datetime import datetime, timezone
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Iterable

import grabowski_agent_role as agent_role
import grabowski_candidate_adoption as candidate_adoption
import grabowski_candidate_verification as candidate_verification
import grabowski_execution_plan as execution_plan
import grabowski_coding_agent_router as coding_agent_router
import grabowski_mcp as base
import grabowski_resources as resources
import grabowski_tasks as tasks
import grabowski_command_identity as command_identity
import grabowski_checkouts as checkouts
import grabowski_work_admission as work_admission
import grabowski_lifecycle_collectors as lifecycle_collectors
import grabowski_lifecycle_effect_plan as lifecycle_effect_plan
import grabowski_physical_checkout as physical_checkout
import grabowski_work_acquire as work_acquire
from grabowski_agent_sandbox import safe_git_environment, safe_git_snapshot_filter_effect
from grabowski_git_ssh import trusted_git_cli_path
try:
    import grabowski_operator_core as operator
except ModuleNotFoundError:
    import grabowski_operator as operator


mcp = operator.mcp
READ_ONLY = operator.READ_ONLY
MUTATING = operator.MUTATING

WORKSPACE_ROOT = Path(
    os.environ.get(
        "GRABOWSKI_AGENT_WORKSPACE_ROOT",
        str(operator.STATE_DIR / "agent-workspaces"),
    )
).expanduser()
ROLE_PREFLIGHT_CACHE_ROOT = Path(
    os.environ.get(
        "GRABOWSKI_ROLE_PREFLIGHT_CACHE_ROOT",
        str(operator.STATE_DIR / "agent-role-preflight-cache"),
    )
).expanduser()
TMUX = Path(os.environ.get("GRABOWSKI_TMUX_BIN", shutil.which("tmux") or "/usr/bin/tmux"))
BUREAU = Path(os.environ.get("GRABOWSKI_BUREAU_BIN", shutil.which("bureau") or str(Path.home() / ".local/bin/bureau")))
BUREAU_ROOT = Path(os.environ.get("GRABOWSKI_BUREAU_ROOT", str(Path.home() / "repos/bureau"))).expanduser()
SCHEMA_VERSION = 1
WORKSPACE_RUNTIME_IDENTITY_SCHEMA_VERSION = 1
WORKSPACE_ID_RE = re.compile(r"^gaw-[a-z0-9][a-z0-9-]{7,79}$")
BUREAU_TASK_ID_RE = re.compile(r"^[A-Z0-9][A-Z0-9._-]{2,127}$")
BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,254}$")
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
BINDING_KINDS = frozenset({"bureau_task", "thread_focus"})
TERMINAL_TASK_STATES = frozenset(
    {"completed", "failed", "cancelled", "timed_out", "signalled"}
)
READ_ONLY_ROLES = ("tests", "review")
CONTROLLER_SELF_REVIEW_PENDING_ARGV = execution_plan.CONTROLLER_SELF_REVIEW_PENDING_ARGV

ALL_ROLES = ("captain", "writer", "tests", "review")
PLAN_FIELDS = (
    "schema_version",
    "workspace_id",
    "session_name",
    "binding",
    "binding_evidence",
    "repository",
    "expected_base_head",
    "writer_branch",
    "writer_worktree",
    "scope",
    "commands",
    "roles",
    "role_ownership",
    "route_evidence",
    "resources",
)
PANE_ID_RE = re.compile(r"^%[0-9]+$")
ROLE_COMMAND_WRAPPERS = frozenset({"env", "nohup", "nice", "timeout", "setsid", "stdbuf", "ionice", "chrt"})
ROLE_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "fish", "csh", "tcsh"})
MAX_PATHS = 256
MAX_ARGV = 256
MAX_UNTRACKED_FILE_BYTES = 16 * 1024 * 1024
MAX_UNTRACKED_TOTAL_BYTES = 64 * 1024 * 1024
MAX_PATCH_BYTES = 128 * 1024 * 1024
MAX_STATE_JSON_BYTES = 4 * 1024 * 1024
MAX_INTEGRATION_PROBE_OUTPUT_CHARS = 4000
MAX_INTEGRATION_PROBE_PATHS = 128
WRITER_FREEZE_SETTLE_SECONDS = 0.1
WORKSPACE_LOCK_TIMEOUT_SECONDS = 10.0
WORKSPACE_LOCK_POLL_SECONDS = 0.05
AGENT_WORKSPACE_TASK_HOST = "heim-pc"
MAX_ROLE_RETRIES = 1
MAX_WRITER_HANDOFFS = 1
MAX_WRITER_HANDOFF_PREFLIGHT_BLOCKS = 16
WRITER_HANDOFF_TERMINAL_STATES = frozenset({"failed", "cancelled", "timed_out", "signalled"})
ROLE_PREFLIGHT_CACHE_TTL_SECONDS = 300
MAX_WORKSPACE_EVENTS = 512
WORKSPACE_CLEANUP_RETENTION_SECONDS = 30 * 24 * 60 * 60
WORKSPACE_LIFECYCLE_EFFECT_LEASE_TTL_SECONDS = 5 * 60
MAX_CLEANUP_WORKSPACES = 100
MAX_WORKSPACE_REFERENCE_SCAN = 1000
STALE_WORKSPACE_MINIMUM_AGE_SECONDS = 60 * 60
MAX_WORKSPACE_EVENT_BYTES = 1024 * 1024
ROUTE_EXECUTION_MODES = frozenset({
    "direct_operator",
    "isolated_worktree",
    "full_workspace",
    "workspace_with_contrast",
    "workspace_with_competition",
})
ROUTE_TASK_KINDS = frozenset({"code", "docs", "analysis", "operations"})
ROUTE_NOVELTY = frozenset({"low", "medium", "high"})
ROUTE_RISK_FLAGS = frozenset(coding_agent_router.CANONICAL_ROUTING_RISK_FLAGS)
ROUTE_EXTERNAL_AGENTS = frozenset({"claude", "antigravity", "opencode", "openhands", "codex", "grok"})
LEGACY_ROUTE_EXTERNAL_AGENTS_V21 = frozenset({"claude", "agy"})
LEGACY_ROUTE_POLICY_VERSION_V21 = "workspace-routing-v2.1"
ROUTE_POLICY_VERSION = "direct-first-routing-v3.0"
WORKSPACE_OWNERSHIP_LEGACY = "workspace"
WORKSPACE_OWNERSHIP_WORK_LANE = "work_lane"
CommandRunner = Callable[[Path, list[str]], dict[str, Any]]
BindingVerifier = Callable[[str, str], dict[str, Any]]


class AgentWorkspaceError(ValueError):
    pass


class AgentWorkspaceActionError(RuntimeError):
    pass


def _now() -> int:
    return int(time.time())


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _source_file_sha256(path: Path) -> str | None:
    descriptor = -1
    try:
        metadata = path.lstat()
        if path.is_symlink() or not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            return None
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or opened.st_dev != metadata.st_dev
            or opened.st_ino != metadata.st_ino
        ):
            return None
        digest = hashlib.sha256()
        with os.fdopen(descriptor, "rb") as handle:
            descriptor = -1
            while chunk := handle.read(1024 * 1024):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _workspace_runtime_identity() -> dict[str, Any]:
    deployment: dict[str, Any] = {}
    try:
        deployment = _load_json(base.DEPLOYMENT_MANIFEST)
    except (FileNotFoundError, OSError, ValueError, PermissionError, json.JSONDecodeError):
        deployment = {}
    body = {
        "schema_version": WORKSPACE_RUNTIME_IDENTITY_SCHEMA_VERSION,
        "workspace_schema_version": SCHEMA_VERSION,
        "runtime_release": (
            deployment.get("release_id") if isinstance(deployment.get("release_id"), str) else None
        ),
        "runtime_repo_head": (
            deployment.get("repo_head") if isinstance(deployment.get("repo_head"), str) else None
        ),
        "python_implementation": sys.implementation.name,
        "python_version": list(sys.version_info[:3]),
        "sandbox_contract": agent_role.SANDBOX_LABEL,
        "toolchain_probe_contract": getattr(agent_role, "TOOLCHAIN_PROBE_CONTRACT", "role-toolchain-probe-v1"),
        "workspace_source_sha256": _source_file_sha256(Path(__file__)),
        "role_source_sha256": _source_file_sha256(Path(agent_role.__file__)),
    }
    return {**body, "identity_sha256": _sha256_json(body)}


def _task_argv_sha256(value: Any) -> str:
    """Use the task store's versioned argv identity contract."""
    try:
        return command_identity.argv_sha256(value)
    except ValueError as exc:
        raise AgentWorkspaceError(f"invalid task argv identity: {exc}") from exc


def _bureau_result_envelope(
    stdout: Any, label: str
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Parse Bureau direct JSON or a compatibility-checked result envelope."""
    try:
        payload = json.loads(str(stdout or ""))
    except json.JSONDecodeError as exc:
        raise AgentWorkspaceError(f"{label} returned invalid JSON") from exc
    if not isinstance(payload, dict):
        raise AgentWorkspaceError(f"{label} returned a non-object payload")
    has_envelope_keys = "result" in payload or "runtime_identity" in payload
    if not has_envelope_keys:
        return payload, None
    result = payload.get("result")
    identity = payload.get("runtime_identity")
    if not isinstance(result, dict) or not isinstance(identity, dict):
        raise AgentWorkspaceError(f"{label} returned an invalid result envelope")
    compatibility = identity.get("compatibility")
    if not isinstance(compatibility, dict):
        raise AgentWorkspaceError(f"{label} omitted Bureau runtime compatibility")
    status = compatibility.get("status")
    if status not in {"compatible", "canonical-read-only"}:
        reasons = compatibility.get("reason_codes")
        reason_text = (
            ",".join(str(item) for item in reasons)
            if isinstance(reasons, list)
            else "unknown"
        )
        raise AgentWorkspaceError(
            f"{label} Bureau runtime is not read-compatible: {status} ({reason_text})"
        )
    return result, identity


def _bureau_result_payload(stdout: Any, label: str) -> dict[str, Any]:
    """Accept legacy direct JSON and the current Bureau result envelope."""
    return _bureau_result_envelope(stdout, label)[0]


def _bureau_command_cwd() -> Path:
    try:
        root = BUREAU.parent.resolve(strict=True)
    except OSError as exc:
        raise AgentWorkspaceError("Bureau executable directory is unavailable") from exc
    if root.is_symlink() or not root.is_dir():
        raise AgentWorkspaceError("Bureau executable directory is unsafe")
    return root


def _legacy_bureau_root() -> Path:
    if BUREAU_ROOT.is_symlink() or not BUREAU_ROOT.is_dir():
        raise AgentWorkspaceError(f"Bureau root unavailable or unsafe: {BUREAU_ROOT}")
    return BUREAU_ROOT.resolve(strict=True)


def _canonical_bureau_registry_root(
    identity: dict[str, Any], label: str
) -> Path:
    manifest = identity.get("manifest")
    canonical = manifest.get("canonical_registry") if isinstance(manifest, dict) else None
    if (
        not isinstance(canonical, dict)
        or canonical.get("available") is not True
        or canonical.get("valid") is not True
    ):
        raise AgentWorkspaceError(f"{label} omitted a valid canonical Registry snapshot")
    raw = canonical.get("root")
    if not isinstance(raw, str) or not raw or len(raw) > 4096 or "\x00" in raw:
        raise AgentWorkspaceError(f"{label} returned an invalid canonical Registry root")
    root = Path(raw)
    if not root.is_absolute() or root.is_symlink():
        raise AgentWorkspaceError(f"{label} canonical Registry root is unsafe")
    try:
        resolved = root.resolve(strict=True)
        metadata = root.stat()
    except OSError as exc:
        raise AgentWorkspaceError(
            f"{label} canonical Registry root is unavailable"
        ) from exc
    if resolved != root or not root.is_dir() or stat.S_IMODE(metadata.st_mode) & 0o222:
        raise AgentWorkspaceError(f"{label} canonical Registry root is not immutable")
    return root


def _required_string(value: Any, field: str, *, max_length: int = 4096) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AgentWorkspaceError(f"{field} must be a non-empty string")
    result = value.strip()
    if len(result) > max_length or "\x00" in result:
        raise AgentWorkspaceError(f"{field} is invalid")
    return result


def _error_summary(exc: BaseException) -> str:
    text = f"{type(exc).__name__}: {exc}"
    redact = getattr(operator, "_redact", None)
    if callable(redact):
        text = str(redact(text))
    return text[:4000]


def _positive_int(value: Any, field: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise AgentWorkspaceError(f"{field} must be between {minimum} and {maximum}")
    return value


def _argv(value: Any, field: str) -> list[str]:
    if not isinstance(value, list) or not value or len(value) > MAX_ARGV:
        raise AgentWorkspaceError(f"{field} must be a non-empty argv list")
    result: list[str] = []
    for index, item in enumerate(value):
        result.append(_required_string(item, f"{field}[{index}]", max_length=8192))
    return result


def _normalize_route_input_facts(
    value: Any, *, schema_version: int | None = None
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise AgentWorkspaceError("route_evidence.input_facts must be an object")
    expected_v1 = {
        "task_kind",
        "changed_file_estimate",
        "expected_duration_minutes",
        "novelty",
        "risk_flags",
        "connector_instability",
        "parallel_work",
        "user_requested_external",
        "available_external_agents",
    }
    expected_v2 = {
        "task_kind",
        "changed_file_estimate",
        "expected_duration_minutes",
        "novelty",
        "risk_flags",
        "connector_instability",
        "concurrent_external_activity",
        "parallelization_candidate",
        "decision_fork",
        "architecture_hypotheses",
        "user_requested_external",
        "available_external_agents",
    }
    observed_fields = set(value)
    resolved_schema = schema_version
    if resolved_schema is None:
        resolved_schema = (
            1
            if observed_fields == expected_v1
            else 2
            if observed_fields == expected_v2
            else None
        )
    expected = (
        expected_v1
        if resolved_schema == 1
        else expected_v2
        if resolved_schema == 2
        else set()
    )
    if observed_fields != expected:
        raise AgentWorkspaceError("route_evidence.input_facts shape is invalid")
    task_kind = _required_string(
        value.get("task_kind"),
        "route_evidence.input_facts.task_kind",
        max_length=32,
    )
    if task_kind not in ROUTE_TASK_KINDS:
        raise AgentWorkspaceError("route_evidence task_kind is invalid")
    changed_files = value.get("changed_file_estimate")
    duration = value.get("expected_duration_minutes")
    if (
        isinstance(changed_files, bool)
        or not isinstance(changed_files, int)
        or not 0 <= changed_files <= 10000
    ):
        raise AgentWorkspaceError("route_evidence changed_file_estimate is invalid")
    if (
        isinstance(duration, bool)
        or not isinstance(duration, int)
        or not 0 <= duration <= 10080
    ):
        raise AgentWorkspaceError("route_evidence expected_duration_minutes is invalid")
    novelty = _required_string(
        value.get("novelty"),
        "route_evidence.input_facts.novelty",
        max_length=16,
    )
    if novelty not in ROUTE_NOVELTY:
        raise AgentWorkspaceError("route_evidence novelty is invalid")
    raw_flags = value.get("risk_flags")
    if not isinstance(raw_flags, list) or len(raw_flags) > len(ROUTE_RISK_FLAGS):
        raise AgentWorkspaceError("route_evidence risk_flags are invalid")
    flags = sorted(
        {
            _required_string(
                item, "route_evidence.risk_flag", max_length=32
            )
            for item in raw_flags
        }
    )
    if len(flags) != len(raw_flags) or set(flags) - ROUTE_RISK_FLAGS:
        raise AgentWorkspaceError("route_evidence risk_flags are invalid")
    booleans: dict[str, bool] = {}
    boolean_fields = (
        ("connector_instability", "parallel_work", "user_requested_external")
        if resolved_schema == 1
        else (
            "connector_instability",
            "concurrent_external_activity",
            "parallelization_candidate",
            "decision_fork",
            "user_requested_external",
        )
    )
    for field in boolean_fields:
        candidate = value.get(field)
        if not isinstance(candidate, bool):
            raise AgentWorkspaceError(f"route_evidence {field} must be boolean")
        booleans[field] = candidate
    architecture_hypotheses = None
    if resolved_schema == 2:
        architecture_hypotheses = value.get("architecture_hypotheses")
        if (
            isinstance(architecture_hypotheses, bool)
            or not isinstance(architecture_hypotheses, int)
            or not 1 <= architecture_hypotheses <= 4
        ):
            raise AgentWorkspaceError(
                "route_evidence architecture_hypotheses must be between 1 and 4"
            )
    raw_agents = value.get("available_external_agents")
    if (
        not isinstance(raw_agents, list)
        or len(raw_agents) > len(ROUTE_EXTERNAL_AGENTS)
    ):
        raise AgentWorkspaceError(
            "route_evidence available_external_agents are invalid"
        )
    agents = [
        _required_string(
            item, "route_evidence.external_agent", max_length=32
        )
        for item in raw_agents
    ]
    if len(set(agents)) != len(agents) or set(agents) - ROUTE_EXTERNAL_AGENTS:
        raise AgentWorkspaceError(
            "route_evidence available_external_agents are invalid"
        )
    return {
        "task_kind": task_kind,
        "changed_file_estimate": changed_files,
        "expected_duration_minutes": duration,
        "novelty": novelty,
        "risk_flags": flags,
        **booleans,
        **(
            {"architecture_hypotheses": architecture_hypotheses}
            if resolved_schema == 2
            else {}
        ),
        "available_external_agents": agents,
    }


def _route_decision_v1(input_facts: dict[str, Any]) -> dict[str, Any]:
    """Replay the original deterministic routing policy for legacy evidence."""
    kind = str(input_facts["task_kind"])
    changed_files = int(input_facts["changed_file_estimate"])
    duration = int(input_facts["expected_duration_minutes"])
    novelty = str(input_facts["novelty"])
    risk_flags = list(input_facts["risk_flags"])
    connector_instability = bool(input_facts["connector_instability"])
    parallel_work = bool(input_facts["parallel_work"])
    external_requested = bool(input_facts["user_requested_external"])
    external_available = list(input_facts["available_external_agents"])

    score = 0
    if kind == "code":
        score += 2
    elif kind == "operations":
        score += 1
    if changed_files >= 4:
        score += 1
    if changed_files >= 10:
        score += 1
    if duration >= 30:
        score += 1
    if duration >= 120:
        score += 1
    score += {"low": 0, "medium": 1, "high": 3}[novelty]
    score += min(4, len(risk_flags))
    if connector_instability:
        score += 2
    if parallel_work:
        score += 2

    design_space = novelty == "high" or any(
        flag in risk_flags
        for flag in {"security", "schema", "concurrency", "data_migration", "cross_repo"}
    )
    if kind in {"docs", "analysis"} and score <= 2 and not external_requested:
        mode = "direct_operator"
    elif score <= 3 and not external_requested:
        mode = "isolated_worktree"
    elif score <= 6 and not external_requested:
        mode = "full_workspace"
    elif len(external_available) >= 2 and (
        external_requested or (design_space and score >= 9)
    ):
        mode = "workspace_with_competition"
    elif external_available and (
        external_requested or (design_space and score >= 8) or score >= 10
    ):
        mode = "workspace_with_contrast"
    else:
        mode = "full_workspace"

    candidates: list[dict[str, str]] = []
    if mode == "workspace_with_competition":
        candidates = [
            {
                "provider": external_available[0],
                "mode": "competitor",
                "timing": "before_primary_writer",
            },
            {
                "provider": external_available[1],
                "mode": "contrast",
                "timing": "after_primary_plan_or_candidate",
            },
        ]
    elif mode == "workspace_with_contrast":
        candidates = [
            {
                "provider": external_available[0],
                "mode": "contrast",
                "timing": "after_primary_plan_or_candidate",
            }
        ]
    trivial_work = bool(
        changed_files <= 1
        and duration <= 15
        and novelty == "low"
        and not risk_flags
        and not connector_instability
        and not parallel_work
    )
    return {
        "score": score,
        "execution_mode": mode,
        "external_candidates": candidates,
        "design_space": design_space,
        "trivial_work": trivial_work,
    }


def _route_decision_v21(input_facts: dict[str, Any]) -> dict[str, Any]:
    """Route conservatively: one writer by default, contrast only for qualified R3 code."""
    kind = str(input_facts["task_kind"])
    changed_files = int(input_facts["changed_file_estimate"])
    duration = int(input_facts["expected_duration_minutes"])
    novelty = str(input_facts["novelty"])
    risk_flags = list(input_facts["risk_flags"])
    connector_instability = bool(input_facts["connector_instability"])
    concurrent_activity = bool(input_facts["concurrent_external_activity"])
    parallelization_candidate = bool(input_facts["parallelization_candidate"])
    decision_fork = bool(input_facts["decision_fork"])
    architecture_hypotheses = int(input_facts["architecture_hypotheses"])
    external_requested = bool(input_facts["user_requested_external"])
    external_available = list(input_facts["available_external_agents"])

    critical_flags = {
        "security",
        "runtime",
        "deployment",
        "schema",
        "concurrency",
        "data_migration",
        "privilege",
        "cross_repo",
        "destructive",
        "user_data",
    }
    design_flags = {
        "security",
        "schema",
        "concurrency",
        "data_migration",
        "cross_repo",
    }
    score = 0
    if kind in {"code", "operations"}:
        score += 1
    if changed_files >= 7:
        score += 1
    if changed_files >= 15:
        score += 1
    if duration >= 60:
        score += 1
    if duration >= 180:
        score += 1
    score += {"low": 0, "medium": 1, "high": 2}[novelty]
    score += min(4, len(risk_flags))
    if connector_instability:
        score += 1
    if concurrent_activity:
        score += 1

    trivial_work = bool(
        changed_files <= 1
        and duration <= 15
        and novelty == "low"
        and not risk_flags
        and not connector_instability
        and not concurrent_activity
    )
    critical_risk = bool(set(risk_flags) & critical_flags)
    r3_scale = bool(
        kind == "code"
        and novelty == "high"
        and duration >= 120
        and changed_files >= 8
    )
    if trivial_work:
        risk_tier = "R0"
    elif critical_risk or r3_scale:
        risk_tier = "R3"
    elif (
        (
            kind == "code"
            and (
                changed_files >= 7
                or duration >= 90
                or novelty == "high"
                or bool(risk_flags)
                or connector_instability
                or concurrent_activity
            )
        )
        or (
            kind == "operations"
            and (
                duration >= 90
                or bool(risk_flags)
                or connector_instability
                or concurrent_activity
            )
        )
        or (kind == "analysis" and novelty == "high" and duration >= 90)
    ):
        risk_tier = "R2"
    else:
        risk_tier = "R1"

    if risk_tier in {"R0", "R1"}:
        mode = (
            "direct_operator"
            if kind in {"docs", "analysis"}
            else "isolated_worktree"
        )
    elif risk_tier == "R2":
        if kind == "code" and (
            changed_files >= 7
            or duration >= 90
            or novelty == "high"
            or bool(risk_flags)
        ):
            mode = "full_workspace"
        elif kind == "operations" and (bool(risk_flags) or connector_instability):
            mode = "full_workspace"
        else:
            mode = (
                "direct_operator"
                if kind in {"docs", "analysis"}
                else "isolated_worktree"
            )
    else:
        mode = "full_workspace"

    design_space = bool(novelty == "high" or set(risk_flags) & design_flags)
    contrast_eligible = bool(
        kind == "code"
        and risk_tier == "R3"
        and design_space
        and external_available
        and (
            external_requested
            or (
                novelty == "high"
                and duration >= 120
                and (
                    bool(set(risk_flags) & design_flags)
                    or changed_files >= 10
                )
            )
        )
    )
    competition_eligible = bool(
        contrast_eligible
        and decision_fork
        and architecture_hypotheses >= 2
        and len(external_available) >= 2
    )
    candidates: list[dict[str, str]] = []
    if competition_eligible:
        mode = "workspace_with_competition"
        candidates = [
            {
                "provider": external_available[0],
                "mode": "competitor",
                "timing": "before_primary_writer",
            },
            {
                "provider": external_available[1],
                "mode": "contrast",
                "timing": "after_primary_plan_or_candidate",
            },
        ]
    elif contrast_eligible:
        mode = "workspace_with_contrast"
        candidates = [
            {
                "provider": external_available[0],
                "mode": "contrast",
                "timing": "after_primary_plan_or_candidate",
            }
        ]

    assessment_blockers: list[str] = []
    if kind != "code" or risk_tier != "R3":
        assessment_blockers.append("parallel writer pilot is restricted to R3 code")
    if duration < 180:
        assessment_blockers.append("expected duration is below 180 minutes")
    if changed_files < 10:
        assessment_blockers.append("changed file estimate is below 10")
    eligible_for_assessment = bool(
        parallelization_candidate
        and kind == "code"
        and risk_tier == "R3"
        and duration >= 180
        and changed_files >= 10
    )
    parallel_writer_pilot = {
        "requested": parallelization_candidate,
        "eligible_for_assessment": eligible_for_assessment,
        "execution_authorized": False,
        "workspace_group_implemented": False,
        "required_shard_count": 2,
        "minimum_estimated_minutes_per_shard": 90,
        "assessment_blockers": assessment_blockers,
        "implementation_blockers": [
            "explicit two-shard scope and conflict-domain proof is required",
            "integration workspace and cross-shard tests are not implemented",
        ],
    }
    return {
        "score": score,
        "risk_tier": risk_tier,
        "route_policy_version": LEGACY_ROUTE_POLICY_VERSION_V21,
        "execution_mode": mode,
        "external_candidates": candidates,
        "design_space": design_space,
        "trivial_work": trivial_work,
        "parallel_writer_pilot": parallel_writer_pilot,
        "contrast_eligible": contrast_eligible,
        "competition_eligible": competition_eligible,
    }



def _route_decision_v2(input_facts: dict[str, Any]) -> dict[str, Any]:
    """Keep ChatGPT/Grabowski as the direct writer at every scale."""
    kind = str(input_facts["task_kind"])
    changed_files = int(input_facts["changed_file_estimate"])
    duration = int(input_facts["expected_duration_minutes"])
    novelty = str(input_facts["novelty"])
    risk_flags = list(input_facts["risk_flags"])
    connector_instability = bool(input_facts["connector_instability"])
    concurrent_activity = bool(input_facts["concurrent_external_activity"])
    parallelization_candidate = bool(input_facts["parallelization_candidate"])
    decision_fork = bool(input_facts["decision_fork"])
    architecture_hypotheses = int(input_facts["architecture_hypotheses"])
    external_requested = bool(input_facts["user_requested_external"])
    external_available = list(input_facts["available_external_agents"])

    critical_flags = set(
        coding_agent_router.MANDATORY_INDEPENDENT_VERIFICATION_RISK_FLAGS
    ) | {"user_data"}
    design_flags = {
        "security",
        "security-sensitive",
        "high-risk",
        "schema",
        "concurrency",
        "data_migration",
        "cross_repo",
    } & critical_flags
    score = 0
    if kind in {"code", "operations"}:
        score += 1
    if changed_files >= 7:
        score += 1
    if changed_files >= 15:
        score += 1
    if duration >= 60:
        score += 1
    if duration >= 180:
        score += 1
    score += {"low": 0, "medium": 1, "high": 2}[novelty]
    score += min(4, len(risk_flags))
    if connector_instability:
        score += 1
    if concurrent_activity:
        score += 1

    trivial_work = bool(
        changed_files <= 1
        and duration <= 15
        and novelty == "low"
        and not risk_flags
        and not connector_instability
        and not concurrent_activity
    )
    critical_risk = bool(set(risk_flags) & critical_flags)
    r3_scale = bool(kind == "code" and novelty == "high" and duration >= 120 and changed_files >= 8)
    if trivial_work:
        risk_tier = "R0"
    elif critical_risk or r3_scale:
        risk_tier = "R3"
    elif (
        (kind == "code" and (changed_files >= 7 or duration >= 90 or novelty == "high" or bool(risk_flags) or connector_instability or concurrent_activity))
        or (kind == "operations" and (duration >= 90 or bool(risk_flags) or connector_instability or concurrent_activity))
        or (kind == "analysis" and novelty == "high" and duration >= 90)
    ):
        risk_tier = "R2"
    else:
        risk_tier = "R1"

    design_space = bool(novelty == "high" or set(risk_flags) & design_flags)
    contrast_eligible = bool(
        external_requested
        and kind == "code"
        and design_space
        and external_available
    )
    competition_eligible = bool(
        contrast_eligible
        and decision_fork
        and architecture_hypotheses >= 2
        and len(external_available) >= 2
    )
    candidates: list[dict[str, str]] = []
    if competition_eligible:
        candidates = [
            {
                "provider": external_available[0],
                "mode": "competitor",
                "timing": "after_direct_operator_plan",
            },
            {
                "provider": external_available[1],
                "mode": "contrast",
                "timing": "after_direct_operator_candidate",
            },
        ]
    elif contrast_eligible:
        candidates = [
            {
                "provider": external_available[0],
                "mode": "contrast",
                "timing": "after_direct_operator_plan_or_candidate",
            }
        ]

    parallel_writer_pilot = {
        "requested": parallelization_candidate,
        "eligible_for_assessment": False,
        "execution_authorized": False,
        "workspace_group_implemented": False,
        "required_shard_count": 0,
        "minimum_estimated_minutes_per_shard": 0,
        "assessment_blockers": [
            "direct-first policy forbids external authoritative writer shards"
        ] if parallelization_candidate else [],
        "implementation_blockers": [
            "external agents are limited to advisory review or contrast",
            "ChatGPT/Grabowski remains the only authoritative writer and integrator",
        ],
    }
    return {
        "score": score,
        "risk_tier": risk_tier,
        "route_policy_version": ROUTE_POLICY_VERSION,
        "execution_mode": "direct_operator",
        "external_candidates": candidates,
        "design_space": design_space,
        "trivial_work": trivial_work,
        "parallel_writer_pilot": parallel_writer_pilot,
        "contrast_eligible": contrast_eligible,
        "competition_eligible": competition_eligible,
        "direct_implementation_required": True,
        "external_primary_writer_forbidden": True,
    }

def _route_decision(input_facts: dict[str, Any]) -> dict[str, Any]:
    """Replay the current policy matching the exact route-input schema."""
    return (
        _route_decision_v1(input_facts)
        if "parallel_work" in input_facts
        else _route_decision_v2(input_facts)
    )


def _route_decision_for_policy(
    input_facts: dict[str, Any], route_policy_version: str
) -> dict[str, Any]:
    """Replay one supported schema-2 policy without granting legacy create authority."""
    if route_policy_version == ROUTE_POLICY_VERSION:
        return _route_decision_v2(input_facts)
    if route_policy_version == LEGACY_ROUTE_POLICY_VERSION_V21:
        if set(input_facts.get("available_external_agents", [])) - LEGACY_ROUTE_EXTERNAL_AGENTS_V21:
            raise AgentWorkspaceError(
                "legacy route evidence contains an external agent unavailable in v2.1"
            )
        return _route_decision_v21(input_facts)
    raise AgentWorkspaceError("route_evidence route policy version is unsupported")


def _normalize_route_evidence(
    value: Any, *, execution_surface: str = "workspace"
) -> dict[str, Any]:
    if execution_surface not in {"workspace", "direct_task"}:
        raise AgentWorkspaceError("route evidence execution surface is invalid")
    if value is None:
        return {
            "schema_version": 1,
            "status": "missing",
            "recommendation_id": None,
            "score": None,
            "recommended_route": None,
            "actual_route": (
                "direct_operator"
                if execution_surface == "direct_task"
                else "workspace_with_contrast"
            ),
            "input_facts": None,
            "external_candidates": [],
            "deviation_reason": None,
            "evidence_complete": False,
        }
    if not isinstance(value, dict):
        raise AgentWorkspaceError("route_evidence must be an object")
    schema_version = value.get("schema_version")
    expected = {
        "schema_version",
        "recommendation_id",
        "score",
        "recommended_route",
        "actual_route",
        "input_facts",
        "external_candidates",
        "deviation_reason",
    }
    if schema_version == 2:
        expected |= {
            "route_policy_version",
            "risk_tier",
            "parallel_writer_pilot",
        }
    if set(value) != expected or schema_version not in {1, 2}:
        raise AgentWorkspaceError("route_evidence shape is invalid")
    if execution_surface == "direct_task" and schema_version != 2:
        raise AgentWorkspaceError("direct task route evidence requires schema_version=2")
    recommendation_id = _required_string(
        value.get("recommendation_id"),
        "route_evidence.recommendation_id",
        max_length=64,
    ).lower()
    if SHA256_RE.fullmatch(recommendation_id) is None:
        raise AgentWorkspaceError("route_evidence recommendation_id is invalid")
    score = value.get("score")
    if isinstance(score, bool) or not isinstance(score, int) or not 0 <= score <= 20:
        raise AgentWorkspaceError("route_evidence score is invalid")
    recommended = _required_string(
        value.get("recommended_route"),
        "route_evidence.recommended_route",
        max_length=40,
    )
    actual = _required_string(
        value.get("actual_route"),
        "route_evidence.actual_route",
        max_length=40,
    )
    if recommended not in ROUTE_EXECUTION_MODES or actual not in ROUTE_EXECUTION_MODES:
        raise AgentWorkspaceError("route_evidence route is invalid")
    route_policy_version = (
        value.get("route_policy_version") if schema_version == 2 else None
    )
    legacy_schema2 = (
        schema_version == 2
        and route_policy_version == LEGACY_ROUTE_POLICY_VERSION_V21
    )
    if execution_surface == "direct_task":
        allowed_actual_routes = {"direct_operator"}
    else:
        allowed_actual_routes = (
            {"full_workspace", "workspace_with_contrast", "workspace_with_competition"}
            if schema_version == 1 or legacy_schema2
            else {"workspace_with_contrast", "workspace_with_competition"}
        )
    if actual not in allowed_actual_routes:
        if execution_surface == "direct_task":
            raise AgentWorkspaceError(
                "direct task route evidence must use actual_route=direct_operator"
            )
        raise AgentWorkspaceError(
            "agent workspace actual_route must be an advisory contrast route"
            if schema_version == 2 and not legacy_schema2
            else "agent workspace actual_route must be a workspace route"
        )
    facts = _normalize_route_input_facts(
        value.get("input_facts"), schema_version=schema_version
    )
    raw_candidates = value.get("external_candidates")
    if not isinstance(raw_candidates, list) or len(raw_candidates) > 2:
        raise AgentWorkspaceError("route_evidence external_candidates are invalid")
    candidates: list[dict[str, str]] = []
    for item in raw_candidates:
        if (
            not isinstance(item, dict)
            or set(item) != {"provider", "mode", "timing"}
        ):
            raise AgentWorkspaceError(
                "route_evidence external candidate shape is invalid"
            )
        provider = _required_string(
            item.get("provider"),
            "route_evidence.external_candidate.provider",
            max_length=32,
        )
        mode = _required_string(
            item.get("mode"),
            "route_evidence.external_candidate.mode",
            max_length=32,
        )
        timing = _required_string(
            item.get("timing"),
            "route_evidence.external_candidate.timing",
            max_length=80,
        )
        if provider not in ROUTE_EXTERNAL_AGENTS or mode not in {
            "competitor",
            "contrast",
        }:
            raise AgentWorkspaceError(
                "route_evidence external candidate is invalid"
            )
        candidates.append(
            {"provider": provider, "mode": mode, "timing": timing}
        )
    decision = (
        _route_decision_for_policy(facts, str(route_policy_version))
        if schema_version == 2
        else _route_decision(facts)
    )
    if schema_version == 2:
        if route_policy_version == ROUTE_POLICY_VERSION:
            if execution_surface == "direct_task":
                if facts.get("user_requested_external") is not False or candidates:
                    raise AgentWorkspaceError(
                        "direct task route evidence cannot contain advisory external candidates"
                    )
            else:
                if facts.get("user_requested_external") is not True:
                    raise AgentWorkspaceError(
                        "direct-first agent workspace requires explicit external contrast request"
                    )
                if not candidates:
                    raise AgentWorkspaceError(
                        "direct-first agent workspace requires at least one advisory candidate"
                    )
                expected_actual = (
                    "workspace_with_competition"
                    if len(candidates) == 2
                    else "workspace_with_contrast"
                )
                if actual != expected_actual:
                    raise AgentWorkspaceError(
                        "agent workspace actual_route does not match advisory candidate count"
                    )
        if route_policy_version != decision["route_policy_version"]:
            raise AgentWorkspaceError(
                "route_evidence route policy version is invalid"
            )
        if value.get("risk_tier") != decision["risk_tier"]:
            raise AgentWorkspaceError("route_evidence risk tier is invalid")
        if value.get("parallel_writer_pilot") != decision["parallel_writer_pilot"]:
            raise AgentWorkspaceError(
                "route_evidence parallel writer pilot is invalid"
            )
    if (
        score != decision["score"]
        or recommended != decision["execution_mode"]
        or candidates != decision["external_candidates"]
    ):
        raise AgentWorkspaceError(
            "route_evidence recommendation does not match deterministic policy replay"
        )
    recommendation_contract = {
        "schema_version": schema_version,
        "score": score,
        "execution_mode": recommended,
        "input_facts": facts,
        "external_candidates": candidates,
    }
    if schema_version == 2:
        recommendation_contract.update(
            {
                "route_policy_version": decision["route_policy_version"],
                "risk_tier": decision["risk_tier"],
                "parallel_writer_pilot": decision["parallel_writer_pilot"],
            }
        )
    expected_id = _sha256_json(recommendation_contract)
    if recommendation_id != expected_id:
        raise AgentWorkspaceError(
            "route_evidence recommendation_id does not match its normalized recommendation"
        )
    reason = value.get("deviation_reason")
    if recommended == actual:
        if reason not in {None, ""}:
            raise AgentWorkspaceError(
                "route_evidence deviation_reason must be empty when routes match"
            )
        clean_reason = None
    else:
        clean_reason = _required_string(
            reason, "route_evidence.deviation_reason", max_length=1000
        )
    result = {
        "schema_version": schema_version,
        "status": "verified",
        "recommendation_id": recommendation_id,
        "score": score,
        "recommended_route": recommended,
        "actual_route": actual,
        "input_facts": facts,
        "external_candidates": candidates,
        "deviation_reason": clean_reason,
        "evidence_complete": True,
    }
    if schema_version == 2:
        result.update(
            {
                "route_policy_version": decision["route_policy_version"],
                "risk_tier": decision["risk_tier"],
                "parallel_writer_pilot": decision["parallel_writer_pilot"],
            }
        )
    return result


def _role_privilege_escalator(command: list[str]) -> str | None:
    executable = Path(command[0]).name
    if executable in operator.PRIVILEGE_ESCALATORS:
        return executable
    if executable in ROLE_COMMAND_WRAPPERS:
        for token in command[1:]:
            candidate = Path(token).name
            if candidate in operator.PRIVILEGE_ESCALATORS:
                return candidate
    if executable in ROLE_SHELLS:
        for token in command[1:]:
            try:
                nested = shlex.split(token)
            except ValueError:
                continue
            for item in nested:
                candidate = Path(item).name
                if candidate in operator.PRIVILEGE_ESCALATORS:
                    return candidate
    return None


def _role_argv(value: Any, field: str, *, cwd: Path) -> list[str]:
    command = _argv(value, field)
    try:
        validated = operator._validate_argv(command, cwd=cwd)
    except (PermissionError, ValueError) as exc:
        raise AgentWorkspaceError(f"{field} violates the operator command policy: {exc}") from exc
    escalator = _role_privilege_escalator(validated)
    if escalator is not None:
        raise AgentWorkspaceError(
            f"{field} may not invoke privilege escalator {escalator} inside an agent workspace"
        )
    if operator._redact_argv(validated) != validated:
        raise AgentWorkspaceError(f"{field} appears to contain secret material")
    return list(validated)


def _declared_python_module(command: list[str]) -> str | None:
    return agent_role.declared_python_module(command)


def _preflight_stat_identity(path: Path) -> dict[str, Any] | None:
    try:
        resolved = path.resolve(strict=True)
        metadata = resolved.stat()
    except OSError:
        return None
    return {
        "path": str(resolved),
        "device": metadata.st_dev,
        "inode": metadata.st_ino,
        "size": metadata.st_size,
        "mtime_ns": metadata.st_mtime_ns,
        "mode": stat.S_IMODE(metadata.st_mode),
    }


def _role_preflight_environment(
    manifest: dict[str, Any], command: list[str]
) -> dict[str, Any]:
    worktree = Path(str(manifest["writer_worktree"]))
    prepared = agent_role.prepare_external_agent_command(command)
    executable = str(prepared.command[0])
    if Path(executable).is_absolute():
        resolved_executable = Path(executable)
    else:
        found = shutil.which(executable)
        resolved_executable = Path(found) if found else Path(executable)
    executable_identity = _preflight_stat_identity(resolved_executable)
    environment_paths: list[dict[str, Any]] = []
    candidate_roots: list[Path] = []
    if executable_identity is not None:
        resolved = Path(str(executable_identity["path"]))
        candidate_roots.extend([resolved.parent.parent, Path("/usr/lib/python3/dist-packages")])
    for source, _target in prepared.extra_read_only:
        candidate_roots.append(Path(source))
    seen: set[str] = set()
    for candidate in candidate_roots:
        identity = _preflight_stat_identity(candidate)
        if identity is None or identity["path"] in seen:
            continue
        seen.add(str(identity["path"]))
        environment_paths.append(identity)
        root = Path(str(identity["path"]))
        pyvenv = root / "pyvenv.cfg"
        pyvenv_identity = _preflight_stat_identity(pyvenv)
        pyvenv_sha256 = _source_file_sha256(pyvenv)
        if pyvenv_identity is not None and pyvenv_sha256 is not None:
            environment_paths.append({**pyvenv_identity, "sha256": pyvenv_sha256})
        for site_packages in sorted(root.glob("lib/python*/site-packages")):
            site_identity = _preflight_stat_identity(site_packages)
            if site_identity is not None and site_identity["path"] not in seen:
                seen.add(str(site_identity["path"]))
                environment_paths.append(site_identity)
    head, diff_identity, dirty = agent_role.current_binding(
        worktree, str(manifest["expected_base_head"])
    )
    body = {
        "schema_version": 1,
        "probe_contract": agent_role.TOOLCHAIN_PROBE_CONTRACT,
        "sandbox": agent_role.SANDBOX_LABEL,
        "command_sha256": _sha256_json(command),
        "prepared_command_sha256": _sha256_json(list(prepared.command)),
        "external_agent_profile": prepared.profile,
        "executable_identity": executable_identity,
        "environment_paths": environment_paths,
        "writer_head": head,
        "writer_diff_identity": diff_identity,
        "writer_dirty": dirty,
        "role_source_sha256": _source_file_sha256(Path(agent_role.__file__)),
    }
    return {**body, "environment_sha256": _sha256_json(body)}


def _preflight_cache_record_valid(record: Any, cache_key: str, now: int) -> bool:
    if not isinstance(record, dict):
        return False
    observed = record.get("record_sha256")
    unsigned = {key: value for key, value in record.items() if key != "record_sha256"}
    created = record.get("created_at_unix")
    return bool(
        record.get("schema_version") == 1
        and record.get("cache_key") == cache_key
        and isinstance(created, int)
        and not isinstance(created, bool)
        and 0 <= now - created <= ROLE_PREFLIGHT_CACHE_TTL_SECONDS
        and isinstance(record.get("probe"), dict)
        and isinstance(observed, str)
        and observed == _sha256_json(unsigned)
    )


def _creation_role_preflight(
    manifest: dict[str, Any], role: str, command: list[str],
) -> dict[str, Any]:
    """Defer only the exact never-executed First-Party controller placeholder.

    Its argv is a handoff sentinel, not a read-only reviewer or a callable
    toolchain. Running or probing it can create an artificial NixOS block,
    while claiming a fake successful toolchain check would misstate evidence.
    Writer/tests and every real reviewer command keep their normal probes.
    """
    if role == "review" and command == list(CONTROLLER_SELF_REVIEW_PENDING_ARGV):
        return {
            "role": "review",
            "command_sha256": _sha256_json(command),
            "checked_at": _utc(),
            "sandbox": agent_role.SANDBOX_LABEL,
            "passed": False,
            "deferred": True,
            "executed": False,
            "failure_classification": "controller_self_review_pending",
            "external_agent_profile": None,
        }
    return _role_toolchain_preflight(manifest, role, command)


def _role_toolchain_preflight(manifest: dict[str, Any], role: str, command: list[str]) -> dict[str, Any]:
    """Validate exact role prerequisites with a short, snapshot-bound cross-workspace cache."""
    worktree = Path(str(manifest["writer_worktree"]))
    checked_at = _utc()
    now = _now()
    environment: dict[str, Any] | None = None
    cache_error: str | None = None
    try:
        environment = _role_preflight_environment(manifest, command)
    except Exception as exc:
        cache_error = _error_summary(exc)
    cache_key = (
        _sha256_json({"role": role, "environment": environment})
        if environment is not None
        else None
    )
    if cache_key is not None:
        cache_path = ROLE_PREFLIGHT_CACHE_ROOT / f"{cache_key}.json"
        try:
            record = _load_json(cache_path)
        except FileNotFoundError:
            record = None
        except Exception as exc:
            record = None
            cache_error = _error_summary(exc)
        if _preflight_cache_record_valid(record, cache_key, now):
            return {
                "role": role,
                "command_sha256": _sha256_json(command),
                "checked_at": checked_at,
                "sandbox": agent_role.SANDBOX_LABEL,
                **dict(record["probe"]),
                "environment": environment,
                "cache": {
                    "eligible": True,
                    "hit": True,
                    "cache_key": cache_key,
                    "created_at_unix": record["created_at_unix"],
                    "ttl_seconds": ROLE_PREFLIGHT_CACHE_TTL_SECONDS,
                },
            }
    probe = agent_role.toolchain_probe(worktree, command)
    if cache_key is not None:
        try:
            ROLE_PREFLIGHT_CACHE_ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
            if ROLE_PREFLIGHT_CACHE_ROOT.is_symlink() or not ROLE_PREFLIGHT_CACHE_ROOT.is_dir():
                raise PermissionError("role preflight cache root must be a real directory")
            record_body = {
                "schema_version": 1,
                "cache_key": cache_key,
                "created_at_unix": now,
                "environment_sha256": environment["environment_sha256"],
                "probe": probe,
            }
            _atomic_json(
                ROLE_PREFLIGHT_CACHE_ROOT / f"{cache_key}.json",
                {**record_body, "record_sha256": _sha256_json(record_body)},
            )
        except Exception as exc:
            cache_error = _error_summary(exc)
    return {
        "role": role,
        "command_sha256": _sha256_json(command),
        "checked_at": checked_at,
        "sandbox": agent_role.SANDBOX_LABEL,
        **probe,
        "environment": environment,
        "cache": {
            "eligible": cache_key is not None,
            "hit": False,
            "cache_key": cache_key,
            "ttl_seconds": ROLE_PREFLIGHT_CACHE_TTL_SECONDS,
            "error": cache_error,
        },
    }

def _absolute_path(value: Any, field: str, *, must_exist: bool) -> Path:
    raw = _required_string(value, field)
    path = Path(raw).expanduser()
    if not path.is_absolute() or path.is_symlink():
        raise AgentWorkspaceError(f"{field} must be an absolute non-symlink path")
    try:
        if must_exist:
            return path.resolve(strict=True)
        parent = path.parent.resolve(strict=True)
    except OSError as exc:
        raise AgentWorkspaceError(f"{field} is not safely resolvable: {exc}") from exc
    return parent / path.name


def _scope_path(value: Any, field: str) -> str:
    raw = _required_string(value, field, max_length=1024).replace("\\", "/")
    path = PurePosixPath(raw)
    if path.is_absolute() or raw in {".", ".."} or any(part in {"", ".", ".."} for part in path.parts):
        raise AgentWorkspaceError(f"{field} must be a normalized relative path")
    return path.as_posix().rstrip("/")


def _scope_list(value: Any, field: str, *, nonempty: bool = False) -> list[str]:
    if not isinstance(value, list) or len(value) > MAX_PATHS or (nonempty and not value):
        raise AgentWorkspaceError(f"{field} must be a bounded list")
    result = [_scope_path(item, f"{field}[{index}]") for index, item in enumerate(value)]
    if len(set(result)) != len(result):
        raise AgentWorkspaceError(f"{field} contains duplicates")
    return sorted(result)


def _contains(parent: str, child: str) -> bool:
    return child == parent or child.startswith(parent + "/")


def _run(cwd: Path, argv: list[str], *, timeout: int = 120) -> dict[str, Any]:
    completed = subprocess.run(
        argv,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        check=False,
        env=safe_git_environment(),
    )
    return {
        "returncode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }


def _checked(runner: CommandRunner, cwd: Path, argv: list[str], *, label: str) -> dict[str, Any]:
    result = runner(cwd, argv)
    if not isinstance(result, dict) or not isinstance(result.get("returncode"), int):
        raise AgentWorkspaceActionError(f"{label} returned an invalid result")
    if result["returncode"] != 0:
        detail = str(result.get("stderr") or result.get("stdout") or label).strip()
        raise AgentWorkspaceActionError(f"{label} failed: {detail[:2000]}")
    return result


def _run_bytes(cwd: Path, argv: list[str], *, timeout: int = 120) -> dict[str, Any]:
    completed = subprocess.run(
        argv,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=False,
        timeout=timeout,
        check=False,
        env=safe_git_environment(),
    )
    return {
        "returncode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }


def _checked_bytes(cwd: Path, argv: list[str], *, label: str) -> dict[str, Any]:
    result = _run_bytes(cwd, argv)
    if result["returncode"] != 0:
        raw = result.get("stderr") or result.get("stdout") or label.encode("utf-8")
        detail = bytes(raw).decode("utf-8", errors="replace").strip()
        raise AgentWorkspaceActionError(f"{label} failed: {detail[:2000]}")
    return result



def _candidate_snapshot_checked_bytes(
    cwd: Path, argv: list[str], *, label: str,
) -> dict[str, Any]:
    """Run effectful snapshot Git reads with filters masked in the child."""
    if argv[:2] not in (["git", "status"], ["git", "diff"]):
        return _checked_bytes(cwd, argv, label=label)
    try:
        with safe_git_snapshot_filter_effect(cwd, argv) as (command, environment, fds):
            completed = subprocess.run(
                command, cwd=cwd, env=environment, pass_fds=fds,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=120, check=False,
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AgentWorkspaceActionError(
            f"{label} Git filter effect isolation unavailable"
        ) from exc
    result = {
        "returncode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }
    if completed.returncode:
        detail = (completed.stderr or completed.stdout or label.encode()).decode(
            "utf-8", errors="replace"
        ).strip()
        raise AgentWorkspaceActionError(f"{label} failed: {detail[:2000]}")
    return result

def _repo_top(runner: CommandRunner, repo: Path) -> Path:
    result = _checked(runner, repo, ["git", "rev-parse", "--show-toplevel"], label="git top-level")
    return Path(str(result.get("stdout", "")).strip()).resolve(strict=True)


def _git_head(runner: CommandRunner, repo: Path) -> str:
    result = _checked(runner, repo, ["git", "rev-parse", "HEAD"], label="git head")
    head = str(result.get("stdout", "")).strip().lower()
    if SHA40_RE.fullmatch(head) is None:
        raise AgentWorkspaceActionError("git returned an invalid HEAD")
    return head


def _workspace_ownership_mode(manifest: dict[str, Any]) -> str:
    value = manifest.get("resources")
    if not isinstance(value, dict):
        return WORKSPACE_OWNERSHIP_LEGACY
    mode = value.get("ownership_mode", WORKSPACE_OWNERSHIP_LEGACY)
    return mode if isinstance(mode, str) else WORKSPACE_OWNERSHIP_LEGACY


def _lane_backed(manifest: dict[str, Any]) -> bool:
    return _workspace_ownership_mode(manifest) == WORKSPACE_OWNERSHIP_WORK_LANE


def _lane_receipt(
    lane_id: str,
    expected_receipt_sha256: str,
    *,
    read_only: bool = False,
    allow_continuation: bool = False,
) -> dict[str, Any]:
    identifier = _required_string(lane_id, "lane_id", max_length=32).lower()
    expected = _required_string(
        expected_receipt_sha256,
        "expected_lane_receipt_sha256",
        max_length=64,
    ).lower()
    if re.fullmatch(r"[0-9a-f]{32}", identifier) is None:
        raise AgentWorkspaceError("lane_id must be a lowercase 32-character hex identity")
    if SHA256_RE.fullmatch(expected) is None:
        raise AgentWorkspaceError("expected_lane_receipt_sha256 must be a lowercase SHA-256")
    try:
        if read_only:
            # The normal lane lock creates or chmods state; READ_ONLY must
            # reuse an already existing lock without granting write effects.
            root = work_acquire._state_root()
            root_info = root.lstat()
            if (
                not stat.S_ISDIR(root_info.st_mode)
                or root_info.st_uid != os.geteuid()
                or stat.S_IMODE(root_info.st_mode) & 0o077
            ):
                raise PermissionError("work lane state root is not private and owner-controlled")
            descriptor = os.open(
                root / f"{identifier}.lock",
                os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
            )
            try:
                lock_info = os.fstat(descriptor)
                if (
                    not stat.S_ISREG(lock_info.st_mode)
                    or lock_info.st_uid != os.geteuid()
                    or lock_info.st_nlink != 1
                    or stat.S_IMODE(lock_info.st_mode) & 0o077
                ):
                    raise PermissionError("work lane lock is not a private owner-controlled file")
                fcntl.flock(descriptor, fcntl.LOCK_SH)
                receipt = work_acquire._read_state(root / f"{identifier}.json")
            finally:
                os.close(descriptor)
        else:
            with work_acquire._lane_lock(identifier) as receipt_path:
                receipt = work_acquire._read_state(receipt_path)
    except Exception as exc:
        raise AgentWorkspaceError(f"work lane receipt is not safely readable: {_error_summary(exc)}") from exc
    if receipt is None or receipt.get("lane_id") != identifier:
        raise AgentWorkspaceError("work lane receipt is missing or bound to another lane")
    if receipt.get("receipt_sha256") != expected:
        continuation = receipt.get("continuation_preimage")
        worktree = receipt.get("worktree_receipt")
        lifecycle = worktree.get("lifecycle") if isinstance(worktree, dict) else None
        physical = (
            lifecycle.get("physical_checkout")
            if isinstance(lifecycle, dict) else None
        )
        inputs = receipt.get("inputs")
        # Only an existing workspace may use an exact WorkAcquire
        # CONTINUE_EXISTING renewal. New workspace creation still requires
        # the caller's precise current receipt SHA. Later binding validation
        # compares every immutable source/admission/lifecycle field against
        # the workspace's saved binding; renewed leases never create a writer.
        if not (
            allow_continuation
            and receipt.get("decision") == "CONTINUE_EXISTING"
            and type(receipt.get("attempt_count")) is int
            and receipt["attempt_count"] >= 2
            and isinstance(continuation, dict)
            and continuation.get("kind") == "grabowski.work_lane_continuation_preimage"
            and continuation.get("lane_id") == identifier
            and continuation.get("preimage_sha256") == work_acquire._sha(
                {key: value for key, value in continuation.items() if key != "preimage_sha256"}
            )
            and isinstance(inputs, dict)
            and isinstance(worktree, dict)
            and isinstance(lifecycle, dict)
            and isinstance(physical, dict)
            and SHA256_RE.fullmatch(str(worktree.get("durable_receipt_sha256", ""))) is not None
            and continuation.get("prior_worktree_receipt_sha256") == worktree["durable_receipt_sha256"]
            and continuation.get("checkout_key") == lifecycle.get("checkout_key")
            and continuation.get("checkout_path") == inputs.get("target_path")
            and continuation.get("branch") == inputs.get("branch")
            and continuation.get("head") == inputs.get("base_head")
            and continuation.get("ensure_head") == inputs.get("base_head")
            and continuation.get("physical_identity_sha256") == physical.get("physical_identity_sha256")
            and continuation.get("lifecycle_retention_until_unix") == lifecycle.get("expires_at_unix")
            and continuation.get("lifecycle_updated_at_unix") == lifecycle.get("updated_at_unix")
        ):
            raise AgentWorkspaceError("work lane receipt digest drifted from the expected binding")
    if receipt.get("state") != "ready":
        raise AgentWorkspaceError("work lane is not ready")
    if receipt.get("terminal_closeout") is not None:
        raise AgentWorkspaceError("work lane already has terminal closeout state")
    return receipt


def _lane_write_scope(inputs: dict[str, Any], repo: Path, worktree: Path) -> list[str]:
    raw_keys = inputs.get("resource_keys")
    if not isinstance(raw_keys, list) or any(not isinstance(key, str) for key in raw_keys):
        raise AgentWorkspaceError("work lane resource scope is invalid")
    try:
        keys = resources.normalize_resource_keys(raw_keys)
    except Exception as exc:
        raise AgentWorkspaceError(f"work lane resource scope is invalid: {_error_summary(exc)}") from exc
    repo_prefix = f"path:{repo}{os.sep}"
    worktree_key = f"path:{worktree}"
    relative: list[str] = []
    for key in keys:
        if key == worktree_key or not key.startswith(repo_prefix):
            continue
        candidate = Path(key[len("path:"):])
        try:
            relative.append(candidate.relative_to(repo).as_posix())
        except ValueError as exc:
            raise AgentWorkspaceError("work lane write scope escapes the repository") from exc
    return _scope_list(relative, "work lane write scope", nonempty=True)


def _validate_work_lane_binding(
    *,
    lane_id: str,
    expected_receipt_sha256: str,
    binding_kind: str,
    binding_id: str,
    repository: Path,
    expected_base_head: str,
    writer_branch: str,
    writer_worktree: Path,
    allowed_paths: list[str],
    runtime_deadline_unix: int,
    runner: CommandRunner,
    read_only: bool = False,
    allow_continuation: bool = False,
) -> dict[str, Any]:
    receipt = _lane_receipt(
        lane_id, expected_receipt_sha256,
        read_only=read_only, allow_continuation=allow_continuation,
    )
    inputs = receipt.get("inputs")
    authority = receipt.get("authority")
    if not isinstance(inputs, dict) or receipt.get("inputs_sha256") != work_acquire._sha(inputs):
        raise AgentWorkspaceError("work lane input integrity is invalid")
    lane_identity = {
        key: value
        for key, value in inputs.items()
        if key not in {"lane_id", "lease_owner_id", "ttl_seconds"}
    }
    if (
        inputs.get("lane_id") != lane_id
        or inputs.get("lease_owner_id") != f"lane:{lane_id}"
        or work_acquire._sha(lane_identity)[:32] != lane_id
    ):
        raise AgentWorkspaceError("work lane identity digest is invalid")
    if not isinstance(authority, dict):
        raise AgentWorkspaceError("work lane authority is missing")
    if inputs.get("scoped_writer_command") is not None:
        raise AgentWorkspaceError(
            "work lane already configured a scoped writer command"
        )
    if receipt.get("writer_job") is not None or receipt.get("writer_start") is not None:
        raise AgentWorkspaceError(
            "work lane already has scoped writer execution state"
        )
    if (
        isinstance(runtime_deadline_unix, bool)
        or not isinstance(runtime_deadline_unix, int)
        or runtime_deadline_unix <= 0
    ):
        raise AgentWorkspaceError("workspace runtime deadline is invalid")
    source = inputs.get("source")
    scoped_writer = inputs.get("scoped_writer")
    if (
        not isinstance(source, dict)
        or source.get("kind") != binding_kind
        or source.get("id") != binding_id
    ):
        raise AgentWorkspaceError("workspace binding does not match work lane source authority")
    if (
        not isinstance(scoped_writer, dict)
        or not isinstance(scoped_writer.get("actor"), str)
        or not scoped_writer.get("actor")
        or scoped_writer.get("role") != "scoped_writer"
        or authority.get("scoped_writer") != scoped_writer
        or authority.get("source") != source
    ):
        raise AgentWorkspaceError("work lane scoped-writer authority is invalid")
    lane_owner = f"lane:{lane_id}"
    expected_identity = {
        "repo": str(repository),
        "base_head": expected_base_head,
        "branch": writer_branch,
        "target_path": str(writer_worktree),
        "lease_owner_id": lane_owner,
    }
    for field, expected in expected_identity.items():
        if inputs.get(field) != expected:
            raise AgentWorkspaceError(f"workspace {field} does not match work lane authority")
    lane_scope = _lane_write_scope(inputs, repository, writer_worktree)
    if lane_scope != allowed_paths:
        raise AgentWorkspaceError("workspace allowed_paths do not exactly match work lane write scope")
    raw_keys = inputs.get("resource_keys")
    assert isinstance(raw_keys, list)
    lease_keys = resources.normalize_resource_keys(raw_keys)
    observed_at = _now()
    for key in lease_keys:
        try:
            # READ_ONLY status must never initialize, migrate, or write
            # SQLite WAL/SHM while checking another writer's lane.
            lease = (
                resources.inspect_resource(key, read_only=True)
                if read_only
                else resources.inspect_resource(key)
            )
        except Exception as exc:
            raise AgentWorkspaceError(f"work lane lease is not observable: {key}: {_error_summary(exc)}") from exc
        if (
            not isinstance(lease, dict)
            or lease.get("owner_id") != lane_owner
            or not isinstance(lease.get("expires_at_unix"), int)
            or isinstance(lease.get("expires_at_unix"), bool)
            or int(lease["expires_at_unix"]) <= observed_at
        ):
            raise AgentWorkspaceError(f"work lane lease is not live and exactly owned: {key}")
        if int(lease["expires_at_unix"]) < runtime_deadline_unix:
            raise AgentWorkspaceError(
                f"work lane lease does not cover workspace runtime deadline: {key}"
            )
    worktree_receipt = receipt.get("worktree_receipt")
    if not isinstance(worktree_receipt, dict) or worktree_receipt.get("result_state") not in {"CREATED", "ALREADY_CORRECT"}:
        raise AgentWorkspaceError("work lane has no successful checkout receipt")
    post_state = worktree_receipt.get("post_state")
    if (
        not isinstance(post_state, dict)
        or post_state.get("repo") != str(repository)
        or post_state.get("target_path") != str(writer_worktree)
        or post_state.get("requested_head") != expected_base_head
        or post_state.get("requested_branch") != writer_branch
        or post_state.get("target_registered") is not True
        or post_state.get("matches_requested_state") is not True
    ):
        raise AgentWorkspaceError("work lane checkout receipt does not match the requested workspace")
    admission = worktree_receipt.get("work_admission")
    if (
        not work_admission.has_verified_isolation_evidence(admission)
        or not isinstance(admission, dict)
        or admission.get("owner_id") != lane_owner
        or admission.get("repository") != str(repository)
        or admission.get("branch") != writer_branch
        or admission.get("target_path") != str(writer_worktree)
    ):
        raise AgentWorkspaceError("work lane repository admission is missing or mismatched")
    lifecycle = worktree_receipt.get("lifecycle")
    if (
        not isinstance(lifecycle, dict)
        or lifecycle.get("owner_id") != lane_owner
        or lifecycle.get("checkout_path") != str(writer_worktree)
        or lifecycle.get("expected_head") != expected_base_head
        or lifecycle.get("expected_branch") != writer_branch
        or lifecycle.get("automatic_cleanup_authorized") is not False
        or not isinstance(lifecycle.get("checkout_key"), str)
    ):
        raise AgentWorkspaceError("work lane checkout lifecycle is missing or mismatched")
    lifecycle_deadline = lifecycle.get("expires_at_unix")
    if (
        isinstance(lifecycle_deadline, bool)
        or not isinstance(lifecycle_deadline, int)
        or lifecycle_deadline < runtime_deadline_unix
    ):
        raise AgentWorkspaceError(
            "work lane checkout lifecycle does not cover workspace runtime deadline"
        )
    try:
        top_level, _common_dir, checkout = checkouts._worktree_for_path(
            checkouts._resolve_repo(repository), writer_worktree
        )
        checkouts._require_linked(checkout)
        # Status is READ_ONLY even when a checkout WAL exists: mode=ro
        # alone can create or update SQLite -shm, so fail closed instead.
        with (checkouts._strict_inventory_readonly_scope() if read_only else nullcontext()):
            live_lifecycle = checkouts._lifecycle_bindings(
                [str(lifecycle["checkout_key"])]
            ).get(str(lifecycle["checkout_key"]))
    except Exception as exc:
        raise AgentWorkspaceError(f"work lane checkout is not safely observable: {_error_summary(exc)}") from exc
    if (
        top_level != repository
        or checkout.get("checkout_key") != lifecycle.get("checkout_key")
        or checkout.get("head") != expected_base_head
        or checkout.get("branch") != writer_branch
    ):
        raise AgentWorkspaceError("live work lane checkout drifted from its receipt")
    if (
        not isinstance(live_lifecycle, dict)
        or live_lifecycle.get("owner_id") != lane_owner
        or live_lifecycle.get("checkout_path") != str(writer_worktree)
        or live_lifecycle.get("expected_head") != expected_base_head
        or live_lifecycle.get("expected_branch") != writer_branch
        or live_lifecycle.get("phase") != "active"
        or int(live_lifecycle.get("retention_until_unix") or 0) <= observed_at
    ):
        raise AgentWorkspaceError("live work lane checkout lifecycle drifted from its receipt")
    if int(live_lifecycle["retention_until_unix"]) < runtime_deadline_unix:
        raise AgentWorkspaceError(
            "live work lane checkout lifecycle does not cover workspace runtime deadline"
        )
    binding = {
        "schema_version": 1,
        "lane_id": lane_id,
        "receipt_sha256": expected_receipt_sha256,
        "inputs_sha256": receipt["inputs_sha256"],
        "lease_owner_id": lane_owner,
        "lease_keys": lease_keys,
        "runtime_deadline_unix": runtime_deadline_unix,
        "write_paths": lane_scope,
        "source": source,
        "scoped_writer": scoped_writer,
        "repository_admission_sha256": admission.get("assessment_sha256"),
        "repository_admission": admission,
        "checkout_lifecycle": lifecycle,
    }
    binding["binding_sha256"] = _sha256_json(binding)
    return binding


def _lane_binding_status(
    manifest: dict[str, Any],
    runner: CommandRunner = _run,
    *,
    read_only: bool = True,
) -> dict[str, Any]:
    if not isinstance(read_only, bool):
        raise ValueError("read_only must be boolean")
    if not _lane_backed(manifest):
        return {"mode": WORKSPACE_OWNERSHIP_LEGACY, "required": False, "valid": True}
    resources_value = manifest.get("resources")
    lane_binding = resources_value.get("lane_binding") if isinstance(resources_value, dict) else None
    if not isinstance(lane_binding, dict):
        return {"mode": WORKSPACE_OWNERSHIP_WORK_LANE, "required": True, "valid": False, "error": "lane_binding_missing"}
    try:
        observed = _validate_work_lane_binding(
            lane_id=str(lane_binding.get("lane_id", "")),
            expected_receipt_sha256=str(lane_binding.get("receipt_sha256", "")),
            binding_kind=str(manifest.get("binding", {}).get("kind", "")),
            binding_id=str(manifest.get("binding", {}).get("id", "")),
            repository=Path(str(manifest.get("repository", ""))),
            expected_base_head=str(manifest.get("expected_base_head", "")),
            writer_branch=str(manifest.get("writer_branch", "")),
            writer_worktree=Path(str(manifest.get("writer_worktree", ""))),
            allowed_paths=list(manifest.get("scope", {}).get("allowed_paths", [])),
            runtime_deadline_unix=(
                resources_value.get("runtime_deadline_unix")
                if isinstance(resources_value, dict)
                else None
            ),
            runner=runner,
            read_only=read_only,
            allow_continuation=True,
        )
        if observed != lane_binding:
            raise AgentWorkspaceError("live work lane binding differs from immutable workspace binding")
    except Exception as exc:
        return {
            "mode": WORKSPACE_OWNERSHIP_WORK_LANE,
            "required": True,
            "valid": False,
            "lane_id": lane_binding.get("lane_id"),
            "receipt_sha256": lane_binding.get("receipt_sha256"),
            "error": _error_summary(exc),
        }
    return {
        "mode": WORKSPACE_OWNERSHIP_WORK_LANE,
        "required": True,
        "valid": True,
        "lane_id": observed["lane_id"],
        "receipt_sha256": observed["receipt_sha256"],
        "binding_sha256": observed["binding_sha256"],
        "lease_owner_id": observed["lease_owner_id"],
        "checkout_key": observed["checkout_lifecycle"]["checkout_key"],
    }


def _require_live_lane_binding(manifest: dict[str, Any], runner: CommandRunner = _run) -> dict[str, Any]:
    # The writer path may observe an active WAL, but it must pass central
    # mutation admission before inspect_resource can open or migrate the store.
    if _lane_backed(manifest):
        operator._require_operator_mutation("resource_lease")
    status = _lane_binding_status(manifest, runner, read_only=False)
    if status.get("valid") is not True:
        raise AgentWorkspaceError(f"work lane binding is not live and exact: {status.get('error')}")
    return status


def _slug(value: str, *, limit: int = 24) -> str:
    normalized = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return (normalized or "workspace")[:limit].rstrip("-")


def _workspace_identity(binding_kind: str, binding_id: str, repo: Path, base_head: str) -> tuple[str, str]:
    digest = hashlib.sha256(
        "\n".join((binding_kind, binding_id, str(repo), base_head)).encode("utf-8")
    ).hexdigest()[:12]
    workspace_id = f"gaw-{_slug(repo.name, limit=18)}-{_slug(binding_id, limit=22)}-{digest}"
    if len(workspace_id) > 80:
        workspace_id = f"gaw-{_slug(repo.name, limit=18)}-{digest}"
    if WORKSPACE_ID_RE.fullmatch(workspace_id) is None:
        raise AgentWorkspaceError("could not derive a valid workspace id")
    return workspace_id, workspace_id


def _lane_workspace_identity(binding_id: str, repo: Path, lane_id: str) -> tuple[str, str]:
    identifier = _required_string(lane_id, "lane_id", max_length=32).lower()
    if re.fullmatch(r"[0-9a-f]{32}", identifier) is None:
        raise AgentWorkspaceError("lane_id must be a lowercase 32-character hex identity")
    workspace_id = (
        f"gaw-{_slug(repo.name, limit=18)}-{_slug(binding_id, limit=22)}-{identifier}"
    )
    if len(workspace_id) > 80:
        workspace_id = f"gaw-{_slug(repo.name, limit=18)}-{identifier}"
    if WORKSPACE_ID_RE.fullmatch(workspace_id) is None:
        raise AgentWorkspaceError("could not derive a valid lane-backed workspace id")
    return workspace_id, workspace_id


def _ensure_root(*, create: bool = True) -> Path:
    root = WORKSPACE_ROOT
    if root.is_symlink():
        raise PermissionError(f"agent workspace root may not be a symlink: {root}")
    if create:
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        root.chmod(0o700)
    elif not root.is_dir():
        raise AgentWorkspaceError("agent workspace root is unavailable")
    root_info = root.stat()
    if root_info.st_uid != os.geteuid() or stat.S_IMODE(root_info.st_mode) & 0o077:
        raise PermissionError("agent workspace root is not private and owner-controlled")
    return root.resolve(strict=True)


def _workspace_dir(workspace_id: str, *, create: bool = False) -> Path:
    if WORKSPACE_ID_RE.fullmatch(workspace_id) is None:
        raise AgentWorkspaceError("invalid workspace_id")
    root = _ensure_root(create=create)
    path = root / workspace_id
    if path.exists() and path.is_symlink():
        raise PermissionError("workspace directory may not be a symlink")
    if create:
        path.mkdir(mode=0o700)
    if not path.is_dir():
        raise AgentWorkspaceError(f"unknown workspace: {workspace_id}")
    return path


def _fdopen_owned(descriptor: int, *args: Any, **kwargs: Any):
    try:
        return os.fdopen(descriptor, *args, **kwargs)
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise


def _lock(workspace_id: str, *, create: bool = False):
    path = _workspace_dir(workspace_id, create=create) / ".lock"
    descriptor = os.open(
        path,
        os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW,
        0o600,
    )
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or opened.st_uid != os.getuid()
            or stat.S_IMODE(opened.st_mode) & 0o077
        ):
            raise PermissionError("workspace lock must be one owner-controlled private regular file")
    except BaseException:
        os.close(descriptor)
        raise
    handle = _fdopen_owned(descriptor, "r+")
    try:
        deadline = time.monotonic() + WORKSPACE_LOCK_TIMEOUT_SECONDS
        while True:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError as exc:
                if time.monotonic() >= deadline:
                    raise TimeoutError("workspace lock acquisition timed out") from exc
                time.sleep(WORKSPACE_LOCK_POLL_SECONDS)
    except BaseException:
        handle.close()
        raise
    return handle


def _atomic_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.exists() and (path.is_symlink() or path.stat().st_nlink != 1):
        raise PermissionError(f"unsafe workspace state path: {path}")
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with _fdopen_owned(descriptor, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=True, sort_keys=True, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    finally:
        if temporary.exists():
            temporary.unlink()


def _atomic_bounded_chunks(
    path: Path,
    chunks: Iterable[bytes],
    *,
    max_bytes: int,
) -> tuple[int, str]:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.exists() and (path.is_symlink() or path.stat().st_nlink != 1):
        raise PermissionError(f"unsafe workspace artifact path: {path}")
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    total = 0
    digest = hashlib.sha256()
    try:
        with _fdopen_owned(descriptor, "wb") as handle:
            for chunk in chunks:
                if not isinstance(chunk, bytes):
                    raise TypeError("workspace artifact chunks must be bytes")
                total += len(chunk)
                if total > max_bytes:
                    raise AgentWorkspaceActionError("writer patch is empty or exceeds the safety boundary")
                handle.write(chunk)
                digest.update(chunk)
            if total == 0:
                raise AgentWorkspaceActionError("writer patch is empty or exceeds the safety boundary")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if temporary.exists():
            temporary.unlink()
    return total, digest.hexdigest()


def _load_json(path: Path) -> dict[str, Any]:
    try:
        descriptor = os.open(
            path,
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
        )
    except OSError as exc:
        if isinstance(exc, FileNotFoundError):
            raise
        raise PermissionError(f"unsafe workspace state path: {path}") from exc
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) & 0o077
        ):
            raise PermissionError(f"unsafe workspace state path: {path}")
        if metadata.st_size > MAX_STATE_JSON_BYTES:
            raise AgentWorkspaceError(
                f"workspace state exceeds {MAX_STATE_JSON_BYTES} bytes: {path}"
            )
        owned_descriptor = descriptor
        descriptor = -1
        handle = _fdopen_owned(owned_descriptor, "r", encoding="utf-8")
        with handle:
            payload = handle.read(MAX_STATE_JSON_BYTES + 1)
        if len(payload.encode("utf-8")) > MAX_STATE_JSON_BYTES:
            raise AgentWorkspaceError(
                f"workspace state exceeds {MAX_STATE_JSON_BYTES} bytes: {path}"
            )
        value = json.loads(payload)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    if not isinstance(value, dict):
        raise AgentWorkspaceError(f"workspace state is not an object: {path}")
    return value


def _event_log_path(workspace_id: str) -> Path:
    return _workspace_dir(workspace_id) / "events.jsonl"


def _event_log_sequence(path: Path, workspace_id: str) -> int:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return 0
    if path.is_symlink() or not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise PermissionError("workspace event log must be one private regular file")
    if metadata.st_size > MAX_WORKSPACE_EVENT_BYTES:
        raise AgentWorkspaceError("workspace event log byte limit reached")
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1:
            raise PermissionError("workspace event log descriptor is unsafe")
        raw = os.read(descriptor, MAX_WORKSPACE_EVENT_BYTES + 1)
    finally:
        os.close(descriptor)
    if len(raw) > MAX_WORKSPACE_EVENT_BYTES:
        raise AgentWorkspaceError("workspace event log byte limit reached")
    expected = 1
    for line in raw.splitlines():
        if not line:
            continue
        if expected > MAX_WORKSPACE_EVENTS:
            raise AgentWorkspaceError("workspace event count limit reached")
        try:
            event = json.loads(line)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AgentWorkspaceError("workspace event log contains invalid JSON") from exc
        if not isinstance(event, dict):
            raise AgentWorkspaceError("workspace event log contains a non-object")
        observed_hash = event.get("event_sha256")
        unsigned = {key: value for key, value in event.items() if key != "event_sha256"}
        if (
            event.get("schema_version") != 1
            or event.get("workspace_id") != workspace_id
            or event.get("sequence") != expected
            or not isinstance(observed_hash, str)
            or observed_hash != _sha256_json(unsigned)
        ):
            raise AgentWorkspaceError("workspace event log integrity is invalid")
        expected += 1
    return expected - 1


def _append_workspace_event(
    manifest: dict[str, Any],
    event_type: str,
    *,
    role: str | None = None,
    outcome: str | None = None,
    evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Append one bounded, redacted workspace lifecycle event."""
    workspace_id = _required_string(manifest.get("workspace_id"), "workspace_id", max_length=80)
    clean_type = _required_string(event_type, "event_type", max_length=80)
    if role is not None and role not in (*ALL_ROLES, "observer"):
        raise AgentWorkspaceError("invalid workspace event role")
    path = _event_log_path(workspace_id)
    current_sequence = _event_log_sequence(path, workspace_id)
    manifest_sequence = int(manifest.get("event_sequence", 0))
    if manifest_sequence > current_sequence:
        raise AgentWorkspaceError("workspace manifest event sequence is ahead of event log")
    if current_sequence >= MAX_WORKSPACE_EVENTS:
        raise AgentWorkspaceError("workspace event count limit reached")
    event = {
        "schema_version": 1,
        "workspace_id": workspace_id,
        "sequence": current_sequence + 1,
        "event_type": clean_type,
        "recorded_at": _utc(),
        "role": role,
        "outcome": None if outcome is None else _required_string(outcome, "outcome", max_length=120),
        "evidence": evidence or {},
    }
    event["event_sha256"] = _sha256_json(event)
    line = (_canonical_json(event) + "\n").encode("utf-8")
    if len(line) > 16384:
        raise AgentWorkspaceError("workspace event exceeds bounded size")
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        metadata = None
    if metadata is not None:
        if path.is_symlink() or not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise PermissionError("workspace event log must be one private regular file")
        if metadata.st_size + len(line) > MAX_WORKSPACE_EVENT_BYTES:
            raise AgentWorkspaceError("workspace event log byte limit reached")
    descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1 or stat.S_IMODE(opened.st_mode) != 0o600:
            raise PermissionError("workspace event log descriptor is unsafe")
        os.write(descriptor, line)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    manifest["event_sequence"] = event["sequence"]
    return event


def _manifest_path(workspace_id: str) -> Path:
    return _workspace_dir(workspace_id) / "manifest.json"


def _manifest(workspace_id: str) -> dict[str, Any]:
    value = _load_json(_manifest_path(workspace_id))
    if value.get("schema_version") != SCHEMA_VERSION or value.get("workspace_id") != workspace_id:
        raise AgentWorkspaceError("workspace manifest identity mismatch")
    return value


def _write_manifest(value: dict[str, Any]) -> None:
    value = dict(value)
    value["updated_at"] = _utc()
    _atomic_json(_manifest_path(str(value["workspace_id"])), value)


def _tmux_result(argv: list[str], *, timeout: int = 30) -> dict[str, Any]:
    if not TMUX.is_file() or not os.access(TMUX, os.X_OK):
        raise AgentWorkspaceActionError(f"tmux executable unavailable: {TMUX}")
    return _run(Path.home(), [str(TMUX), *argv], timeout=timeout)


def _tmux_has_session(session: str) -> bool:
    result = _tmux_result(["has-session", "-t", session])
    return result["returncode"] == 0


def _tmux_exact_target(session: str) -> str:
    return f"={session}"


def _tmux_has_exact_session(session: str) -> bool:
    result = _tmux_result(["has-session", "-t", _tmux_exact_target(session)])
    return result["returncode"] == 0


def _tmux_exact_session_identity(session: str) -> dict[str, Any] | None:
    result = _tmux_result(
        [
            "display-message",
            "-p",
            "-t",
            _tmux_exact_target(session),
            "#{session_id}\t#{session_created}",
        ]
    )
    if result.get("returncode") != 0:
        return None
    lines = str(result.get("stdout") or "").splitlines()
    if len(lines) != 1:
        raise AgentWorkspaceActionError("tmux exact session identity is invalid")
    parts = lines[0].split("\t")
    if len(parts) != 2:
        raise AgentWorkspaceActionError("tmux exact session identity is invalid")
    session_id, session_created = parts
    if (
        not session_id.startswith("$")
        or not session_id[1:].isdigit()
        or not session_created.isdigit()
    ):
        raise AgentWorkspaceActionError("tmux exact session identity is invalid")
    return {"session_id": session_id, "session_created": int(session_created)}


def _valid_tmux_session_identity(value: object) -> bool:
    return (
        isinstance(value, dict)
        and set(value) == {"session_id", "session_created"}
        and isinstance(value.get("session_id"), str)
        and str(value["session_id"]).startswith("$")
        and str(value["session_id"])[1:].isdigit()
        and isinstance(value.get("session_created"), int)
        and not isinstance(value.get("session_created"), bool)
        and int(value["session_created"]) >= 0
    )


def _tmux_pane_ids(session: str) -> set[str]:
    result = _tmux_result(["list-panes", "-t", f"{session}:agents", "-F", "#{pane_id}"])
    if result["returncode"] != 0:
        raise AgentWorkspaceActionError(str(result.get("stderr") or "tmux list-panes failed"))
    pane_ids = {line.strip() for line in str(result.get("stdout", "")).splitlines() if line.strip()}
    if not pane_ids or any(PANE_ID_RE.fullmatch(pane_id) is None for pane_id in pane_ids):
        raise AgentWorkspaceActionError("tmux pane inventory is invalid")
    return pane_ids


def _task_public(task_id: str | None, *, read_only: bool = False) -> dict[str, Any]:
    if task_id is None:
        return {"task_id": None, "state": "not_started", "terminal": False}
    try:
        # Read-only workspace views never refresh persisted task or lease state;
        # authorized writer/reconcile workflows retain their original semantics.
        value = (
            tasks.grabowski_task_peek(task_id)
            if read_only
            else tasks.grabowski_task_status(task_id)
        )
    except Exception as exc:
        return {
            "task_id": task_id,
            "state": "observation_error",
            "terminal": False,
            "error": _error_summary(exc),
            "reconcile_required": True,
        }
    state = str(value.get("state", "unknown"))
    public = {
        "task_id": task_id,
        "host": value.get("host"),
        "unit": value.get("unit"),
        "state": state,
        "terminal": state in TERMINAL_TASK_STATES,
        "attempt": value.get("attempt"),
        "resume_policy": value.get("resume_policy"),
        "argv_sha256": value.get("argv_sha256"),
        "cwd": value.get("cwd"),
        "outcome_receipt": value.get("outcome_receipt"),
    }
    if value.get("reconcile_required") or state == "outcome_unknown":
        public["reconcile_required"] = True
    for key in ("persisted_state", "observation_mode", "observation_unavailable_reason"):
        if key in value:
            public[key] = value[key]
    return public


def _stat_identity(metadata: os.stat_result) -> tuple[int, ...]:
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


def _read_bureau_task(
    path: Path, *, require_immutable: bool
) -> tuple[dict[str, Any], bytes]:
    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise AgentWorkspaceError(f"Bureau task is unavailable: {path.name}") from exc
    if resolved != path or path.is_symlink():
        raise AgentWorkspaceError(f"Bureau task path is unsafe: {path.name}")
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise AgentWorkspaceError(f"Bureau task cannot be opened safely: {path.name}") from exc
    try:
        opened = os.fstat(descriptor)
        linked = path.lstat()
        if (
            not stat.S_ISREG(opened.st_mode)
            or not stat.S_ISREG(linked.st_mode)
            or opened.st_nlink != 1
            or _stat_identity(opened) != _stat_identity(linked)
            or opened.st_size > MAX_STATE_JSON_BYTES
        ):
            raise AgentWorkspaceError(f"Bureau task file is unsafe: {path.name}")
        if require_immutable and stat.S_IMODE(opened.st_mode) & 0o222:
            raise AgentWorkspaceError(f"Bureau canonical task file is not immutable: {path.name}")
        chunks: list[bytes] = []
        remaining = MAX_STATE_JSON_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(64 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if len(raw) > MAX_STATE_JSON_BYTES:
            raise AgentWorkspaceError(f"Bureau task exceeds size limit: {path.name}")
        after = os.fstat(descriptor)
        rebound = path.lstat()
        if (
            _stat_identity(opened) != _stat_identity(after)
            or _stat_identity(opened) != _stat_identity(rebound)
        ):
            raise AgentWorkspaceError(f"Bureau task changed while reading: {path.name}")
    finally:
        os.close(descriptor)
    try:
        task = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AgentWorkspaceError(f"Bureau task JSON is invalid: {path.stem}") from exc
    if not isinstance(task, dict):
        raise AgentWorkspaceError(f"Bureau task JSON is not an object: {path.stem}")
    return task, raw


def _verify_bureau_binding(
    binding_kind: str,
    binding_id: str,
    *,
    runner: CommandRunner = _run,
) -> dict[str, Any]:
    if not BUREAU.is_file() or not os.access(BUREAU, os.X_OK):
        raise AgentWorkspaceError(f"Bureau executable unavailable: {BUREAU}")
    command_cwd = _bureau_command_cwd()
    if binding_kind == "thread_focus":
        result = _checked(
            runner,
            command_cwd,
            [
                str(BUREAU), "--json", "live-list",
                "--kind", "thread_focus", "--thread-id", binding_id, "--limit", "50",
            ],
            label="Bureau thread focus lookup",
        )
        payload = _bureau_result_payload(result.get("stdout"), "Bureau thread focus lookup")
        records = payload.get("records") if isinstance(payload, dict) else None
        if not isinstance(records, list):
            raise AgentWorkspaceError("Bureau thread focus lookup omitted records")
        matches: list[dict[str, Any]] = []
        for item in records:
            record = item.get("record") if isinstance(item, dict) else None
            if (
                isinstance(record, dict)
                and record.get("kind") == "thread_focus"
                and record.get("thread_id") == binding_id
                and record.get("status") == "active"
            ):
                matches.append(item)
        if len(matches) != 1:
            raise AgentWorkspaceError(
                f"Bureau thread focus must resolve to exactly one active record; found {len(matches)}"
            )
        match = matches[0]
        record = match["record"]
        evidence = {
            "source": "bureau-live-register",
            "kind": "thread_focus",
            "id": binding_id,
            "status": "active",
            "event_id": match.get("event_id"),
            "repo": record.get("repo"),
            "worker_id": record.get("worker_id"),
            "does_not_establish": record.get("does_not_establish", []),
        }
        evidence["evidence_sha256"] = _sha256_json(evidence)
        return evidence
    if binding_kind == "bureau_task":
        if BUREAU_TASK_ID_RE.fullmatch(binding_id) is None:
            raise AgentWorkspaceError("bureau_task binding_id has an invalid format")
        truth = _checked(
            runner,
            command_cwd,
            [
                str(BUREAU), "--json", "registry-truth",
                "--strict", "--no-baseline-probe",
            ],
            label="Bureau registry truth",
        )
        truth_payload, runtime_identity = _bureau_result_envelope(
            truth.get("stdout"), "Bureau registry truth"
        )
        if not isinstance(truth_payload, dict) or truth_payload.get("healthy") is not True:
            raise AgentWorkspaceError("Bureau registry truth is not healthy")
        if runtime_identity is None:
            root = _legacy_bureau_root()
            registry_source = "legacy-explicit-root"
        else:
            root = _canonical_bureau_registry_root(
                runtime_identity, "Bureau registry truth"
            )
            registry_source = "canonical-runtime-snapshot"
        task_path = root / "registry" / "tasks" / f"{binding_id}.json"
        task, task_bytes = _read_bureau_task(
            task_path,
            require_immutable=runtime_identity is not None,
        )
        if task.get("id") != binding_id:
            raise AgentWorkspaceError("Bureau task identity mismatch")
        state = task.get("state")
        if state not in {"inbox", "planned", "ready"}:
            raise AgentWorkspaceError(f"Bureau task is not actionable: {binding_id} state={state}")
        task_sha256 = hashlib.sha256(task_bytes).hexdigest()
        evidence = {
            "source": "bureau-task-registry",
            "registry_source": registry_source,
            "kind": "bureau_task",
            "id": binding_id,
            "state": state,
            "title": task.get("title"),
            "task_sha256": task_sha256,
            "registry_healthy": True,
        }
        evidence["evidence_sha256"] = _sha256_json(evidence)
        return evidence
    raise AgentWorkspaceError(f"unsupported binding_kind: {binding_kind}")


def _remote_branch_collision(repo: Path, branch: str, runner: CommandRunner) -> bool:
    for ref in (f"refs/heads/{branch}", f"refs/remotes/origin/{branch}"):
        probe = runner(repo, ["git", "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"])
        rc = int(probe.get("returncode", 1))
        if rc == 0:
            return True
        if rc != 1:
            detail = str(probe.get("stderr") or probe.get("stdout") or ref).strip()
            raise AgentWorkspaceActionError(f"branch collision check failed: {detail[:2000]}")
    origin = runner(repo, ["git", "remote", "get-url", "origin"])
    origin_rc = int(origin.get("returncode", 1))
    if origin_rc == 2:
        return False
    if origin_rc != 0:
        detail = str(origin.get("stderr") or origin.get("stdout") or "origin lookup").strip()
        raise AgentWorkspaceActionError(f"origin lookup failed: {detail[:2000]}")
    live = runner(
        repo,
        ["git", "ls-remote", "--exit-code", "--heads", "origin", f"refs/heads/{branch}"],
    )
    live_rc = int(live.get("returncode", 1))
    if live_rc == 0:
        return True
    if live_rc == 2:
        return False
    detail = str(live.get("stderr") or live.get("stdout") or "remote branch lookup").strip()
    raise AgentWorkspaceActionError(f"remote branch lookup failed: {detail[:2000]}")


def _normalize_create(
    *,
    binding_kind: str,
    binding_id: str,
    repository: str,
    expected_base_head: str,
    writer_branch: str,
    writer_worktree: str,
    allowed_paths: list[str],
    forbidden_paths: list[str],
    writer_argv: list[str],
    test_argv: list[str],
    review_argv: list[str],
    runtime_seconds: int,
    memory_max_bytes: int | None,
    runner: CommandRunner,
    binding_verifier: BindingVerifier | None = None,
    route_evidence: dict[str, Any] | None = None,
    lane_id: str | None = None,
    expected_lane_receipt_sha256: str | None = None,
    runtime_deadline_unix: int | None = None,
) -> dict[str, Any]:
    lane_mode = lane_id is not None or expected_lane_receipt_sha256 is not None
    if lane_mode and (
        not isinstance(lane_id, str)
        or not isinstance(expected_lane_receipt_sha256, str)
    ):
        raise AgentWorkspaceError(
            "lane-backed workspace requires lane_id and expected_lane_receipt_sha256 together"
        )
    kind = _required_string(binding_kind, "binding_kind", max_length=32)
    if not lane_mode and kind not in BINDING_KINDS:
        raise AgentWorkspaceError(f"binding_kind must be one of {sorted(BINDING_KINDS)}")
    binding = _required_string(binding_id, "binding_id", max_length=256)
    binding_evidence: dict[str, Any]
    if lane_mode:
        binding_evidence = {}
    else:
        verifier = _verify_bureau_binding if binding_verifier is None else binding_verifier
        binding_evidence = verifier(kind, binding)
        if not isinstance(binding_evidence, dict) or binding_evidence.get("id") != binding:
            raise AgentWorkspaceError("Bureau binding verifier returned mismatched evidence")
    repo = _absolute_path(repository, "repository", must_exist=True)
    if _repo_top(runner, repo) != repo:
        raise AgentWorkspaceError("repository must be the canonical checkout root")
    base_head = _required_string(expected_base_head, "expected_base_head", max_length=40).lower()
    if SHA40_RE.fullmatch(base_head) is None:
        raise AgentWorkspaceError("expected_base_head must be a full lowercase Git SHA")
    resolved = _checked(
        runner,
        repo,
        ["git", "rev-parse", "--verify", f"{base_head}^{{commit}}"],
        label="baseline resolution",
    )
    if str(resolved.get("stdout", "")).strip() != base_head:
        raise AgentWorkspaceError("expected_base_head did not resolve exactly")
    if _git_head(runner, repo) != base_head:
        raise AgentWorkspaceError("canonical checkout HEAD drifted from expected_base_head")
    branch = _required_string(writer_branch, "writer_branch", max_length=255)
    if BRANCH_RE.fullmatch(branch) is None:
        raise AgentWorkspaceError("writer_branch has an invalid format")
    _checked(runner, repo, ["git", "check-ref-format", "--branch", branch], label="branch validation")
    if branch in operator.PROTECTED_BRANCHES:
        raise AgentWorkspaceError("writer_branch may not be protected")
    worktree = _absolute_path(writer_worktree, "writer_worktree", must_exist=False)
    if worktree == repo or worktree.is_relative_to(repo):
        raise AgentWorkspaceError("writer_worktree must be outside the canonical checkout")
    allowed = _scope_list(allowed_paths, "allowed_paths", nonempty=True)
    if any(PurePosixPath(relative).parts[0] == ".git" for relative in allowed):
        raise AgentWorkspaceError("writer scope may not include root Git metadata")
    for relative in allowed:
        target = repo.joinpath(*PurePosixPath(relative).parts)
        if target.is_symlink() or not target.exists():
            raise AgentWorkspaceError(
                f"allowed path must exist in the bound base and may not be a symlink: {relative}"
            )
        metadata = target.stat()
        if not (stat.S_ISDIR(metadata.st_mode) or stat.S_ISREG(metadata.st_mode)):
            raise AgentWorkspaceError(f"allowed path must be a regular file or directory: {relative}")
        resolved_target = target.resolve(strict=True)
        try:
            resolved_target.relative_to(repo)
        except ValueError as exc:
            raise AgentWorkspaceError(f"allowed path escapes repository: {relative}") from exc
    forbidden = _scope_list(forbidden_paths, "forbidden_paths")
    overlaps = sorted(
        f"{left}:{right}"
        for left in allowed
        for right in forbidden
        if _contains(left, right) or _contains(right, left)
    )
    if overlaps:
        raise AgentWorkspaceError("allowed and forbidden paths overlap: " + ", ".join(overlaps[:10]))
    runtime = _positive_int(runtime_seconds, "runtime_seconds", 60, 24 * 60 * 60)
    memory = None if memory_max_bytes is None else _positive_int(
        memory_max_bytes, "memory_max_bytes", 16 * 1024 * 1024, 1024**4
    )
    lane_binding: dict[str, Any] | None = None
    lane_runtime_deadline: int | None = None
    if lane_mode:
        assert isinstance(lane_id, str)
        assert isinstance(expected_lane_receipt_sha256, str)
        lane_runtime_deadline = (
            _now() + runtime
            if runtime_deadline_unix is None
            else _positive_int(
                runtime_deadline_unix,
                "runtime_deadline_unix",
                1,
                2**63 - 1,
            )
        )
        lane_binding = _validate_work_lane_binding(
            lane_id=lane_id,
            expected_receipt_sha256=expected_lane_receipt_sha256,
            binding_kind=kind,
            binding_id=binding,
            repository=repo,
            expected_base_head=base_head,
            writer_branch=branch,
            writer_worktree=worktree,
            allowed_paths=allowed,
            runtime_deadline_unix=lane_runtime_deadline,
            runner=runner,
        )
        binding_evidence = {
            "source": "work-lane-receipt",
            "kind": kind,
            "id": binding,
            "lane_id": lane_binding["lane_id"],
            "lane_receipt_sha256": lane_binding["receipt_sha256"],
            "evidence_sha256": lane_binding["binding_sha256"],
        }
    workspace_id, session = (
        _lane_workspace_identity(binding, repo, lane_binding["lane_id"])
        if lane_binding is not None
        else _workspace_identity(kind, binding, repo, base_head)
    )
    repo_hash = hashlib.sha256(str(repo).encode("utf-8")).hexdigest()[:20]
    lease_keys = (
        list(lane_binding["lease_keys"])
        if lane_binding is not None
        else resources.normalize_resource_keys(
            [
                f"path:{worktree}",
                f"service:agent-workspace-{workspace_id}",
                f"service:repo-writer-{repo_hash}",
            ]
        )
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "workspace_id": workspace_id,
        "session_name": session,
        "binding": {"kind": kind, "id": binding},
        "binding_evidence": binding_evidence,
        "repository": str(repo),
        "expected_base_head": base_head,
        "writer_branch": branch,
        "writer_worktree": str(worktree),
        "scope": {"allowed_paths": allowed, "forbidden_paths": forbidden},
        "commands": {
            "writer": _role_argv(writer_argv, "writer_argv", cwd=repo),
            "tests": _role_argv(test_argv, "test_argv", cwd=repo),
            "review": _role_argv(review_argv, "review_argv", cwd=repo),
        },
        "roles": {
            "captain": {"access": "integrator_control", "merge_authority": False},
            "writer": {
                "access": "write_worktree",
                "merge_authority": False,
                "authority": (
                    "lane_scoped_writer"
                    if lane_binding is not None
                    else "advisory_contrast_only"
                ),
            },
            "tests": {"access": "read_only", "merge_authority": False},
            "review": {"access": "read_only", "merge_authority": False},
        },
        "role_ownership": {
            "operator_may_coordinate_all_roles": True,
            "single_unisolated_agent_may_not_substitute_for_all_roles": True,
            "captain": "operator_control_plane",
            "writer": (
                "lane_scoped_writer_execution"
                if lane_binding is not None
                else "isolated_advisory_contrast_execution"
            ),
            "authoritative_writer": (
                lane_binding["scoped_writer"]["actor"]
                if lane_binding is not None
                else "chatgpt_operator"
            ),
            "external_agent_authority": (
                "lane_scoped"
                if lane_binding is not None
                else "advisory_only"
            ),
            "direct_implementation_required": lane_binding is None,
            "tests": "deterministic_read_only_validation",
            "review": "independently_bound_read_only_review",
            "observer": "optional_read_only_process_analysis",
            "reason": "coordination may be unified, but write, validation and review evidence remain technically isolated to avoid self-confirming success",
        },
        "route_evidence": _normalize_route_evidence(route_evidence),
        "resources": (
            {
                "ownership_mode": WORKSPACE_OWNERSHIP_WORK_LANE,
                "owner_id": lane_binding["lease_owner_id"],
                "lease_keys": lease_keys,
                "workspace_owned_lease_keys": [],
                "lane_binding": lane_binding,
                "runtime_seconds": runtime,
                "runtime_deadline_unix": lane_runtime_deadline,
                "memory_max_bytes": memory,
                "task_host": AGENT_WORKSPACE_TASK_HOST,
            }
            if lane_binding is not None
            else {
                "owner_id": f"agent-workspace:{workspace_id}",
                "lease_keys": lease_keys,
                "runtime_seconds": runtime,
                "memory_max_bytes": memory,
                "task_host": AGENT_WORKSPACE_TASK_HOST,
            }
        ),
    }


def _pane_command(workspace_id: str, role: str) -> str:
    environment = [
        "/usr/bin/env",
        f"GRABOWSKI_AGENT_WORKSPACE_ROOT={_ensure_root()}",
        f"GRABOWSKI_TMUX_BIN={TMUX}",
    ]
    pythonpath = os.environ.get("PYTHONPATH")
    if pythonpath:
        environment.append(f"PYTHONPATH={pythonpath}")
    return shlex.join(
        [
            *environment,
            sys.executable,
            "-m",
            "grabowski_agent_workspace",
            "pane",
            workspace_id,
            role,
        ]
    )


def _created_pane_id(result: dict[str, Any], label: str) -> str:
    if result["returncode"] != 0:
        raise AgentWorkspaceActionError(str(result.get("stderr") or f"{label} failed"))
    pane_ids = [line.strip() for line in str(result.get("stdout", "")).splitlines() if line.strip()]
    if len(pane_ids) != 1 or PANE_ID_RE.fullmatch(pane_ids[0]) is None:
        raise AgentWorkspaceActionError(f"{label} did not return one valid pane id")
    return pane_ids[0]


def _create_tmux(manifest: dict[str, Any]) -> dict[str, str]:
    workspace_id = str(manifest["workspace_id"])
    session = str(manifest["session_name"])
    if _tmux_has_session(session):
        raise AgentWorkspaceError(f"tmux session already exists: {session}")
    first = _tmux_result(
        [
            "new-session", "-d", "-P", "-F", "#{pane_id}",
            "-s", session, "-n", "agents", _pane_command(workspace_id, "captain"),
        ]
    )
    session_created = first.get("returncode") == 0
    try:
        panes = {"captain": _created_pane_id(first, "tmux new-session")}
        for role in ("writer", "tests", "review"):
            result = _tmux_result(
                [
                    "split-window", "-d", "-P", "-F", "#{pane_id}",
                    "-t", f"{session}:agents", _pane_command(workspace_id, role),
                ]
            )
            panes[role] = _created_pane_id(result, "tmux split-window")
        layout = _tmux_result(["select-layout", "-t", f"{session}:agents", "tiled"])
        if layout["returncode"] != 0:
            raise AgentWorkspaceActionError(str(layout.get("stderr") or "tmux layout failed"))
        live_ids = _tmux_pane_ids(session)
        if len(live_ids) != 4 or live_ids != set(panes.values()):
            raise AgentWorkspaceActionError("tmux pane inventory does not match created roles")
        for role, pane_id in panes.items():
            titled = _tmux_result(["select-pane", "-t", pane_id, "-T", role.capitalize()])
            if titled["returncode"] != 0:
                raise AgentWorkspaceActionError(str(titled.get("stderr") or "tmux pane title failed"))
        return panes
    except Exception:
        if session_created:
            try:
                _tmux_result(["kill-session", "-t", session])
            except Exception:
                pass
        raise


def _local_branch_head(repo: Path, branch: str, runner: CommandRunner) -> str | None:
    result = runner(
        repo,
        ["git", "rev-parse", "--verify", "--quiet", f"refs/heads/{branch}^{{commit}}"],
    )
    returncode = int(result.get("returncode", 1))
    if returncode == 0:
        head = str(result.get("stdout", "")).strip().lower()
        if SHA40_RE.fullmatch(head) is None:
            raise AgentWorkspaceActionError("writer branch observation returned an invalid head")
        return head
    if returncode == 1:
        return None
    detail = str(result.get("stderr") or result.get("stdout") or branch).strip()
    raise AgentWorkspaceActionError(f"writer branch observation failed: {detail[:2000]}")


def _remove_created_worktree(
    repo: Path,
    worktree: Path,
    branch: str,
    expected_base_head: str,
    runner: CommandRunner,
) -> bool:
    if worktree.exists():
        status = runner(worktree, ["git", "status", "--porcelain=v1", "--untracked-files=all"])
        if int(status.get("returncode", 1)) != 0 or str(status.get("stdout", "")).strip():
            return False
        worktree_head = _git_head(runner, worktree)
        if worktree_head != expected_base_head:
            return False
        with checkouts._operation_lock():
            removed = runner(repo, ["git", "worktree", "remove", str(worktree)])
        if int(removed.get("returncode", 1)) != 0 or worktree.exists():
            return False
    branch_head = _local_branch_head(repo, branch, runner)
    if branch_head is not None:
        if branch_head != expected_base_head:
            return False
        deleted = runner(repo, ["git", "branch", "-D", branch])
        if int(deleted.get("returncode", 1)) != 0:
            return False
    return not worktree.exists() and _local_branch_head(repo, branch, runner) is None

def _candidate_round(manifest: dict[str, Any]) -> int:
    value = manifest.get("candidate_round", 1)
    if isinstance(value, bool) or not isinstance(value, int) or value not in {1, 2}:
        raise AgentWorkspaceError("candidate_round must be one or two")
    return value


def _role_receipt_path(
    manifest: dict[str, Any],
    role: str,
    *,
    attempt: int = 1,
    candidate_round: int | None = None,
) -> Path:
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
        raise AgentWorkspaceError("attempt must be a positive integer")
    round_number = _candidate_round(manifest) if candidate_round is None else candidate_round
    if (
        isinstance(round_number, bool)
        or not isinstance(round_number, int)
        or round_number not in {1, 2}
    ):
        raise AgentWorkspaceError("candidate receipt round must be one or two")
    if role in READ_ONLY_ROLES and round_number > 1:
        stem = f"{role}-receipt.round-{round_number:04d}"
        name = f"{stem}.json" if attempt == 1 else f"{stem}.attempt-{attempt}.json"
    else:
        name = (
            f"{role}-receipt.json"
            if attempt == 1
            else f"{role}-receipt.attempt-{attempt}.json"
        )
    return _workspace_dir(str(manifest["workspace_id"])) / name


def _role_final_attempt(manifest: dict[str, Any], role: str) -> int:
    attempts = manifest.get("role_final_attempt")
    if isinstance(attempts, dict):
        value = attempts.get(role)
        if isinstance(value, int) and not isinstance(value, bool) and value >= 1:
            return value
    return 1


def _role_attempt_record(
    manifest: dict[str, Any], role: str, attempt: int
) -> dict[str, Any] | None:
    """Return exactly one persisted retry record for one concrete role attempt."""
    retries = manifest.get("role_retries")
    if not isinstance(retries, dict):
        return None
    role_retry = retries.get(role)
    if not isinstance(role_retry, dict):
        return None
    attempts = role_retry.get("attempts")
    if not isinstance(attempts, list):
        return None
    matches = [
        item
        for item in attempts
        if isinstance(item, dict)
        and item.get("attempt") == attempt
        and not isinstance(item.get("attempt"), bool)
    ]
    return matches[0] if len(matches) == 1 else None


def _expected_role_argv_sha256(
    manifest: dict[str, Any], role: str, *, attempt: int | None = None
) -> str | None:
    """Return the command hash bound to the selected concrete role attempt."""
    resolved_attempt = _role_final_attempt(manifest, role) if attempt is None else attempt
    retry_record = _role_attempt_record(manifest, role, resolved_attempt)
    if retry_record is not None:
        candidate = retry_record.get("new_command_sha256")
        if isinstance(candidate, str) and SHA256_RE.fullmatch(candidate):
            return candidate
        return None
    if resolved_attempt == 1:
        return _sha256_json(manifest["commands"][role])
    return None


def _writer_patch_path(
    manifest: dict[str, Any], *, round_number: int | None = None
) -> Path:
    selected = _candidate_round(manifest) if round_number is None else round_number
    if isinstance(selected, bool) or not isinstance(selected, int) or selected not in {1, 2}:
        raise AgentWorkspaceError("writer patch round must be one or two")
    name = "writer.patch" if selected == 1 else f"writer-round-{selected:04d}.patch"
    return _workspace_dir(str(manifest["workspace_id"])) / name


def _writer_task_argv(
    manifest: dict[str, Any],
    *,
    command: list[str] | None = None,
    attempt: int = 1,
    launch_nonce: str | None = None,
    dirty_preimage_sha256: str | None = None,
    python_executable: str | None = None,
) -> list[str]:
    allowed_arguments = [
        value
        for relative in manifest["scope"]["allowed_paths"]
        for value in ("--allowed-path", str(relative))
    ]
    selected_command = list(manifest["commands"]["writer"]) if command is None else list(command)
    if dirty_preimage_sha256 is not None and SHA256_RE.fullmatch(dirty_preimage_sha256) is None:
        raise AgentWorkspaceError("writer dirty preimage binding is invalid")
    return [
        sys.executable if python_executable is None else python_executable,
        "-m",
        "grabowski_agent_writer",
        "--repository",
        str(manifest["writer_worktree"]),
        "--expected-base-head",
        str(manifest["expected_base_head"]),
        "--expected-branch",
        str(manifest["writer_branch"]),
        *allowed_arguments,
        *([] if launch_nonce is None else ["--launch-nonce", launch_nonce]),
        *(
            []
            if dirty_preimage_sha256 is None
            else ["--expected-dirty-preimage-sha256", dirty_preimage_sha256]
        ),
        "--output",
        str(_role_receipt_path(manifest, "writer", attempt=attempt)),
        "--",
        *selected_command,
    ]


def _observed_writer_argv_sha256(
    manifest: dict[str, Any], task_id: str, argv: list[str], *,
    expected_digest: str | None, pinned: str | None = None,
) -> str:
    """Verify completed attempts across releases. Never launch a recorded interpreter."""
    current = _task_argv_sha256(argv)
    if pinned is not None or not expected_digest or expected_digest == current:
        return current
    import grabowski_self_review_producer as producer

    try:
        recorded = producer._candidate_recorded_task_argv(
            task_id, module="grabowski_agent_writer",
        )
        expected = _task_argv_sha256([recorded[0], *argv[1:]])
        if recorded[1:] != argv[1:] or expected_digest != expected:
            raise AgentWorkspaceError("historical writer task argv mismatch")
        producer._candidate_task_evidence(
            task_id, expected, Path(manifest["writer_worktree"]),
        )
    except Exception as exc:
        raise AgentWorkspaceError("historical writer task evidence invalid") from exc
    return expected


def _writer_attempts(
    manifest: dict[str, Any], *, initial_python_executable: str | None = None,
) -> list[dict[str, Any]]:
    command = list(manifest["commands"]["writer"])
    stored = manifest.get("writer_attempts")
    collection = manifest.get("collection")
    initial = (
        stored[0] if isinstance(stored, list) and stored
        else collection.get("writer_task") if isinstance(collection, dict) else None
    )
    hint = None
    if isinstance(initial, dict) and initial.get("task_id") == manifest["tasks"]["writer"]:
        hint = initial.get("task_argv_sha256" if stored else "argv_sha256")
    try:
        initial_digest = _observed_writer_argv_sha256(
            manifest, manifest["tasks"]["writer"],
            _writer_task_argv(manifest, python_executable=initial_python_executable),
            expected_digest=hint, pinned=initial_python_executable,
        )
    except AgentWorkspaceError:
        if stored is not None:
            raise
        # A legacy attempt is still enumerable. Never endorse an unverified hint.
        initial_digest = None
    legacy = {
        "attempt": 1,
        "actor": "initial_writer",
        "task_id": manifest["tasks"]["writer"],
        "command": command,
        "command_sha256": _sha256_json(command),
        "task_argv_sha256": initial_digest,
        "receipt_path": str(_role_receipt_path(manifest, "writer")),
        "expected_base_head": manifest["expected_base_head"],
        "expected_branch": manifest["writer_branch"],
    }
    if stored is None:
        return [legacy]
    if not isinstance(stored, list) or not stored:
        raise AgentWorkspaceError("writer_attempts must be a non-empty list")
    attempts = [dict(item) for item in stored if isinstance(item, dict)]
    if len(attempts) != len(stored):
        raise AgentWorkspaceError("writer_attempts entries must be objects")
    if len(attempts) > MAX_WRITER_HANDOFFS + 1:
        raise AgentWorkspaceError("writer_attempts exceeds the handoff limit")
    numbers = [item.get("attempt") for item in attempts]
    if numbers != list(range(1, len(attempts) + 1)):
        raise AgentWorkspaceError("writer_attempts must be contiguous and ordered")
    first = attempts[0]
    for key, expected in legacy.items():
        if first.get(key) != expected:
            raise AgentWorkspaceError("writer attempt one does not match original binding")
    if len(attempts) == 2:
        handoff = attempts[1]
        actor = handoff.get("actor")
        if actor not in {"operator_handoff", "candidate_revision"}:
            raise AgentWorkspaceError("writer handoff actor is invalid")
        if handoff.get("previous_task_id") != first.get("task_id"):
            raise AgentWorkspaceError("writer handoff previous task binding is invalid")
        if actor == "operator_handoff":
            if handoff.get("previous_state") not in WRITER_HANDOFF_TERMINAL_STATES:
                raise AgentWorkspaceError("writer handoff previous state is invalid")
            if handoff.get("revision_preimage_sha256") is not None:
                raise AgentWorkspaceError("failure handoff may not carry revision preimage")
        else:
            if handoff.get("previous_state") != "completed":
                raise AgentWorkspaceError("candidate revision requires completed writer attempt one")
            if handoff.get("candidate_round") != 1 or handoff.get("next_candidate_round") != 2:
                raise AgentWorkspaceError("candidate revision round binding is invalid")
            for field in (
                "revision_candidate_id",
                "revision_result_sha256",
                "revision_preimage_sha256",
                "revision_request_id",
                "revision_request_sha256",
            ):
                value = handoff.get(field)
                if not isinstance(value, str) or SHA256_RE.fullmatch(value) is None:
                    raise AgentWorkspaceError(f"candidate revision {field} is invalid")
            if handoff.get("revision_request_path") != str(_revision_request_receipt_path(manifest)):
                raise AgentWorkspaceError("candidate revision request path is invalid")
    return attempts


def _writer_final_attempt(manifest: dict[str, Any]) -> int:
    value = manifest.get("writer_final_attempt", 1)
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise AgentWorkspaceError("writer_final_attempt is invalid")
    return value


def _writer_attempt_refs(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    fields = (
        "attempt", "actor", "task_id", "command_sha256", "task_argv_sha256",
        "receipt_path", "expected_base_head", "expected_branch",
        "previous_task_id", "previous_state", "started_at", "start_reconciled",
        "launch_nonce_sha256", "candidate_round", "next_candidate_round",
        "revision_candidate_id", "revision_result_sha256",
        "revision_preimage_sha256", "revision_request_id",
        "revision_request_sha256", "revision_request_path",
    )
    return [{key: item.get(key) for key in fields if key in item} for item in _writer_attempts(manifest)]


def _effective_writer_attempt(
    manifest: dict[str, Any],
    *,
    initial_python_executable: str | None = None,
    final_python_executable: str | None = None,
) -> dict[str, Any]:
    attempts = _writer_attempts(
        manifest, initial_python_executable=initial_python_executable,
    )
    final = _writer_final_attempt(manifest)
    if final != len(attempts):
        raise AgentWorkspaceError("writer_final_attempt must select the last append-only attempt")
    selected = dict(attempts[final - 1])
    command = selected.get("command")
    task_id = selected.get("task_id")
    if not isinstance(command, list) or not command or not all(isinstance(v, str) and v for v in command):
        raise AgentWorkspaceError("effective writer command is invalid")
    if not isinstance(task_id, str) or not task_id:
        raise AgentWorkspaceError("effective writer task is invalid")
    if selected.get("command_sha256") != _sha256_json(command):
        raise AgentWorkspaceError("effective writer command hash mismatch")
    launch_nonce = selected.get("launch_nonce")
    if final > 1:
        if not isinstance(launch_nonce, str) or len(launch_nonce) != 24:
            raise AgentWorkspaceError("effective writer launch nonce is invalid")
        if selected.get("launch_nonce_sha256") != hashlib.sha256(launch_nonce.encode()).hexdigest():
            raise AgentWorkspaceError("effective writer launch nonce hash mismatch")
    elif launch_nonce is not None:
        raise AgentWorkspaceError("legacy writer attempt may not carry a launch nonce")
    dirty_preimage_sha256 = selected.get("revision_preimage_sha256")
    if selected.get("actor") == "candidate_revision":
        if (
            not isinstance(dirty_preimage_sha256, str)
            or SHA256_RE.fullmatch(dirty_preimage_sha256) is None
        ):
            raise AgentWorkspaceError("effective revision writer preimage binding is invalid")
        revision_request, revision_reference = _read_revision_request(manifest)
        if (
            selected.get("revision_request_id")
            != revision_request.get("revision_request_id")
            or selected.get("revision_request_sha256")
            != revision_reference["revision_request_sha256"]
            or selected.get("revision_request_path") != revision_reference["path"]
            or revision_request.get("candidate_id")
            != selected.get("revision_candidate_id")
        ):
            raise AgentWorkspaceError(
                "effective revision writer RevisionRequest.v1 binding drifted"
            )
    elif dirty_preimage_sha256 is not None:
        raise AgentWorkspaceError("non-revision writer may not carry dirty preimage binding")
    argv = _writer_task_argv(
        manifest,
        command=command,
        attempt=final,
        launch_nonce=launch_nonce,
        dirty_preimage_sha256=dirty_preimage_sha256,
        python_executable=final_python_executable,
    )
    if not selected.get("task_argv_sha256"):
        raise AgentWorkspaceError("historical writer task evidence invalid")
    if selected.get("task_argv_sha256") != _observed_writer_argv_sha256(
        manifest, task_id, argv, expected_digest=selected.get("task_argv_sha256"),
        pinned=final_python_executable,
    ):
        raise AgentWorkspaceError("effective writer task argv hash mismatch")
    if selected.get("receipt_path") != str(_role_receipt_path(manifest, "writer", attempt=final)):
        raise AgentWorkspaceError("effective writer receipt path mismatch")
    if selected.get("expected_base_head") != manifest["expected_base_head"]:
        raise AgentWorkspaceError("effective writer expected head mismatch")
    if selected.get("expected_branch") != manifest["writer_branch"]:
        raise AgentWorkspaceError("effective writer expected branch mismatch")
    return selected


def _writer_task_binding_reasons(
    manifest: dict[str, Any],
    attempt: dict[str, Any],
    writer: dict[str, Any],
) -> list[str]:
    reasons: list[str] = []
    if writer.get("task_id") != attempt.get("task_id"):
        reasons.append("writer_task_id_mismatch")
    if writer.get("host") != _bound_task_host(manifest):
        reasons.append("writer_task_host_mismatch")
    if not attempt.get("task_argv_sha256") or writer.get("argv_sha256") != attempt.get("task_argv_sha256"):
        reasons.append("writer_task_argv_mismatch")
    if writer.get("cwd") != manifest.get("writer_worktree"):
        reasons.append("writer_task_cwd_mismatch")
    if writer.get("attempt") != 1:
        reasons.append("writer_task_attempt_mismatch")
    if writer.get("resume_policy") != "never":
        reasons.append("writer_task_resume_policy_mismatch")
    return reasons


def _checkout_lifecycle_projection_is_active(lifecycle: dict[str, Any]) -> bool:
    if lifecycle.get("phase") == "active":
        return True
    identity = lifecycle.get("identity")
    return bool(
        lifecycle.get("state") == "retained"
        and lifecycle.get("terminal_decision") == "retain"
        and isinstance(identity, dict)
        and identity.get("state") == "active"
    )


def _writer_handoff_eligibility(
    manifest: dict[str, Any],
    writer: dict[str, Any],
    snapshot: dict[str, Any],
    *,
    read_only: bool = True,
) -> dict[str, Any]:
    if not isinstance(read_only, bool):
        raise ValueError("read_only must be boolean")
    # A writer handoff may touch WAL-aware resource/checkout SQLite. Gate
    # before any such reads; status projections retain strict READ_ONLY.
    if not read_only:
        operator._require_operator_mutation("resource_lease")
    attempts = _writer_attempts(manifest)
    reasons = _writer_task_binding_reasons(manifest, attempts[-1], writer)
    if _lane_backed(manifest):
        lane_status = _lane_binding_status(manifest, read_only=read_only)
        if lane_status.get("valid") is not True:
            reasons.append("work_lane_binding_invalid")
    if len(attempts) - 1 >= MAX_WRITER_HANDOFFS:
        reasons.append("handoff_limit_reached")
    if manifest.get("creation_state") != "ready":
        reasons.append("creation_state_not_ready")
    _, route_passed, _ = _route_gate(manifest)
    if not route_passed:
        reasons.append("route_evidence_incomplete")
    if manifest.get("close_receipt") is not None:
        reasons.append("workspace_closed")
    if manifest.get("collection") is not None:
        reasons.append("collection_already_started")
    if manifest.get("frozen_writer") is not None:
        reasons.append("writer_already_frozen")
    intents = manifest.get("task_start_intents")
    if not isinstance(intents, dict) or intents:
        reasons.append("task_start_reconcile_required")
    state = str(writer.get("state"))
    if state in {"outcome_unknown", "interrupted", "observation_error"}:
        reasons.append("writer_outcome_reconcile_required")
    elif not writer.get("terminal"):
        reasons.append("writer_not_terminal")
    elif state not in WRITER_HANDOFF_TERMINAL_STATES:
        reasons.append("writer_not_failed")
    if snapshot.get("writer_branch_matches") is not True:
        reasons.append("writer_branch_mismatch")
    if snapshot.get("writer_head") != manifest.get("expected_base_head"):
        reasons.append("writer_head_mismatch")
    if snapshot.get("dirty") is not False:
        reasons.append("writer_worktree_not_clean")
    if snapshot.get("base_drift"):
        reasons.append("base_drift")
    if snapshot.get("scope_passed") is not True:
        reasons.append("scope_violation")
    lifecycle = manifest.get("checkout_lifecycle")
    resources_value = manifest.get("resources", {})
    if not isinstance(lifecycle, dict):
        reasons.append("checkout_lifecycle_missing")
    elif (
        lifecycle.get("owner_id") != resources_value.get("owner_id")
        or lifecycle.get("expected_head") != manifest.get("expected_base_head")
        or lifecycle.get("expected_branch") != manifest.get("writer_branch")
        or not _checkout_lifecycle_projection_is_active(lifecycle)
        or not isinstance(lifecycle.get("checkout_key"), str)
    ):
        reasons.append("checkout_lifecycle_mismatch")
    else:
        try:
            key = str(lifecycle["checkout_key"])
            with (checkouts._strict_inventory_readonly_scope() if read_only else nullcontext()):
                observed_binding = checkouts._lifecycle_bindings([key]).get(key)
            if not isinstance(observed_binding, dict):
                reasons.append("checkout_lifecycle_unbound")
            elif (
                observed_binding.get("owner_id") != lifecycle.get("owner_id")
                or observed_binding.get("checkout_path") != lifecycle.get("checkout_path")
                or observed_binding.get("expected_head") != lifecycle.get("expected_head")
                or observed_binding.get("expected_branch") != lifecycle.get("expected_branch")
                or observed_binding.get("phase") != "active"
                or int(observed_binding.get("retention_until_unix") or 0) <= _now()
            ):
                reasons.append("checkout_lifecycle_live_mismatch")
        except Exception:
            reasons.append("checkout_lifecycle_unobservable")
    owner = resources_value.get("owner_id")
    keys = resources_value.get("lease_keys")
    if not isinstance(owner, str) or not isinstance(keys, list):
        reasons.append("workspace_resources_invalid")
    else:
        try:
            live = resources.list_resources(
                owner_id=owner, include_expired=False, limit=MAX_PATHS + 8,
                read_only=read_only,
            )
            observed = {str(item.get("resource_key")) for item in live}
            if not set(str(key) for key in keys).issubset(observed):
                reasons.append("workspace_lease_missing")
        except Exception:
            reasons.append("workspace_lease_unobservable")
    return {
        "eligible": not reasons,
        "reasons": reasons,
        "max": MAX_WRITER_HANDOFFS,
        "used": len(attempts) - 1,
    }


def _role_task_argv(
    manifest: dict[str, Any],
    role: str,
    head: str,
    diff_sha256: str,
    dirty: bool,
    *,
    command: list[str] | None = None,
    output_path: Path | None = None,
    python_executable: str | None = None,
) -> list[str]:
    selected_command = (
        list(command) if command is not None else list(manifest["commands"][role])
    )
    review_input_arguments: list[str] = []
    if (
        role == "review"
        and dirty
        and selected_command
        and Path(selected_command[0]).name in {"grok", "claude"}
    ):
        frozen = manifest.get("frozen_writer")
        writer_result = frozen.get("writer_result") if isinstance(frozen, dict) else None
        if (
            not isinstance(writer_result, dict)
            or writer_result.get("type") != "patch"
            or not _verify_patch_artifact(
                writer_result, expected_path=_writer_patch_path(manifest)
            )
        ):
            raise AgentWorkspaceError(
                "dirty Grok or Claude review requires the exact verified frozen writer patch"
            )
        review_input_arguments = [
            "--review-input-root",
            str(_ensure_root()),
            "--review-input-path",
            str(writer_result["path"]),
            "--review-input-sha256",
            str(writer_result["sha256"]),
        ]
    return [
        sys.executable if python_executable is None else python_executable,
        "-m",
        "grabowski_agent_role",
        "--role",
        role,
        "--repository",
        str(manifest["writer_worktree"]),
        "--expected-head",
        head,
        "--expected-base-head",
        str(manifest["expected_base_head"]),
        "--expected-diff-sha256",
        diff_sha256,
        "--expected-dirty",
        "true" if dirty else "false",
        *review_input_arguments,
        "--output",
        str(output_path if output_path is not None else _role_receipt_path(manifest, role)),
        "--",
        *selected_command,
    ]


def _safe_untracked_file(root: Path, relative: PurePosixPath) -> Path:
    if relative.is_absolute() or not relative.parts or ".." in relative.parts:
        raise AgentWorkspaceActionError("git returned an unsafe untracked path")
    current = root
    for part in relative.parts:
        current = current / part
        try:
            metadata = current.lstat()
        except OSError as exc:
            raise AgentWorkspaceActionError(f"untracked path is not stable: {relative}") from exc
        if stat.S_ISLNK(metadata.st_mode):
            raise AgentWorkspaceActionError(f"untracked path crosses a symlink: {relative}")
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise AgentWorkspaceActionError(f"untracked path must be one regular non-hardlinked file: {relative}")
    try:
        resolved = current.resolve(strict=True)
        resolved.relative_to(root)
    except (OSError, ValueError) as exc:
        raise AgentWorkspaceActionError(f"untracked path escapes writer worktree: {relative}") from exc
    return resolved


def _untracked_file_fingerprint(
    root: Path, relative: PurePosixPath
) -> dict[str, Any]:
    if relative.is_absolute() or not relative.parts or ".." in relative.parts:
        raise AgentWorkspaceActionError("git returned an unsafe untracked path")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
    file_flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        directory_flags |= os.O_NOFOLLOW
        file_flags |= os.O_NOFOLLOW
    root_fd = -1
    current_fd = -1
    file_fd = -1
    try:
        root_fd = os.open(root, directory_flags)
        current_fd = root_fd
        for part in relative.parts[:-1]:
            next_fd = os.open(part, directory_flags, dir_fd=current_fd)
            if current_fd != root_fd:
                os.close(current_fd)
            current_fd = next_fd
        file_fd = os.open(relative.parts[-1], file_flags, dir_fd=current_fd)
        before = os.fstat(file_fd)
        if not stat.S_ISREG(before.st_mode):
            raise AgentWorkspaceActionError(
                f"untracked path is not a regular file: {relative}"
            )
        if before.st_nlink != 1:
            raise AgentWorkspaceActionError(
                f"untracked file may not be hardlinked: {relative}"
            )
        if before.st_uid != os.getuid() or before.st_size > MAX_UNTRACKED_FILE_BYTES:
            raise AgentWorkspaceActionError(
                f"untracked file exceeds safety boundary: {relative}"
            )
        digest = hashlib.sha256()
        total = 0
        while chunk := os.read(file_fd, 1024 * 1024):
            total += len(chunk)
            if total > MAX_UNTRACKED_FILE_BYTES:
                raise AgentWorkspaceActionError(
                    f"untracked file exceeds safety boundary: {relative}"
                )
            digest.update(chunk)
        after = os.fstat(file_fd)
        stable_fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_size")
        if any(getattr(before, field) != getattr(after, field) for field in stable_fields):
            raise AgentWorkspaceActionError(
                f"untracked file changed while hashing: {relative}"
            )
        if total != before.st_size:
            raise AgentWorkspaceActionError(
                f"untracked file size changed while hashing: {relative}"
            )
        return {
            "path": relative.as_posix(),
            "size": total,
            "sha256": digest.hexdigest(),
        }
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise AgentWorkspaceActionError(
                f"untracked path crosses a symlink: {relative}"
            ) from exc
        raise AgentWorkspaceActionError(
            f"untracked path is not stable: {relative}"
        ) from exc
    finally:
        if file_fd >= 0:
            os.close(file_fd)
        if current_fd >= 0 and current_fd != root_fd:
            os.close(current_fd)
        if root_fd >= 0:
            os.close(root_fd)


def _writer_create_identity(manifest: dict[str, Any], runner: CommandRunner) -> dict[str, Any]:
    worktree = Path(str(manifest["writer_worktree"]))
    if not worktree.is_dir() or _repo_top(runner, worktree) != worktree:
        raise AgentWorkspaceActionError("writer worktree is missing or no longer canonical")
    head = _git_head(runner, worktree)
    branch_result = _checked(
        runner,
        worktree,
        ["git", "branch", "--show-current"],
        label="writer branch",
    )
    branch = str(branch_result.get("stdout", "")).strip()
    return {
        "writer_worktree": str(worktree),
        "writer_head": head,
        "writer_branch": branch,
        "writer_branch_matches": branch == manifest["writer_branch"],
    }


def _bounded_probe_text(value: Any) -> str:
    return str(value or "")[:MAX_INTEGRATION_PROBE_OUTPUT_CHARS]


def _probe_error(
    *,
    mode: str,
    stage: str,
    result: dict[str, Any] | None = None,
    fallback_reason: str | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": 1,
        "status": "error",
        "mode": mode,
        "stage": stage,
        "conflicting": None,
        "returncode": None,
        "stdout": "",
        "stderr": "",
    }
    if isinstance(result, dict):
        returncode = result.get("returncode")
        payload["returncode"] = (
            returncode if isinstance(returncode, int) and not isinstance(returncode, bool) else None
        )
        payload["stdout"] = _bounded_probe_text(result.get("stdout"))
        payload["stderr"] = _bounded_probe_text(result.get("stderr"))
    if fallback_reason is not None:
        payload["fallback_reason"] = fallback_reason
    return payload


def _valid_probe_result(result: Any) -> bool:
    return (
        isinstance(result, dict)
        and isinstance(result.get("returncode"), int)
        and not isinstance(result.get("returncode"), bool)
    )


def _write_tree_mode_unavailable(result: dict[str, Any]) -> bool:
    if result.get("returncode") not in {128, 129}:
        return False
    detail = "\n".join(
        (_bounded_probe_text(result.get("stdout")), _bounded_probe_text(result.get("stderr")))
    ).lower()
    return (
        "unknown rev --write-tree" in detail
        or ("unknown option" in detail and "write-tree" in detail)
        or ("unrecognized option" in detail and "write-tree" in detail)
    )


def _source_object_directory(repo: Path, runner: CommandRunner) -> Path:
    result = _checked(
        runner,
        repo,
        ["git", "rev-parse", "--git-path", "objects"],
        label="git object directory",
    )
    raw = str(result.get("stdout", "")).strip()
    if not raw or "\n" in raw or "\r" in raw:
        raise AgentWorkspaceActionError("git returned an invalid object directory")
    path = Path(raw)
    if not path.is_absolute():
        path = repo / path
    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise AgentWorkspaceActionError("git object directory is unavailable") from exc
    if "\n" in str(resolved) or "\r" in str(resolved):
        raise AgentWorkspaceActionError("git object directory contains a line break")
    if not resolved.is_dir():
        raise AgentWorkspaceActionError("git object directory is not a directory")
    return resolved


def _initialize_isolated_git_repository(root: Path, source_objects: Path) -> None:
    git_dir = root / ".git"
    (git_dir / "objects" / "info").mkdir(parents=True, mode=0o700)
    (git_dir / "objects" / "pack").mkdir(mode=0o700)
    (git_dir / "refs" / "heads").mkdir(parents=True, mode=0o700)
    (git_dir / "refs" / "tags").mkdir(parents=True, mode=0o700)
    (git_dir / "HEAD").write_text(
        "ref: refs/heads/grabowski-integration-probe\n", encoding="utf-8"
    )
    (git_dir / "config").write_text(
        "[core]\n"
        "\trepositoryformatversion = 0\n"
        "\tbare = false\n"
        "\tfilemode = true\n"
        "\thooksPath = /dev/null\n",
        encoding="utf-8",
    )
    (git_dir / "objects" / "info" / "alternates").write_text(
        f"{source_objects}\n", encoding="utf-8"
    )


def _unmerged_path_summary(stdout: str) -> tuple[int, list[str]]:
    paths: set[str] = set()
    for entry in stdout.split("\x00"):
        if not entry:
            continue
        if "\t" not in entry:
            raise AgentWorkspaceActionError("git returned a malformed unmerged index entry")
        path = entry.split("\t", 1)[1]
        if not path:
            raise AgentWorkspaceActionError("git returned an empty unmerged path")
        paths.add(path)
    ordered = sorted(paths)
    bounded: list[str] = []
    used = 0
    for path in ordered[:MAX_INTEGRATION_PROBE_PATHS]:
        size = len(path)
        if used + size > MAX_INTEGRATION_PROBE_OUTPUT_CHARS:
            break
        bounded.append(path)
        used += size
    return len(ordered), bounded


def _integration_probe(
    repo: Path, canonical_head: str, writer_head: str, runner: CommandRunner
) -> dict[str, Any]:
    source_objects = _source_object_directory(repo, runner)
    with tempfile.TemporaryDirectory(prefix="grabowski-agent-integration-") as raw_root:
        isolated = Path(raw_root)
        _initialize_isolated_git_repository(isolated, source_objects)

        modern = runner(
            isolated,
            ["git", "merge-tree", "--write-tree", canonical_head, writer_head],
        )
        if not _valid_probe_result(modern):
            return _probe_error(
                mode="merge-tree-write-tree-isolated-v1",
                stage="modern_result",
            )
        modern_returncode = int(modern["returncode"])
        if modern_returncode in {0, 1}:
            merge_tree = str(modern.get("stdout", "")).splitlines()[0:1]
            merge_tree_oid = merge_tree[0].strip().lower() if merge_tree else ""
            if SHA40_RE.fullmatch(merge_tree_oid) is None:
                return _probe_error(
                    mode="merge-tree-write-tree-isolated-v1",
                    stage="modern_tree_identity",
                    result=modern,
                )
            return {
                "schema_version": 1,
                "status": "conflicting" if modern_returncode == 1 else "clean",
                "mode": "merge-tree-write-tree-isolated-v1",
                "stage": "complete",
                "merge_tree": merge_tree_oid,
                "conflicting": modern_returncode == 1,
                "returncode": modern_returncode,
                "stdout": _bounded_probe_text(modern.get("stdout")),
                "stderr": _bounded_probe_text(modern.get("stderr")),
            }
        if not _write_tree_mode_unavailable(modern):
            return _probe_error(
                mode="merge-tree-write-tree-isolated-v1",
                stage="modern_probe",
                result=modern,
            )

        fallback_reason = "merge_tree_write_tree_unavailable"
        merge_base = runner(
            isolated, ["git", "merge-base", canonical_head, writer_head]
        )
        if not _valid_probe_result(merge_base) or merge_base.get("returncode") != 0:
            return _probe_error(
                mode="merge-recursive-isolated-v1",
                stage="merge_base",
                result=merge_base if isinstance(merge_base, dict) else None,
                fallback_reason=fallback_reason,
            )
        base_head = str(merge_base.get("stdout", "")).strip().lower()
        if SHA40_RE.fullmatch(base_head) is None:
            return _probe_error(
                mode="merge-recursive-isolated-v1",
                stage="merge_base_identity",
                result=merge_base,
                fallback_reason=fallback_reason,
            )

        initialize = runner(
            isolated,
            ["git", "read-tree", "--reset", "-u", canonical_head],
        )
        if not _valid_probe_result(initialize) or initialize.get("returncode") != 0:
            return _probe_error(
                mode="merge-recursive-isolated-v1",
                stage="initialize",
                result=initialize if isinstance(initialize, dict) else None,
                fallback_reason=fallback_reason,
            )

        merge = runner(
            isolated,
            [
                "git",
                "merge-recursive",
                base_head,
                "--",
                canonical_head,
                writer_head,
            ],
        )
        if not _valid_probe_result(merge):
            return _probe_error(
                mode="merge-recursive-isolated-v1",
                stage="merge_result",
                fallback_reason=fallback_reason,
            )
        unmerged = runner(isolated, ["git", "ls-files", "--unmerged", "-z"])
        if not _valid_probe_result(unmerged) or unmerged.get("returncode") != 0:
            return _probe_error(
                mode="merge-recursive-isolated-v1",
                stage="unmerged_index",
                result=unmerged if isinstance(unmerged, dict) else None,
                fallback_reason=fallback_reason,
            )

        try:
            unmerged_path_count, paths = _unmerged_path_summary(
                str(unmerged.get("stdout", ""))
            )
        except AgentWorkspaceActionError:
            return _probe_error(
                mode="merge-recursive-isolated-v1",
                stage="unmerged_index_shape",
                result=unmerged,
                fallback_reason=fallback_reason,
            )
        merge_returncode = int(merge["returncode"])
        if merge_returncode == 0 and unmerged_path_count == 0:
            status = "clean"
            conflicting = False
        elif merge_returncode == 1 and unmerged_path_count > 0:
            status = "conflicting"
            conflicting = True
        else:
            return _probe_error(
                mode="merge-recursive-isolated-v1",
                stage="fallback_semantics",
                result=merge,
                fallback_reason=fallback_reason,
            )
        return {
            "schema_version": 1,
            "status": status,
            "mode": "merge-recursive-isolated-v1",
            "stage": "complete",
            "fallback_reason": fallback_reason,
            "merge_base": base_head,
            "conflicting": conflicting,
            "returncode": merge_returncode,
            "unmerged_path_count": unmerged_path_count,
            "unmerged_paths": paths,
            "stdout": _bounded_probe_text(merge.get("stdout")),
            "stderr": _bounded_probe_text(merge.get("stderr")),
        }


def _git_snapshot(
    manifest: dict[str, Any], runner: CommandRunner,
    *, byte_reader: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    # Collection, frozen readback and adoption must hash the same inert Git
    # representation. A mutable clean filter must not execute at collection.
    if byte_reader is not None:
        read_bytes = byte_reader
    elif runner is _run:
        read_bytes = _candidate_snapshot_checked_bytes
    else:
        read_bytes = _checked_bytes
    worktree = Path(str(manifest["writer_worktree"]))
    repo = Path(str(manifest["repository"]))
    base_head = str(manifest["expected_base_head"])
    if not worktree.is_dir() or _repo_top(runner, worktree) != worktree:
        raise AgentWorkspaceActionError("writer worktree is missing or no longer canonical")
    head = _git_head(runner, worktree)
    branch_result = _checked(
        runner, worktree, ["git", "branch", "--show-current"], label="writer branch"
    )
    branch = str(branch_result.get("stdout", "")).strip()
    status_result = read_bytes(
        worktree,
        ["git", "status", "--porcelain=v1", "-z", "--untracked-files=all"],
        label="writer status",
    )
    status_lines = [os.fsdecode(item) for item in bytes(status_result["stdout"]).split(b"\x00") if item]
    committed_diff = read_bytes(
        worktree,
        ["git", "diff", "--binary", "--no-ext-diff", "--no-textconv", f"{base_head}...{head}"],
        label="committed diff",
    )
    working_diff = read_bytes(
        worktree,
        ["git", "diff", "--binary", "--no-ext-diff", "--no-textconv", "HEAD"],
        label="working diff",
    )
    changed_result = read_bytes(
        worktree,
        ["git", "diff", "--name-only", "-z", "--no-renames", f"{base_head}...{head}"],
        label="changed paths",
    )
    working_changed = read_bytes(
        worktree,
        ["git", "diff", "--name-only", "-z", "--no-renames", "HEAD"],
        label="working changed paths",
    )
    untracked_result = read_bytes(
        worktree,
        ["git", "ls-files", "--others", "--exclude-standard", "-z"],
        label="untracked files",
    )
    untracked: list[dict[str, Any]] = []
    total = 0
    for raw in bytes(untracked_result["stdout"]).split(b"\x00"):
        if not raw:
            continue
        relative = PurePosixPath(os.fsdecode(raw))
        fingerprint = _untracked_file_fingerprint(worktree, relative)
        total += int(fingerprint["size"])
        if total > MAX_UNTRACKED_TOTAL_BYTES:
            raise AgentWorkspaceActionError("untracked files exceed aggregate safety boundary")
        untracked.append(fingerprint)
    changed = sorted(
        {
            os.fsdecode(raw)
            for payload in (bytes(changed_result["stdout"]), bytes(working_changed["stdout"]))
            for raw in payload.split(b"\x00")
            if raw
        }
        | {item["path"] for item in untracked}
    )
    scope = manifest["scope"]
    violations: list[dict[str, str]] = []
    for path in changed:
        if any(_contains(item, path) for item in scope["forbidden_paths"]):
            violations.append({"path": path, "reason": "forbidden_path"})
        elif not any(_contains(item, path) for item in scope["allowed_paths"]):
            violations.append({"path": path, "reason": "outside_allowed_paths"})
    payload = {
        "base_head": base_head,
        "head": head,
        "branch": branch,
        "committed_diff_sha256": hashlib.sha256(bytes(committed_diff["stdout"])).hexdigest(),
        "working_diff_sha256": hashlib.sha256(bytes(working_diff["stdout"])).hexdigest(),
        "untracked": untracked,
    }
    diff_sha256 = _sha256_json(payload)
    canonical_head = _git_head(runner, repo)
    conflict = None
    if canonical_head != base_head:
        conflict = _integration_probe(repo, canonical_head, head, runner)
    return {
        "expected_base_head": base_head,
        "canonical_head": canonical_head,
        "base_drift": canonical_head != base_head,
        "writer_head": head,
        "writer_branch": branch,
        "writer_branch_matches": branch == manifest["writer_branch"],
        "writer_has_commit": head != base_head,
        "writer_worktree": str(worktree),
        "dirty": bool(status_lines),
        "result_type": "patch" if status_lines and head == base_head else "none",
        "status_lines": status_lines,
        "changed_paths": changed,
        "scope_violations": violations,
        "scope_passed": not violations,
        "untracked_artifacts": untracked,
        "diff_sha256": diff_sha256,
        "integration_probe": conflict,
    }


def _writer_freeze_binding(snapshot: dict[str, Any]) -> str:
    return _sha256_json(
        {
            key: snapshot.get(key)
            for key in (
                "expected_base_head",
                "canonical_head",
                "base_drift",
                "writer_head",
                "writer_branch",
                "writer_branch_matches",
                "dirty",
                "result_type",
                "changed_paths",
                "scope_violations",
                "scope_passed",
                "diff_sha256",
            )
        }
    )


def _settled_writer_snapshot(
    manifest: dict[str, Any],
    baseline: dict[str, Any],
    runner: CommandRunner,
    *,
    sleep: Callable[[float], None] = time.sleep,
) -> tuple[bool, dict[str, Any]]:
    expected = _writer_freeze_binding(baseline)
    immediate = _git_snapshot(manifest, runner)
    if _writer_freeze_binding(immediate) != expected:
        return False, immediate
    sleep(WRITER_FREEZE_SETTLE_SECONDS)
    settled = _git_snapshot(manifest, runner)
    if _writer_freeze_binding(settled) != expected:
        return False, settled
    return True, settled


def _materialize_writer_patch(
    manifest: dict[str, Any],
    snapshot: dict[str, Any],
    runner: CommandRunner,
) -> dict[str, Any]:
    del runner
    if snapshot.get("result_type") != "patch":
        raise AgentWorkspaceError("writer patch requested for a non-patch result")
    worktree = Path(str(manifest["writer_worktree"]))
    base_head = str(manifest["expected_base_head"])
    tracked = _candidate_snapshot_checked_bytes(
        worktree,
        ["git", "diff", "--binary", "--no-ext-diff", "--no-textconv", base_head, "--"],
        label="writer full tracked patch",
    )
    def patch_chunks() -> Iterable[bytes]:
        yield bytes(tracked["stdout"])
        for item in snapshot.get("untracked_artifacts", []):
            relative = str(item["path"])
            result = _run_bytes(
                worktree,
                [
                    "git", "diff", "--no-index", "--binary", "--no-ext-diff", "--no-textconv",
                    "--src-prefix=a/", "--dst-prefix=b/",
                    "--", "/dev/null", relative,
                ],
            )
            rc = int(result.get("returncode", 1))
            if rc not in {0, 1}:
                raw = result.get("stderr") or result.get("stdout") or relative.encode("utf-8")
                detail = bytes(raw).decode("utf-8", errors="replace").strip()
                raise AgentWorkspaceActionError(f"untracked patch generation failed: {detail[:2000]}")
            yield bytes(result.get("stdout", b""))

    path = _writer_patch_path(manifest)
    payload_bytes, payload_sha256 = _atomic_bounded_chunks(
        path,
        patch_chunks(),
        max_bytes=MAX_PATCH_BYTES,
    )
    return {
        "type": "patch",
        "path": str(path),
        "sha256": payload_sha256,
        "bytes": payload_bytes,
        "applies_to": base_head,
    }



def _candidate_receipt_paths(
    manifest: dict[str, Any], *, round_number: int = 1
) -> dict[str, Path]:
    if isinstance(round_number, bool) or not isinstance(round_number, int) or round_number < 1:
        raise AgentWorkspaceError("candidate round must be a positive integer")
    root = _workspace_dir(str(manifest["workspace_id"]))
    suffix = f"round-{round_number:04d}.json"
    return {"candidate": root / f"candidate-{suffix}"}


def _verification_receipt_path(
    manifest: dict[str, Any],
    role: str,
    *,
    candidate_round: int,
    verifier_attempt: int,
) -> Path:
    if role not in READ_ONLY_ROLES:
        raise AgentWorkspaceError("verification receipt role is invalid")
    for value, field in (
        (candidate_round, "candidate_round"),
        (verifier_attempt, "verifier_attempt"),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise AgentWorkspaceError(f"{field} must be a positive integer")
    root = _workspace_dir(str(manifest["workspace_id"]))
    return root / (
        f"verification-{role}-round-{candidate_round:04d}"
        f"-attempt-{verifier_attempt:04d}.json"
    )


def _candidate_lane_id(manifest: dict[str, Any]) -> str | None:
    if not _lane_backed(manifest):
        return None
    resources_value = manifest.get("resources")
    lane_binding = (
        resources_value.get("lane_binding")
        if isinstance(resources_value, dict)
        else None
    )
    lane_id = lane_binding.get("lane_id") if isinstance(lane_binding, dict) else None
    if not isinstance(lane_id, str) or re.fullmatch(r"[0-9a-f]{32}", lane_id) is None:
        raise AgentWorkspaceError("lane-backed candidate is missing canonical lane identity")
    return lane_id


def _candidate_manifest_from_frozen_writer(
    manifest: dict[str, Any],
    snapshot: dict[str, Any],
    writer_result: dict[str, Any],
    writer_receipt: dict[str, Any],
    *,
    round_number: int = 1,
) -> dict[str, Any]:
    untracked = snapshot.get("untracked_artifacts")
    if not isinstance(untracked, list):
        raise AgentWorkspaceError("candidate untracked manifest is unavailable")
    scope = manifest.get("scope")
    if not isinstance(scope, dict):
        raise AgentWorkspaceError("candidate scope evidence is unavailable")
    patch_sha256 = writer_result.get("sha256")
    if not isinstance(patch_sha256, str) or SHA256_RE.fullmatch(patch_sha256) is None:
        raise AgentWorkspaceError("candidate patch identity is invalid")
    writer_receipt_sha256 = writer_receipt.get("receipt_sha256")
    if (
        not isinstance(writer_receipt_sha256, str)
        or SHA256_RE.fullmatch(writer_receipt_sha256) is None
        or not _receipt_integrity(writer_receipt)
    ):
        raise AgentWorkspaceError("candidate writer evidence is invalid")
    untracked_manifest_sha256 = _sha256_json(untracked)
    scope_evidence_sha256 = _sha256_json(
        {
            "allowed_paths": list(scope.get("allowed_paths", [])),
            "forbidden_paths": list(scope.get("forbidden_paths", [])),
            "changed_paths": list(snapshot.get("changed_paths", [])),
            "scope_passed": snapshot.get("scope_passed"),
            "scope_violations": list(snapshot.get("scope_violations", [])),
        }
    )
    writer_evidence_sha256 = _sha256_json(
        {
            "writer_role_receipt_sha256": writer_receipt_sha256,
            "writer_head": snapshot.get("writer_head"),
            "diff_sha256": snapshot.get("diff_sha256"),
            "dirty": snapshot.get("dirty"),
            "patch_sha256": patch_sha256,
            "freeze_binding_sha256": _writer_freeze_binding(snapshot),
        }
    )
    resulting_tree_sha256 = candidate_verification.derive_resulting_tree_sha256(
        base_head=str(manifest["expected_base_head"]),
        patch_sha256=patch_sha256,
        untracked_manifest_sha256=untracked_manifest_sha256,
    )
    return candidate_verification.build_candidate_manifest(
        workspace_id=str(manifest["workspace_id"]),
        round_number=round_number,
        base_head=str(manifest["expected_base_head"]),
        patch_sha256=patch_sha256,
        untracked_manifest_sha256=untracked_manifest_sha256,
        scope_evidence_sha256=scope_evidence_sha256,
        resulting_tree_sha256=resulting_tree_sha256,
        writer_evidence_sha256=writer_evidence_sha256,
        lane_id=_candidate_lane_id(manifest),
    )


def _persist_candidate_evidence(
    manifest: dict[str, Any],
    snapshot: dict[str, Any],
    writer_result: dict[str, Any],
    writer_receipt: dict[str, Any],
    *,
    round_number: int = 1,
) -> tuple[dict[str, Any], dict[str, Any]]:
    candidate = _candidate_manifest_from_frozen_writer(
        manifest,
        snapshot,
        writer_result,
        writer_receipt,
        round_number=round_number,
    )
    path = _candidate_receipt_paths(manifest, round_number=round_number)["candidate"]
    created = candidate_verification.persist_immutable_receipt(
        path,
        candidate,
        validator=candidate_verification.validate_candidate_manifest,
    )
    observed = candidate_verification.read_immutable_receipt(
        path,
        validator=candidate_verification.validate_candidate_manifest,
    )
    if observed != candidate:
        raise AgentWorkspaceError("candidate receipt readback differs from frozen writer")
    return candidate, {
        "round": round_number,
        "path": str(path),
        "candidate_id": candidate["candidate_id"],
        "created": created,
    }


def _role_toolchain_identity_for_receipt(
    manifest: dict[str, Any],
    role: str,
    receipt: dict[str, Any],
    *,
    verifier_attempt: int,
) -> dict[str, Any] | None:
    attempt_preflights = manifest.get("role_attempt_preflights")
    if attempt_preflights is not None and not isinstance(attempt_preflights, dict):
        raise AgentWorkspaceError("role_attempt_preflights must be an object")
    role_attempts = (
        attempt_preflights.get(role)
        if isinstance(attempt_preflights, dict)
        else None
    )
    if role_attempts is not None and not isinstance(role_attempts, dict):
        raise AgentWorkspaceError(f"{role} role_attempt_preflights must be an object")
    attempt_preflight = (
        role_attempts.get(str(verifier_attempt))
        if isinstance(role_attempts, dict)
        else None
    )
    if attempt_preflight is not None:
        if not isinstance(attempt_preflight, dict):
            raise AgentWorkspaceError(
                f"{role} verifier attempt {verifier_attempt} preflight must be an object"
            )
        if attempt_preflight.get("command_sha256") != receipt.get("argv_sha256"):
            raise AgentWorkspaceError(
                f"{role} verifier attempt {verifier_attempt} preflight command drift"
            )
        return attempt_preflight
    preflights = manifest.get("initial_role_preflights")
    preflight = preflights.get(role) if isinstance(preflights, dict) else None
    if (
        isinstance(preflight, dict)
        and preflight.get("command_sha256") == receipt.get("argv_sha256")
    ):
        return preflight
    return None


def _persist_verification_evidence(
    manifest: dict[str, Any],
    candidate: dict[str, Any],
    *,
    test_receipt: dict[str, Any],
    review_receipt: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any]]:
    round_number = int(candidate["round"])
    receipts: list[dict[str, Any]] = []
    references: dict[str, Any] = {}
    for role, source in (("tests", test_receipt), ("review", review_receipt)):
        verifier_attempt = _role_final_attempt(manifest, role)
        path = _verification_receipt_path(
            manifest,
            role,
            candidate_round=round_number,
            verifier_attempt=verifier_attempt,
        )
        verification = candidate_verification.derive_verification_receipt(
            candidate_manifest=candidate,
            verifier_kind=role,
            source_role_receipt=source,
            runtime_identity=(
                manifest.get("runtime_identity")
                if isinstance(manifest.get("runtime_identity"), dict)
                else None
            ),
            toolchain_identity=_role_toolchain_identity_for_receipt(
                manifest, role, source, verifier_attempt=verifier_attempt
            ),
            verifier_attempt=verifier_attempt,
        )
        validator = lambda value, candidate_id=candidate["candidate_id"]: (
            candidate_verification.validate_verification_receipt(
                value,
                expected_candidate_id=candidate_id,
            )
        )
        created = candidate_verification.persist_immutable_receipt(
            path, verification, validator=validator
        )
        observed = candidate_verification.read_immutable_receipt(
            path, validator=validator
        )
        if observed != verification:
            raise AgentWorkspaceError(
                f"{role} verification receipt readback differs from role evidence"
            )
        receipts.append(observed)
        references[role] = {
            "path": str(path),
            "receipt_sha256": observed["receipt_sha256"],
            "candidate_id": observed["candidate_id"],
            "verifier_attempt": verifier_attempt,
            "created": created,
        }
    summary = candidate_verification.reduce_verifications(
        candidate_manifest=candidate,
        verification_receipts=receipts,
    )
    return receipts, summary, references



def _adoption_receipt_paths(
    manifest: dict[str, Any], *, round_number: int = 1
) -> dict[str, Path]:
    if isinstance(round_number, bool) or not isinstance(round_number, int) or round_number < 1:
        raise AgentWorkspaceError("adoption round must be a positive integer")
    root = _workspace_dir(str(manifest["workspace_id"]))
    suffix = f"round-{round_number:04d}.json"
    return {
        "intent": root / f"adoption-intent-{suffix}",
        "receipt": root / f"adoption-receipt-{suffix}",
    }


def _adoption_collection_evidence(
    manifest: dict[str, Any],
    *,
    expected_candidate_id: str,
    expected_result_sha256: str,
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    if not _lane_backed(manifest):
        raise AgentWorkspaceError("candidate adoption requires a lane-backed workspace")
    candidate_id = _required_string(
        expected_candidate_id, "expected_candidate_id", max_length=64
    ).lower()
    result_sha256 = _required_string(
        expected_result_sha256, "expected_result_sha256", max_length=64
    ).lower()
    if SHA256_RE.fullmatch(candidate_id) is None or SHA256_RE.fullmatch(result_sha256) is None:
        raise AgentWorkspaceError("adoption bindings must be canonical SHA-256 values")
    collection = manifest.get("collection")
    if not isinstance(collection, dict) or collection.get("state") != "complete":
        raise AgentWorkspaceError("workspace has no complete collection receipt")
    integrity = _collection_integrity_status(manifest, collection)
    if not integrity.get("valid"):
        raise AgentWorkspaceError("collection receipt integrity is invalid")
    if collection.get("result_sha256") != result_sha256:
        raise AgentWorkspaceError("adoption result binding does not match collection receipt")
    raw_candidate = collection.get("candidate_manifest")
    raw_receipts = collection.get("verification_receipts")
    raw_summary = collection.get("verification_summary")
    if not isinstance(raw_candidate, dict) or not isinstance(raw_receipts, list) or not isinstance(raw_summary, dict):
        raise AgentWorkspaceError("collection candidate verification evidence is incomplete")
    try:
        candidate = candidate_verification.validate_candidate_manifest(raw_candidate)
        persisted_candidate = candidate_verification.read_immutable_receipt(
            _candidate_receipt_paths(
                manifest, round_number=int(candidate["round"])
            )["candidate"],
            validator=candidate_verification.validate_candidate_manifest,
        )
        if persisted_candidate != candidate:
            raise candidate_verification.CandidateVerificationError(
                "collection candidate differs from immutable Candidate receipt"
            )
        receipts: list[dict[str, Any]] = []
        for value in raw_receipts:
            receipt = candidate_verification.validate_verification_receipt(
                value,
                expected_candidate_id=candidate["candidate_id"],
            )
            path = _verification_receipt_path(
                manifest,
                str(receipt["verifier_kind"]),
                candidate_round=int(candidate["round"]),
                verifier_attempt=int(receipt["verifier_attempt"]),
            )
            validator = lambda observed, candidate_id=candidate["candidate_id"]: (
                candidate_verification.validate_verification_receipt(
                    observed, expected_candidate_id=candidate_id
                )
            )
            persisted_receipt = candidate_verification.read_immutable_receipt(
                path, validator=validator
            )
            if persisted_receipt != receipt:
                raise candidate_verification.CandidateVerificationError(
                    "collection verification differs from immutable Verification receipt"
                )
            receipts.append(receipt)
        summary = candidate_verification.validate_verification_summary(
            raw_summary,
            candidate_manifest=candidate,
            verification_receipts=receipts,
        )
    except candidate_verification.CandidateVerificationError as exc:
        raise AgentWorkspaceError(
            f"candidate verification evidence is invalid: {_error_summary(exc)}"
        ) from exc
    if candidate["candidate_id"] != candidate_id or collection.get("candidate_id") != candidate_id:
        raise AgentWorkspaceError("adoption candidate binding does not match collection receipt")
    if (
        candidate.get("workspace_id") != manifest.get("workspace_id")
        or candidate.get("base_head") != manifest.get("expected_base_head")
        or candidate.get("lane_id") != _candidate_lane_id(manifest)
    ):
        raise AgentWorkspaceError("candidate identity does not match workspace lane authority")
    if summary.get("outcome") != "PASS" or summary.get("missing_required_verifiers"):
        raise AgentWorkspaceError("candidate verification is not a complete PASS")
    writer_result = collection.get("writer_result")
    if (
        not isinstance(writer_result, dict)
        or writer_result.get("type") != "patch"
        or writer_result.get("sha256") != candidate.get("patch_sha256")
        or not _verify_patch_artifact(
            writer_result,
            expected_path=_writer_patch_path(manifest),
        )
    ):
        raise AgentWorkspaceError("candidate patch artifact is invalid")
    return collection, candidate, receipts, summary


def _collection_round_receipt_path(
    manifest: dict[str, Any], *, round_number: int
) -> Path:
    if isinstance(round_number, bool) or not isinstance(round_number, int) or round_number not in {1, 2}:
        raise AgentWorkspaceError("collection round must be one or two")
    return (
        _workspace_dir(str(manifest["workspace_id"]))
        / f"collection-round-{round_number:04d}.json"
    )


def _revision_request_receipt_path(manifest: dict[str, Any]) -> Path:
    return (
        _workspace_dir(str(manifest["workspace_id"]))
        / "revision-request-round-0001-to-0002.json"
    )


def _read_revision_request(
    manifest: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    path = _revision_request_receipt_path(manifest)
    try:
        request = candidate_verification.read_immutable_receipt(
            path, validator=execution_plan.validate_revision_request
        )
    except (
        candidate_verification.CandidateVerificationError,
        execution_plan.ExecutionPlanError,
    ) as exc:
        raise AgentWorkspaceError(
            f"RevisionRequest.v1 receipt is invalid: {_error_summary(exc)}"
        ) from exc
    return request, {
        "path": str(path),
        "revision_request_id": request["revision_request_id"],
        "revision_request_sha256": _sha256_json(request),
    }


def _persist_revision_request(
    manifest: dict[str, Any],
    *,
    collection: dict[str, Any],
    candidate: dict[str, Any],
    summary: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    scope = manifest.get("scope")
    allowed_paths = scope.get("allowed_paths") if isinstance(scope, dict) else None
    if not isinstance(allowed_paths, list) or not allowed_paths:
        raise AgentWorkspaceError("candidate revision write scope is unavailable")
    try:
        request = execution_plan.build_revision_request(
            candidate_id=str(candidate["candidate_id"]),
            verification_summary_sha256=str(summary["summary_sha256"]),
            collection_result_sha256=str(collection["result_sha256"]),
            findings_sha256=str(summary["findings_sha256"]),
            findings=summary["findings"],
            round_number=1,
            next_round=2,
            write_scope=allowed_paths,
            revision_index=1,
            max_revisions=1,
        )
    except (KeyError, TypeError, execution_plan.ExecutionPlanError) as exc:
        raise AgentWorkspaceError(
            f"RevisionRequest.v1 construction failed: {_error_summary(exc)}"
        ) from exc
    path = _revision_request_receipt_path(manifest)
    created = candidate_verification.persist_immutable_receipt(
        path, request, validator=execution_plan.validate_revision_request
    )
    observed, reference = _read_revision_request(manifest)
    if observed != request:
        raise AgentWorkspaceError("RevisionRequest.v1 immutable readback drifted")
    return request, {**reference, "created": created}


def _validate_collection_round_receipt(
    value: Any, *, workspace_id: str, round_number: int
) -> dict[str, Any]:
    if not isinstance(value, dict) or value.get("state") != "complete":
        raise AgentWorkspaceError("revision collection archive must be complete")
    result_sha256 = value.get("result_sha256")
    if (
        not isinstance(result_sha256, str)
        or SHA256_RE.fullmatch(result_sha256) is None
        or _collection_result_sha256(value) != result_sha256
    ):
        raise AgentWorkspaceError("revision collection archive integrity is invalid")
    candidate = value.get("candidate_manifest")
    if not isinstance(candidate, dict):
        raise AgentWorkspaceError("revision collection archive Candidate is missing")
    try:
        validated = candidate_verification.validate_candidate_manifest(candidate)
    except candidate_verification.CandidateVerificationError as exc:
        raise AgentWorkspaceError("revision collection archive Candidate is invalid") from exc
    if (
        validated.get("workspace_id") != workspace_id
        or validated.get("round") != round_number
        or value.get("candidate_id") != validated.get("candidate_id")
    ):
        raise AgentWorkspaceError("revision collection archive identity drifted")
    return value


def _persist_collection_round_archive(
    manifest: dict[str, Any], collection: dict[str, Any], *, round_number: int
) -> dict[str, Any]:
    workspace_id = str(manifest["workspace_id"])
    path = _collection_round_receipt_path(manifest, round_number=round_number)
    validator = lambda value: _validate_collection_round_receipt(
        value, workspace_id=workspace_id, round_number=round_number
    )
    created = candidate_verification.persist_immutable_receipt(
        path, collection, validator=validator
    )
    observed = candidate_verification.read_immutable_receipt(path, validator=validator)
    if observed != collection:
        raise AgentWorkspaceError("revision collection archive readback drifted")
    return {
        "path": str(path),
        "result_sha256": collection["result_sha256"],
        "candidate_id": collection["candidate_id"],
        "round": round_number,
        "created": created,
    }


def _revision_collection_evidence(
    manifest: dict[str, Any], *, read_only: bool = False,
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]], dict[str, Any], dict[str, Any]]:
    if not _lane_backed(manifest):
        raise AgentWorkspaceError("candidate revision requires a lane-backed workspace")
    if _candidate_round(manifest) != 1:
        raise AgentWorkspaceError("candidate revision is limited to round one -> round two")
    history = manifest.get("revision_history", [])
    if history not in (None, []) and (not isinstance(history, list) or history):
        raise AgentWorkspaceError("candidate revision limit has already been consumed")
    if manifest.get("close_receipt") is not None:
        raise AgentWorkspaceError("closed workspace may not start a candidate revision")
    intents = manifest.get("task_start_intents")
    if not isinstance(intents, dict):
        raise AgentWorkspaceError("candidate revision start intents are invalid")
    foreign_intents = [key for key in intents if key != "writer_handoff"]
    if foreign_intents:
        raise AgentWorkspaceError("candidate revision has unresolved task start intents")
    for role in READ_ONLY_ROLES:
        if _role_final_attempt(manifest, role) != 1:
            raise AgentWorkspaceError(
                "P4 candidate revision requires first-attempt round-one verifiers"
            )
    collection = manifest.get("collection")
    if not isinstance(collection, dict) or collection.get("state") != "complete":
        raise AgentWorkspaceError("candidate revision requires a complete collection")
    if not _collection_integrity_status(manifest, collection).get("valid"):
        raise AgentWorkspaceError("candidate revision collection integrity is invalid")
    raw_candidate = collection.get("candidate_manifest")
    raw_receipts = collection.get("verification_receipts")
    raw_summary = collection.get("verification_summary")
    if (
        not isinstance(raw_candidate, dict)
        or not isinstance(raw_receipts, list)
        or not isinstance(raw_summary, dict)
    ):
        raise AgentWorkspaceError("candidate revision verification evidence is incomplete")
    try:
        candidate = candidate_verification.validate_candidate_manifest(raw_candidate)
        persisted_candidate = candidate_verification.read_immutable_receipt(
            _candidate_receipt_paths(manifest, round_number=1)["candidate"],
            validator=candidate_verification.validate_candidate_manifest,
        )
        if persisted_candidate != candidate:
            raise candidate_verification.CandidateVerificationError(
                "round-one Candidate differs from immutable receipt"
            )
        receipts: list[dict[str, Any]] = []
        for value in raw_receipts:
            receipt = candidate_verification.validate_verification_receipt(
                value, expected_candidate_id=candidate["candidate_id"]
            )
            path = _verification_receipt_path(
                manifest,
                str(receipt["verifier_kind"]),
                candidate_round=1,
                verifier_attempt=int(receipt["verifier_attempt"]),
            )
            validator = lambda observed, candidate_id=candidate["candidate_id"]: (
                candidate_verification.validate_verification_receipt(
                    observed, expected_candidate_id=candidate_id
                )
            )
            persisted = candidate_verification.read_immutable_receipt(
                path, validator=validator
            )
            if persisted != receipt:
                raise candidate_verification.CandidateVerificationError(
                    "round-one Verification differs from immutable receipt"
                )
            receipts.append(receipt)
        summary = candidate_verification.validate_verification_summary(
            raw_summary, candidate_manifest=candidate, verification_receipts=receipts
        )
    except candidate_verification.CandidateVerificationError as exc:
        raise AgentWorkspaceError(
            f"candidate revision evidence is invalid: {_error_summary(exc)}"
        ) from exc
    if (
        candidate.get("round") != 1
        or candidate.get("workspace_id") != manifest.get("workspace_id")
        or candidate.get("base_head") != manifest.get("expected_base_head")
        or candidate.get("lane_id") != _candidate_lane_id(manifest)
        or collection.get("candidate_id") != candidate.get("candidate_id")
    ):
        raise AgentWorkspaceError("candidate revision identity does not match workspace authority")
    if summary.get("outcome") != "NEEDS_CHANGE" or summary.get("missing_required_verifiers"):
        raise AgentWorkspaceError("candidate revision requires complete NEEDS_CHANGE verification")
    writer_result = collection.get("writer_result")
    if (
        not isinstance(writer_result, dict)
        or writer_result.get("type") != "patch"
        or writer_result.get("sha256") != candidate.get("patch_sha256")
        or not _verify_patch_artifact(
            writer_result, expected_path=_writer_patch_path(manifest, round_number=1)
        )
    ):
        raise AgentWorkspaceError("candidate revision round-one patch artifact is invalid")
    snapshot = _git_snapshot(manifest, _run)
    if (
        snapshot.get("writer_head") != manifest.get("expected_base_head")
        or snapshot.get("writer_branch_matches") is not True
        or snapshot.get("dirty") is not True
        or snapshot.get("diff_sha256") != collection.get("diff_sha256")
        or snapshot.get("changed_paths") != collection.get("changed_paths")
        or snapshot.get("scope_passed") is not True
        or snapshot.get("scope_violations") != collection.get("scope_violations")
        or snapshot.get("base_drift")
        or _sha256_json(snapshot.get("untracked_artifacts"))
        != candidate.get("untracked_manifest_sha256")
    ):
        raise AgentWorkspaceError("live workspace no longer matches round-one Candidate")
    effective = _effective_writer_attempt(manifest)
    writer = _task_public(str(effective["task_id"]), read_only=read_only)
    if (
        _writer_final_attempt(manifest) != 1
        or effective.get("actor") != "initial_writer"
        or writer.get("state") != "completed"
        or writer.get("terminal") is not True
        or _writer_task_binding_reasons(manifest, effective, writer)
    ):
        raise AgentWorkspaceError("round-one writer is not a completed exact attempt")
    for role in READ_ONLY_ROLES:
        task_id = manifest.get("tasks", {}).get(role)
        role_task = _task_public(task_id, read_only=read_only)
        if not role_task.get("terminal"):
            raise AgentWorkspaceError("candidate revision verifier task is not terminal")
    if read_only:
        # A candidate eligibility projection must never request writer authority.
        lane_status = _lane_binding_status(manifest, _run, read_only=True)
        if lane_status.get("valid") is not True:
            raise AgentWorkspaceError(
                f"work lane binding is not live and exact: {lane_status.get('error')}"
            )
    else:
        _require_live_lane_binding(manifest, _run)
    result_sha256 = collection.get("result_sha256")
    preimage_sha256 = collection.get("diff_sha256")
    if (
        not isinstance(result_sha256, str)
        or SHA256_RE.fullmatch(result_sha256) is None
        or not isinstance(preimage_sha256, str)
        or SHA256_RE.fullmatch(preimage_sha256) is None
    ):
        raise AgentWorkspaceError("candidate revision result or preimage binding is invalid")
    return collection, candidate, receipts, summary, snapshot


def _transition_to_candidate_revision(
    manifest: dict[str, Any],
    *,
    collection: dict[str, Any],
    candidate: dict[str, Any],
    preimage_sha256: str,
    revision_request_reference: dict[str, Any],
) -> dict[str, Any]:
    archive = _persist_collection_round_archive(manifest, collection, round_number=1)
    history = manifest.get("revision_history", [])
    if history is None:
        history = []
    if not isinstance(history, list) or history:
        raise AgentWorkspaceError("candidate revision history is not appendable")
    if (
        not isinstance(revision_request_reference, dict)
        or set(revision_request_reference)
        != {"path", "revision_request_id", "revision_request_sha256", "created"}
        or not isinstance(revision_request_reference.get("created"), bool)
        or not isinstance(revision_request_reference.get("path"), str)
        or not isinstance(revision_request_reference.get("revision_request_id"), str)
        or SHA256_RE.fullmatch(revision_request_reference["revision_request_id"]) is None
        or not isinstance(revision_request_reference.get("revision_request_sha256"), str)
        or SHA256_RE.fullmatch(revision_request_reference["revision_request_sha256"]) is None
    ):
        raise AgentWorkspaceError("RevisionRequest.v1 transition reference is invalid")
    history_entry = {
        "round": 1,
        "next_round": 2,
        "candidate_id": candidate["candidate_id"],
        "result_sha256": collection["result_sha256"],
        "preimage_sha256": preimage_sha256,
        "verification_outcome": collection.get("verification_summary", {}).get("outcome"),
        "revision_request": dict(revision_request_reference),
        "collection_archive": archive,
        "writer_patch": dict(collection.get("writer_result", {})),
        "task_ids": dict(collection.get("task_ids", {})),
        "writer_final_attempt": collection.get("writer_final_attempt", 1),
        "transitioned_at": _utc(),
    }
    manifest["revision_history"] = [history_entry]
    manifest["candidate_round"] = 2
    manifest["collection"] = None
    manifest.pop("frozen_writer", None)
    tasks_map = dict(manifest.get("tasks", {}))
    tasks_map["tests"] = None
    tasks_map["review"] = None
    manifest["tasks"] = tasks_map
    final_attempts = dict(manifest.get("role_final_attempt", {}))
    final_attempts.pop("tests", None)
    final_attempts.pop("review", None)
    manifest["role_final_attempt"] = final_attempts
    _append_workspace_event(
        manifest,
        "candidate_revision_round_opened",
        role="writer",
        outcome="round_2_ready",
        evidence={
            "round": 1,
            "next_round": 2,
            "candidate_id": candidate["candidate_id"],
            "result_sha256": collection["result_sha256"],
            "preimage_sha256": preimage_sha256,
            "revision_request_id": revision_request_reference["revision_request_id"],
            "revision_request_sha256": revision_request_reference["revision_request_sha256"],
            "collection_archive_path": archive["path"],
        },
    )
    return history_entry


def _require_closed_lane_workspace_for_adoption(
    manifest: dict[str, Any], collection: dict[str, Any]
) -> dict[str, Any]:
    close_receipt = manifest.get("close_receipt")
    close_status = _close_integrity_status(manifest, close_receipt)
    if not isinstance(close_receipt, dict) or not close_status.get("valid"):
        raise AgentWorkspaceError(
            "candidate adoption requires a valid closed workspace receipt"
        )
    if (
        close_receipt.get("expected_head") != collection.get("writer_head")
        or close_receipt.get("expected_diff_sha256") != collection.get("diff_sha256")
        or close_receipt.get("expected_result_sha256") != collection.get("result_sha256")
        or close_receipt.get("lane_resources_preserved") is not True
        or close_receipt.get("workspace_resources_owned") is not False
        or close_receipt.get("resources_released") is not False
    ):
        raise AgentWorkspaceError(
            "closed workspace receipt does not preserve exact Work Lane authority"
        )
    return close_receipt


def _require_adoption_lane_authority(manifest: dict[str, Any]) -> dict[str, Any]:
    resources_value = manifest.get("resources")
    lane_binding = (
        resources_value.get("lane_binding")
        if isinstance(resources_value, dict)
        else None
    )
    if not isinstance(lane_binding, dict):
        raise AgentWorkspaceError("candidate adoption is missing Work Lane authority")
    lane_id = str(lane_binding.get("lane_id", ""))
    receipt_sha256 = str(lane_binding.get("receipt_sha256", ""))
    receipt = _lane_receipt(lane_id, receipt_sha256)
    inputs = receipt.get("inputs")
    if (
        not isinstance(inputs, dict)
        or receipt.get("inputs_sha256") != lane_binding.get("inputs_sha256")
        or inputs.get("repo") != manifest.get("repository")
        or inputs.get("target_path") != manifest.get("writer_worktree")
        or inputs.get("branch") != manifest.get("writer_branch")
        or inputs.get("base_head") != manifest.get("expected_base_head")
        or inputs.get("lease_owner_id") != lane_binding.get("lease_owner_id")
    ):
        raise AgentWorkspaceError("candidate adoption Work Lane identity drifted")
    raw_keys = inputs.get("resource_keys")
    if not isinstance(raw_keys, list):
        raise AgentWorkspaceError("candidate adoption Work Lane resource scope is invalid")
    lease_keys = resources.normalize_resource_keys(raw_keys)
    observed_at = _now()
    for key in lease_keys:
        lease = resources.inspect_resource(key)
        if (
            not isinstance(lease, dict)
            or lease.get("owner_id") != lane_binding.get("lease_owner_id")
            or isinstance(lease.get("expires_at_unix"), bool)
            or not isinstance(lease.get("expires_at_unix"), int)
            or int(lease["expires_at_unix"]) <= observed_at
        ):
            raise AgentWorkspaceError(
                f"candidate adoption Work Lane lease is not live and exact: {key}"
            )
    authority = receipt.get("authority")
    controller = authority.get("controller") if isinstance(authority, dict) else None
    controller_actor = controller.get("actor") if isinstance(controller, dict) else None
    if not isinstance(controller_actor, str) or not controller_actor:
        raise AgentWorkspaceError("candidate adoption controller authority is invalid")
    return {"lane_binding": lane_binding, "controller_actor": controller_actor}


def _adoption_path_raw_entry(worktree: Path, item: str) -> tuple[Any, ...]:
    """Fingerprint one path without following directory links or Git filters."""
    relative = PurePosixPath(item)
    if (
        not relative.parts or relative.is_absolute()
        or ".." in relative.parts or relative.as_posix() != item
    ):
        raise AgentWorkspaceError("candidate adoption path escapes worktree")
    directory_flags = (
        os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
        | getattr(os, "O_NOFOLLOW", 0)
    )
    root_fd = current_fd = -1
    try:
        root_fd = os.open(worktree, directory_flags)
        current_fd = root_fd
        for component in relative.parts[:-1]:
            try:
                next_fd = os.open(component, directory_flags, dir_fd=current_fd)
            except FileNotFoundError:
                return (item, "absent")
            except NotADirectoryError as exc:
                # A former tracked directory may legitimately become a regular
                # file. Its old descendants are then absent, not unsafe.
                # Symlinked ancestors remain forbidden, including TOCTOU
                # replacement between opening and classification.
                try:
                    ancestor = os.stat(
                        component, dir_fd=current_fd, follow_symlinks=False,
                    )
                except OSError as probe_exc:
                    raise AgentWorkspaceError(
                        "candidate adoption path ancestor changed"
                    ) from probe_exc
                if stat.S_ISREG(ancestor.st_mode):
                    return (item, "absent")
                raise AgentWorkspaceError(
                    "candidate adoption path ancestor is not a directory"
                ) from exc
            if current_fd != root_fd:
                os.close(current_fd)
            current_fd = next_fd
        try:
            before = os.stat(relative.parts[-1], dir_fd=current_fd, follow_symlinks=False)
        except FileNotFoundError:
            return (item, "absent")
        identity_fields = (
            "st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns"
        )
        if stat.S_ISREG(before.st_mode):
            flags = (
                os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
            )
            file_fd = os.open(relative.parts[-1], flags, dir_fd=current_fd)
            try:
                opened = os.fstat(file_fd)
                if any(
                    getattr(before, key) != getattr(opened, key)
                    for key in identity_fields
                ):
                    raise AgentWorkspaceError("candidate adoption file changed before read")
                digest = hashlib.sha256()
                total = 0
                while chunk := os.read(file_fd, 1024 * 1024):
                    total += len(chunk)
                    digest.update(chunk)
                finished = os.fstat(file_fd)
            finally:
                os.close(file_fd)
            if total != before.st_size or any(
                getattr(before, key) != getattr(finished, key)
                for key in identity_fields
            ):
                raise AgentWorkspaceError("candidate adoption file changed while hashing")
            fingerprint = digest.hexdigest()
            kind = "file"
        elif stat.S_ISLNK(before.st_mode):
            fingerprint = os.readlink(relative.parts[-1], dir_fd=current_fd)
            kind = "symlink"
        elif stat.S_ISDIR(before.st_mode):
            fingerprint = ""
            kind = "directory"
        else:
            raise AgentWorkspaceError("candidate adoption tracked entry is unsafe")
        after = os.stat(relative.parts[-1], dir_fd=current_fd, follow_symlinks=False)
        if any(
            getattr(before, key) != getattr(after, key) for key in identity_fields
        ):
            raise AgentWorkspaceError("candidate adoption path changed during read")
        return (
            item, kind, stat.S_IMODE(after.st_mode), after.st_size, fingerprint
        )
    except AgentWorkspaceError:
        raise
    except OSError as exc:
        raise AgentWorkspaceError("candidate adoption path is unreadable") from exc
    finally:
        if current_fd >= 0 and current_fd != root_fd:
            os.close(current_fd)
        if root_fd >= 0:
            os.close(root_fd)


def _adoption_worktree_raw_fingerprint(worktree: Path, changed_paths: list[str]) -> str:
    """Bind every HEAD-tracked path plus Candidate paths without Git content filters.

    The previous staging check inspected all tracked paths through git diff, not
    just changed_paths. Check every original tracked entry before and after
    staging to retain that out-of-scope drift protection.
    """
    if not isinstance(changed_paths, list) or not 0 < len(changed_paths) <= MAX_PATHS:
        raise AgentWorkspaceError("candidate adoption path set is invalid")
    tracked = _checked_bytes(
        worktree,
        ["git", "ls-tree", "-r", "-z", "HEAD"],
        label="candidate adoption immutable tracked path inventory",
    )
    raw = bytes(tracked["stdout"])
    if len(raw) > MAX_PATCH_BYTES:
        raise AgentWorkspaceError("candidate adoption tracked inventory exceeds bound")
    all_paths: set[str] = set()
    for entry in raw.split(b"\x00"):
        if not entry:
            continue
        identity, separator, name = entry.partition(b"\t")
        if not separator or not name:
            raise AgentWorkspaceError("candidate adoption tracked inventory is invalid")
        # A gitlink tracks only a commit, not the dirty files inside a checked
        # out submodule. The raw path fingerprint cannot prove those bytes and
        # a worktree Git diff may execute locally configured clean filters.
        # Reject this unsupported source type rather than silently treating
        # its directory size as evidence of clean content.
        if identity.startswith(b"160000 commit "):
            raise AgentWorkspaceError(
                "candidate adoption submodule requires verified content support"
            )
        all_paths.add(os.fsdecode(name))
    all_paths.update(changed_paths)
    if len(all_paths) > 100_000:
        raise AgentWorkspaceError("candidate adoption tracked inventory exceeds path bound")
    return _sha256_json([
        _adoption_path_raw_entry(worktree, item) for item in sorted(all_paths)
    ])


def _adoption_candidate_snapshot(
    manifest: dict[str, Any],
    collection: dict[str, Any],
    candidate: dict[str, Any],
) -> dict[str, Any]:
    worktree = Path(str(manifest["writer_worktree"]))
    before_raw_sha256 = _adoption_worktree_raw_fingerprint(
        worktree, collection.get("changed_paths")
    )
    snapshot = _git_snapshot(
        manifest, _run, byte_reader=_candidate_snapshot_checked_bytes,
    )
    if (
        snapshot.get("writer_head") != candidate.get("base_head")
        or snapshot.get("writer_branch") != manifest.get("writer_branch")
        or snapshot.get("writer_branch_matches") is not True
        or snapshot.get("dirty") is not True
        or snapshot.get("diff_sha256") != collection.get("diff_sha256")
        or snapshot.get("changed_paths") != collection.get("changed_paths")
        or snapshot.get("scope_passed") is not True
        or snapshot.get("scope_violations") != collection.get("scope_violations")
    ):
        raise AgentWorkspaceError("live workspace no longer matches frozen Candidate")
    if _sha256_json(snapshot.get("untracked_artifacts")) != candidate.get(
        "untracked_manifest_sha256"
    ):
        raise AgentWorkspaceError("live Candidate untracked manifest drifted")
    scope = manifest.get("scope")
    if not isinstance(scope, dict):
        raise AgentWorkspaceError("candidate scope evidence is unavailable")
    scope_evidence_sha256 = _sha256_json(
        {
            "allowed_paths": list(scope.get("allowed_paths", [])),
            "forbidden_paths": list(scope.get("forbidden_paths", [])),
            "changed_paths": list(snapshot.get("changed_paths", [])),
            "scope_passed": snapshot.get("scope_passed"),
            "scope_violations": list(snapshot.get("scope_violations", [])),
        }
    )
    if scope_evidence_sha256 != candidate.get("scope_evidence_sha256"):
        raise AgentWorkspaceError("live Candidate scope evidence drifted")
    writer_attempt = collection.get("writer_final_attempt", 1)
    if isinstance(writer_attempt, bool) or not isinstance(writer_attempt, int) or writer_attempt < 1:
        raise AgentWorkspaceError("collection writer attempt binding is invalid")
    writer_receipt = _role_receipt(manifest, "writer", attempt=writer_attempt)
    if (
        not isinstance(writer_receipt, dict)
        or not _receipt_integrity(writer_receipt)
        or writer_receipt.get("receipt_sha256") != collection.get("writer_receipt_sha256")
    ):
        raise AgentWorkspaceError("Candidate writer evidence drifted")
    after_raw_sha256 = _adoption_worktree_raw_fingerprint(
        worktree, snapshot["changed_paths"]
    )
    if after_raw_sha256 != before_raw_sha256:
        raise AgentWorkspaceError("Candidate worktree changed during snapshot")
    snapshot["stage_worktree_sha256"] = before_raw_sha256
    return snapshot


def _candidate_patch_tree_sha(
    manifest: dict[str, Any],
    collection: dict[str, Any],
    candidate: dict[str, Any],
) -> str:
    writer_result = collection.get("writer_result")
    if (
        not isinstance(writer_result, dict)
        or writer_result.get("type") != "patch"
        or writer_result.get("sha256") != candidate.get("patch_sha256")
        or not _verify_patch_artifact(
            writer_result,
            expected_path=_writer_patch_path(manifest),
        )
    ):
        raise AgentWorkspaceError("immutable Candidate patch artifact is invalid")
    patch_path = Path(str(writer_result["path"]))
    try:
        patch_bytes = patch_path.read_bytes()
    except OSError as exc:
        raise AgentWorkspaceError(
            f"immutable Candidate patch could not be read: {_error_summary(exc)}"
        ) from exc
    if (
        len(patch_bytes) > MAX_PATCH_BYTES
        or hashlib.sha256(patch_bytes).hexdigest() != candidate.get("patch_sha256")
    ):
        raise AgentWorkspaceError("immutable Candidate patch bytes drifted")

    worktree = Path(str(manifest["writer_worktree"]))
    base_head = str(candidate["base_head"])
    with tempfile.TemporaryDirectory(prefix="grabowski-adoption-index-") as directory:
        root = Path(directory)
        index_path = root / "index"
        patch_copy = root / "candidate.patch"
        patch_copy.write_bytes(patch_bytes)
        environment = safe_git_environment()
        environment["GIT_INDEX_FILE"] = str(index_path)

        def run_index(argv: list[str], *, label: str) -> str:
            completed = subprocess.run(
                argv,
                cwd=worktree,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=120,
                check=False,
                env=environment,
            )
            if completed.returncode != 0:
                detail = (completed.stderr or completed.stdout or label).strip()
                raise AgentWorkspaceError(f"{label} failed: {detail[:2000]}")
            return completed.stdout.strip()

        run_index([trusted_git_cli_path(), "read-tree", base_head], label="Candidate patch base tree")
        run_index(
            [
                trusted_git_cli_path(),
                "apply",
                "--cached",
                "--binary",
                "--whitespace=nowarn",
                "--",
                str(patch_copy),
            ],
            label="Candidate patch isolated apply",
        )
        tree = run_index([trusted_git_cli_path(), "write-tree"], label="Candidate patch tree").lower()
    if SHA40_RE.fullmatch(tree) is None:
        raise AgentWorkspaceError("immutable Candidate patch tree identity is invalid")
    return tree


def _stage_candidate_for_adoption(
    manifest: dict[str, Any],
    collection: dict[str, Any],
    candidate: dict[str, Any],
    *,
    expected_worktree_sha256: str,
) -> str:
    worktree = Path(str(manifest["writer_worktree"]))
    base_head = str(manifest["expected_base_head"])
    changed_paths = collection.get("changed_paths")
    if not isinstance(changed_paths, list) or not changed_paths:
        raise AgentWorkspaceError("Candidate has no bounded changed-path set")
    expected_tree = _candidate_patch_tree_sha(manifest, collection, candidate)
    _checked(
        _run,
        worktree,
        ["git", "reset", "--mixed", "--quiet", base_head],
        label="candidate adoption index reset",
    )
    # Stage the already frozen patch bytes, never the mutable worktree through
    # git add: repository clean/process filters may be installed after review.
    writer_result = collection.get("writer_result")
    if (
        not isinstance(writer_result, dict)
        or writer_result.get("type") != "patch"
        or not _verify_patch_artifact(
            writer_result, expected_path=_writer_patch_path(manifest)
        )
    ):
        raise AgentWorkspaceError("immutable Candidate patch artifact is invalid")
    try:
        patch_bytes = Path(str(writer_result["path"])).read_bytes()
    except OSError as exc:
        raise AgentWorkspaceError("immutable Candidate patch is unreadable") from exc
    if (
        len(patch_bytes) > MAX_PATCH_BYTES
        or hashlib.sha256(patch_bytes).hexdigest() != candidate.get("patch_sha256")
    ):
        raise AgentWorkspaceError("immutable Candidate patch bytes drifted")
    try:
        applied = subprocess.run(
            [trusted_git_cli_path(), "-C", str(worktree), "apply", "--cached",
             "--binary", "--whitespace=nowarn", "-"],
            input=patch_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=120,
            check=False,
            env=safe_git_environment(),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AgentWorkspaceError("candidate adoption cached patch stage unavailable") from exc
    if applied.returncode != 0 or applied.stdout or applied.stderr:
        detail = (applied.stderr or applied.stdout or b"Git apply failed").decode(
            "utf-8", errors="replace"
        ).strip()
        raise AgentWorkspaceError(
            f"candidate adoption cached patch stage failed: {detail[:2000]}"
        )
    staged = _checked_bytes(
        worktree,
        ["git", "diff", "--cached", "--name-only", "-z", "--no-renames"],
        label="candidate adoption staged paths",
    )
    observed_paths = sorted(
        os.fsdecode(item)
        for item in bytes(staged["stdout"]).split(b"\x00")
        if item
    )
    if observed_paths != sorted(str(path) for path in changed_paths):
        raise AgentWorkspaceError("staged Candidate path set differs from collection")
    # Git diff against the worktree may invoke a late clean filter when index
    # timestamps are racy. Compare actual bytes to the pre-effect frozen
    # snapshot instead; the index tree remains verified independently below.
    untracked = _checked_bytes(
        worktree,
        ["git", "ls-files", "--others", "--exclude-standard", "-z"],
        label="candidate adoption untracked paths",
    )
    if bytes(untracked["stdout"]):
        raise AgentWorkspaceError("Candidate could not be fully staged for adoption")
    observed_worktree_sha256 = _adoption_worktree_raw_fingerprint(
        worktree, changed_paths
    )
    if (
        not isinstance(expected_worktree_sha256, str)
        or SHA256_RE.fullmatch(expected_worktree_sha256) is None
        or observed_worktree_sha256 != expected_worktree_sha256
    ):
        restore = _run(worktree, ["git", "reset", "--mixed", "--quiet", base_head])
        if restore.get("returncode") != 0:
            raise AgentWorkspaceError(
                "staged Candidate worktree drifted and index restoration failed"
            )
        raise AgentWorkspaceError("staged Candidate worktree differs from frozen snapshot")
    tree = str(
        _checked(_run, worktree, ["git", "write-tree"], label="candidate adoption tree").get(
            "stdout", ""
        )
    ).strip().lower()
    if SHA40_RE.fullmatch(tree) is None:
        raise AgentWorkspaceError("candidate adoption tree identity is invalid")
    if tree != expected_tree:
        restore = _run(
            worktree,
            ["git", "reset", "--mixed", "--quiet", base_head],
        )
        if (
            not isinstance(restore, dict)
            or restore.get("returncode") != 0
        ):
            raise AgentWorkspaceError(
                "staged Candidate tree drifted and the pre-effect index could not be restored"
            )
        raise AgentWorkspaceError(
            "staged Candidate tree differs from immutable Candidate patch"
        )
    return tree


def _create_adoption_commit_object(
    manifest: dict[str, Any], *, candidate_id: str, git_tree_sha: str
) -> str:
    worktree = Path(str(manifest["writer_worktree"]))
    base_head = str(manifest["expected_base_head"])
    result = _checked(
        _run,
        worktree,
        [
            "git",
            "-c",
            "user.name=Grabowski Controller",
            "-c",
            "user.email=grabowski-controller@localhost",
            "-c",
            "commit.gpgsign=false",
            "commit-tree",
            git_tree_sha,
            "-p",
            base_head,
            "-m",
            f"Adopt candidate {candidate_id[:12]}",
        ],
        label="candidate adoption commit object",
    )
    commit_sha = str(result.get("stdout", "")).strip().lower()
    if SHA40_RE.fullmatch(commit_sha) is None:
        raise AgentWorkspaceError("candidate adoption commit identity is invalid")
    return commit_sha


def _validate_prepared_adoption_commit(
    manifest: dict[str, Any], intent: dict[str, Any]
) -> None:
    worktree = Path(str(manifest["writer_worktree"]))
    commit_sha = str(intent["expected_commit_sha"])
    present = _run(worktree, ["git", "cat-file", "-e", f"{commit_sha}^{{commit}}"])
    if not isinstance(present, dict) or present.get("returncode") != 0:
        raise AgentWorkspaceError("prepared adoption commit object is unavailable")
    parents = str(
        _checked(
            _run,
            worktree,
            ["git", "rev-list", "--parents", "-n", "1", commit_sha],
            label="prepared adoption commit parent",
        ).get("stdout", "")
    ).strip().split()
    if (
        len(parents) != 2
        or parents[0] != commit_sha
        or parents[1] != intent.get("integration_base_head")
    ):
        raise AgentWorkspaceError("prepared adoption commit parent binding is invalid")
    tree = str(
        _checked(
            _run,
            worktree,
            ["git", "rev-parse", f"{commit_sha}^{{tree}}"],
            label="prepared adoption commit tree",
        ).get("stdout", "")
    ).strip().lower()
    if tree != intent.get("expected_git_tree_sha"):
        raise AgentWorkspaceError("prepared adoption commit tree binding is invalid")


def _adoption_git_readback(manifest: dict[str, Any]) -> dict[str, Any]:
    worktree = Path(str(manifest["writer_worktree"]))
    head_sha = _git_head(_run, worktree)
    branch = str(
        _checked(
            _run,
            worktree,
            ["git", "branch", "--show-current"],
            label="candidate adoption branch readback",
        ).get("stdout", "")
    ).strip()
    parents = str(
        _checked(
            _run,
            worktree,
            ["git", "rev-list", "--parents", "-n", "1", head_sha],
            label="candidate adoption parent readback",
        ).get("stdout", "")
    ).strip().split()
    if len(parents) != 2 or parents[0] != head_sha or SHA40_RE.fullmatch(parents[1]) is None:
        raise AgentWorkspaceError("candidate adoption commit must have exactly one parent")
    git_tree_sha = str(
        _checked(
            _run,
            worktree,
            ["git", "rev-parse", f"{head_sha}^{{tree}}"],
            label="candidate adoption tree readback",
        ).get("stdout", "")
    ).strip().lower()
    if SHA40_RE.fullmatch(git_tree_sha) is None:
        raise AgentWorkspaceError("candidate adoption readback tree identity is invalid")
    status = _checked_bytes(
        worktree,
        ["git", "status", "--porcelain=v1", "-z", "--untracked-files=all"],
        label="candidate adoption status readback",
    )
    status_bytes = bytes(status["stdout"])
    staged_probe = _run_bytes(worktree, ["git", "diff", "--cached", "--quiet", "--exit-code"])
    if staged_probe.get("returncode") not in {0, 1}:
        raise AgentWorkspaceError("candidate adoption staged readback failed")
    untracked = _checked_bytes(
        worktree,
        ["git", "ls-files", "--others", "--exclude-standard", "-z"],
        label="candidate adoption untracked readback",
    )
    return {
        "branch": branch,
        "head_sha": head_sha,
        "parent_sha": parents[1],
        "git_tree_sha": git_tree_sha,
        "clean": not status_bytes,
        "staged_changes": staged_probe.get("returncode") == 1,
        "untracked_changes": bool(bytes(untracked["stdout"])),
    }


def _adoption_intent_evidence(
    manifest: dict[str, Any],
    *,
    candidate: dict[str, Any],
    receipts: list[dict[str, Any]],
    summary: dict[str, Any],
) -> dict[str, Any] | None:
    paths = _adoption_receipt_paths(manifest, round_number=int(candidate["round"]))
    stored = manifest.get("adoption_intent")
    if paths["intent"].exists():
        observed = candidate_adoption.read_adoption_intent(
            paths["intent"],
            candidate_manifest=candidate,
            verification_receipts=receipts,
            verification_summary=summary,
        )
        if stored is not None and stored != observed:
            raise AgentWorkspaceError("adoption intent manifest differs from immutable evidence")
        if stored is None:
            manifest["adoption_intent"] = observed
            _write_manifest(manifest)
        return observed
    if stored is not None:
        raise AgentWorkspaceError("adoption intent manifest exists without immutable evidence")
    return None


def _adoption_existing_receipt(
    manifest: dict[str, Any],
    *,
    candidate: dict[str, Any],
    receipts: list[dict[str, Any]],
    summary: dict[str, Any],
    intent: dict[str, Any] | None,
) -> dict[str, Any] | None:
    paths = _adoption_receipt_paths(manifest, round_number=int(candidate["round"]))
    if not paths["receipt"].exists():
        if manifest.get("adoption") is not None:
            raise AgentWorkspaceError("adoption manifest exists without immutable receipt")
        return None
    if intent is None:
        raise AgentWorkspaceError("adoption receipt exists without immutable intent")
    observed = candidate_adoption.read_adoption_receipt(
        paths["receipt"],
        candidate_manifest=candidate,
        verification_receipts=receipts,
        verification_summary=summary,
        adoption_intent=intent,
    )
    stored = manifest.get("adoption")
    if stored is not None:
        if not isinstance(stored, dict) or stored.get("receipt") != observed:
            raise AgentWorkspaceError("adoption manifest differs from immutable receipt")
    else:
        manifest["adoption"] = {
            "state": "adopted",
            "candidate_id": candidate["candidate_id"],
            "intent": intent,
            "receipt": observed,
            "intent_path": str(paths["intent"]),
            "receipt_path": str(paths["receipt"]),
        }
        _write_manifest(manifest)
    return observed


def _persist_adoption_success(
    manifest: dict[str, Any],
    *,
    candidate: dict[str, Any],
    receipts: list[dict[str, Any]],
    summary: dict[str, Any],
    intent: dict[str, Any],
    readback: dict[str, Any],
    reconciled: bool,
) -> dict[str, Any]:
    paths = _adoption_receipt_paths(manifest, round_number=int(candidate["round"]))
    receipt = candidate_adoption.build_adoption_receipt(
        candidate_manifest=candidate,
        verification_receipts=receipts,
        verification_summary=summary,
        adoption_intent=intent,
        resulting_commit_sha=intent["expected_commit_sha"],
        resulting_git_tree_sha=intent["expected_git_tree_sha"],
        integration_readback=readback,
    )
    created = candidate_adoption.persist_adoption_receipt(
        paths["receipt"],
        receipt,
        candidate_manifest=candidate,
        verification_receipts=receipts,
        verification_summary=summary,
        adoption_intent=intent,
    )
    observed = candidate_adoption.read_adoption_receipt(
        paths["receipt"],
        candidate_manifest=candidate,
        verification_receipts=receipts,
        verification_summary=summary,
        adoption_intent=intent,
    )
    if observed != receipt:
        raise AgentWorkspaceError("candidate adoption receipt readback differs from effect")
    record = {
        "state": "adopted",
        "candidate_id": candidate["candidate_id"],
        "intent": intent,
        "receipt": observed,
        "intent_path": str(paths["intent"]),
        "receipt_path": str(paths["receipt"]),
    }
    manifest["adoption"] = record
    _append_workspace_event(
        manifest,
        "candidate_adopted",
        outcome="reconciled" if reconciled else "adopted",
        evidence={
            "candidate_id": candidate["candidate_id"],
            "receipt_sha256": observed["receipt_sha256"],
            "resulting_commit_sha": observed["resulting_commit_sha"],
            "resulting_git_tree_sha": observed["resulting_git_tree_sha"],
        },
    )
    _write_manifest(manifest)
    base._append_audit(
        {
            "timestamp_unix": _now(),
            "operation": "agent-workspace-candidate-adopt",
            "workspace_id": manifest["workspace_id"],
            "lane_id": candidate["lane_id"],
            "candidate_id": candidate["candidate_id"],
            "adoption_receipt_sha256": observed["receipt_sha256"],
            "resulting_commit_sha": observed["resulting_commit_sha"],
            "reconciled": reconciled,
        }
    )
    return {
        "workspace_id": manifest["workspace_id"],
        "state": "adopted",
        "candidate_id": candidate["candidate_id"],
        "adoption_receipt": observed,
        "adoption_reference": {
            "path": str(paths["receipt"]),
            "receipt_sha256": observed["receipt_sha256"],
            "candidate_id": candidate["candidate_id"],
            "resulting_commit_sha": observed["resulting_commit_sha"],
            "created": created,
        },
        "reconciled": reconciled,
        "replayed": False,
        "lane_closeout_ready": True,
        "lane_closeout_evidence": {
            "closeout_state": "candidate_adopted",
            "lane_id": candidate["lane_id"],
            "candidate_id": candidate["candidate_id"],
            "adoption_receipt_sha256": observed["receipt_sha256"],
            "adoption_commit_sha": observed["resulting_commit_sha"],
        },
        "receipt_status": "passed",
    }

def _verify_patch_artifact(
    result: dict[str, Any],
    *,
    expected_path: Path | None = None,
) -> bool:
    path_value = result.get("path")
    expected = result.get("sha256")
    expected_bytes = result.get("bytes")
    if (
        not isinstance(path_value, str)
        or SHA256_RE.fullmatch(str(expected)) is None
        or isinstance(expected_bytes, bool)
        or not isinstance(expected_bytes, int)
        or not 0 < expected_bytes <= MAX_PATCH_BYTES
    ):
        return False
    path = Path(path_value)
    if expected_path is not None and path != expected_path:
        return False
    try:
        descriptor = os.open(
            path,
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
        )
    except OSError:
        return False
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) & 0o077
            or metadata.st_size != expected_bytes
        ):
            return False
        owned_descriptor = descriptor
        descriptor = -1
        try:
            handle = _fdopen_owned(owned_descriptor, "rb")
        except OSError:
            return False
        digest = hashlib.sha256()
        total = 0
        with handle:
            while chunk := handle.read(1024 * 1024):
                total += len(chunk)
                if total > expected_bytes:
                    return False
                digest.update(chunk)
        return total == expected_bytes and digest.hexdigest() == expected
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _receipt_integrity(value: dict[str, Any]) -> bool:
    expected = value.get("receipt_sha256")
    if not isinstance(expected, str) or SHA256_RE.fullmatch(expected) is None:
        return False
    stable = {key: item for key, item in value.items() if key != "receipt_sha256"}
    return _sha256_json(stable) == expected


def _collection_result_sha256(value: dict[str, Any]) -> str:
    stable = {key: item for key, item in value.items() if key != "result_sha256"}
    return _sha256_json(stable)


def _collection_integrity_status(
    manifest: dict[str, Any],
    collection: Any,
) -> dict[str, Any]:
    result = {
        "valid": False,
        "hash_valid": False,
        "receipt_present": False,
        "receipt_matches_manifest": False,
        "resource_close_contract_satisfied": False,
    }
    if not isinstance(collection, dict):
        return result
    expected = collection.get("result_sha256")
    result["hash_valid"] = bool(
        isinstance(expected, str)
        and SHA256_RE.fullmatch(expected) is not None
        and _collection_result_sha256(collection) == expected
    )
    path = _workspace_dir(str(manifest["workspace_id"])) / "collection-receipt.json"
    if not path.exists():
        return result
    try:
        receipt = _load_json(path)
    except Exception as exc:
        result["error"] = _error_summary(exc)
        return result
    result["receipt_present"] = True
    result["receipt_matches_manifest"] = receipt == collection
    result["valid"] = bool(result["hash_valid"] and result["receipt_matches_manifest"])
    return result


def _legacy_absence_receipt_valid(
    manifest: dict[str, Any],
    legacy: Any,
    *,
    expected_plan_sha256: str | None = None,
) -> bool:
    if not isinstance(legacy, dict) or not _receipt_integrity(legacy):
        return False
    source_plan_sha256 = legacy.get("source_plan_sha256")
    if not isinstance(source_plan_sha256, str) or SHA256_RE.fullmatch(source_plan_sha256) is None:
        return False
    if expected_plan_sha256 is not None and source_plan_sha256 != expected_plan_sha256:
        return False
    required_hashes = ("liveness_sha256", "workspace_reference_inventory_sha256")
    if any(
        not isinstance(legacy.get(field), str)
        or SHA256_RE.fullmatch(str(legacy.get(field))) is None
        for field in required_hashes
    ):
        return False
    return bool(
        legacy.get("schema_version") == 1
        and legacy.get("workspace_id") == manifest.get("workspace_id")
        and legacy.get("repository") == manifest.get("repository")
        and legacy.get("writer_worktree") == manifest.get("writer_worktree")
        and legacy.get("writer_branch") == manifest.get("writer_branch")
        and legacy.get("workspace_created_at") == manifest.get("created_at")
        and legacy.get("observed_worktree_absent") is True
        and legacy.get("task_mutation_performed") is False
        and legacy.get("resource_mutation_performed") is False
        and legacy.get("tmux_mutation_performed") is False
        and legacy.get("worktree_mutation_performed") is False
        and legacy.get("historical_evidence_preserved") is True
        and isinstance(legacy.get("recorded_at"), str)
        and bool(legacy.get("recorded_at"))
    )


def _legacy_absence_receipt_status(
    manifest: dict[str, Any], close_receipt: dict[str, Any]
) -> dict[str, Any]:
    result = {
        "required": close_receipt.get("closure_outcome") == "abandoned_legacy_workspace",
        "present": False,
        "valid": False,
        "matches_close_receipt": False,
    }
    if not result["required"]:
        result["valid"] = True
        return result
    path = _workspace_dir(str(manifest["workspace_id"])) / "legacy-absence-receipt.json"
    try:
        legacy = _load_json(path)
    except FileNotFoundError:
        return result
    except Exception as exc:
        result["error"] = _error_summary(exc)
        return result
    result["present"] = True
    observed = legacy.get("receipt_sha256")
    result["matches_close_receipt"] = bool(
        isinstance(observed, str)
        and observed == close_receipt.get("legacy_absence_receipt_sha256")
    )
    result["valid"] = bool(
        _legacy_absence_receipt_valid(manifest, legacy)
        and result["matches_close_receipt"]
    )
    return result


def _close_integrity_status(manifest: dict[str, Any], receipt: Any) -> dict[str, Any]:
    result = {
        "valid": False,
        "hash_valid": False,
        "receipt_present": False,
        "receipt_matches_manifest": False,
    }
    if not isinstance(receipt, dict):
        return result
    result["hash_valid"] = _receipt_integrity(receipt)
    path = _workspace_dir(str(manifest["workspace_id"])) / "close-receipt.json"
    if not path.exists():
        return result
    try:
        stored = _load_json(path)
    except Exception as exc:
        result["error"] = _error_summary(exc)
        return result
    result["receipt_present"] = True
    result["receipt_matches_manifest"] = stored == receipt
    result["resource_close_contract_satisfied"] = _resource_close_contract_satisfied(
        manifest, receipt
    )
    integrity_requires_resource_contract = _lane_backed(manifest)
    legacy_absence = _legacy_absence_receipt_status(manifest, receipt)
    result["legacy_absence_receipt"] = legacy_absence
    result["valid"] = bool(
        result["hash_valid"]
        and result["receipt_matches_manifest"]
        and (
            result["resource_close_contract_satisfied"]
            or not integrity_requires_resource_contract
        )
        and legacy_absence["valid"]
    )
    return result


def _role_receipt(manifest: dict[str, Any], role: str, *, attempt: int | None = None) -> dict[str, Any] | None:
    resolved_attempt = _role_final_attempt(manifest, role) if attempt is None else attempt
    path = _role_receipt_path(manifest, role, attempt=resolved_attempt)
    return _load_json(path) if path.exists() else None


def _role_start_intent_classification(
    manifest: dict[str, Any], role: str
) -> tuple[str, dict[str, Any]] | None:
    start_intents = manifest.get("task_start_intents", {})
    if not isinstance(start_intents, dict):
        return "role_start_intents_invalid", {}
    if role in start_intents:
        return "role_start_outcome_unknown", {
            "task_start_intent": start_intents[role],
            "reconcile_required": True,
        }
    return None


def _cached_role_preflight_block(
    manifest: dict[str, Any], role: str, command: list[str]
) -> dict[str, Any] | None:
    """Return the latest unchanged failed preflight instead of probing again."""
    blocks = manifest.get("role_preflight_blocks", {})
    role_blocks = blocks.get(role) if isinstance(blocks, dict) else None
    if not isinstance(role_blocks, list) or not role_blocks:
        return None
    latest = role_blocks[-1]
    if not isinstance(latest, dict):
        return None
    if latest.get("command_sha256") != _sha256_json(command):
        return None
    if latest.get("passed") is not False:
        return None
    return latest


def _role_retry_classification(
    manifest: dict[str, Any], role: str, frozen: dict[str, Any],
    *, read_only: bool = False,
) -> tuple[str, dict[str, Any]]:
    """Classify whether one read-only role may be retried, and why."""
    start_intent = _role_start_intent_classification(manifest, role)
    if start_intent is not None:
        return start_intent
    task_id = manifest.get("tasks", {}).get(role)
    if task_id is None:
        if (
            role == "review"
            and manifest.get("commands", {}).get("review")
            == list(CONTROLLER_SELF_REVIEW_PENDING_ARGV)
            and isinstance(manifest.get("frozen_writer"), dict)
        ):
            # No previous reviewer executed. This is a genuine controller
            # handoff, not a failed semantic review verdict or quota event.
            return "eligible", {
                "prior_failure_classification": "controller_self_review_pending",
                "prior_attempt_consumed": False,
            }
        blocks = manifest.get("role_preflight_blocks", {})
        role_blocks = blocks.get(role) if isinstance(blocks, dict) else None
        if isinstance(role_blocks, list) and role_blocks:
            latest = role_blocks[-1]
            if isinstance(latest, dict) and latest.get("failure_classification") == "environment_toolchain_failure":
                return "eligible", {
                    "prior_failure_classification": "toolchain_preflight_blocked",
                    "prior_preflight": latest,
                    "prior_attempt_consumed": False,
                }
            return "preflight_probe_error", {"prior_preflight": latest}
        return "not_attempted", {}
    task_public = _task_public(task_id, read_only=read_only)
    if task_public["state"] in {"observation_error", "outcome_unknown", "interrupted"} or task_public.get("reconcile_required") is True:
        return "unknown_prior_outcome", {"task": task_public, "reconcile_required": True}
    if not task_public["terminal"]:
        return "role_running", {"task": task_public}
    receipt = _role_receipt(manifest, role)
    if receipt is None:
        return "unknown_prior_outcome", {"task": task_public}
    if (
        not _receipt_integrity(receipt)
        or receipt.get("role") != role
        or receipt.get("expected_head") != frozen.get("writer_head")
        or receipt.get("expected_base_head") != manifest.get("expected_base_head")
        or receipt.get("expected_diff_sha256") != frozen.get("diff_sha256")
        or receipt.get("expected_dirty") != frozen.get("dirty")
        or receipt.get("head_before") != frozen.get("writer_head")
        or receipt.get("head_after") != frozen.get("writer_head")
        or receipt.get("diff_after") != frozen.get("diff_sha256")
        or receipt.get("worktree_dirty_after") != frozen.get("dirty")
        or receipt.get("argv_sha256") != _expected_role_argv_sha256(manifest, role)
        or receipt.get("sandbox") != agent_role.SANDBOX_LABEL
    ):
        return "invalid_receipt", {"receipt_present": True}
    returncode = receipt.get("returncode")
    if isinstance(returncode, bool) or not isinstance(returncode, int):
        return "invalid_receipt", {"receipt_present": True}
    failure_classification = receipt.get("failure_classification")
    environment_detail: dict[str, Any] | None = None
    if failure_classification == "environment_toolchain_failure" and returncode != 0:
        environment_detail = {"typed_failure_classification": failure_classification}
    if environment_detail is not None:
        return "eligible", {
            "prior_failure_classification": "environment_toolchain_failure",
            "previous_task_id": task_id,
            "previous_receipt_sha256": receipt.get("receipt_sha256"),
            "prior_attempt_consumed": True,
            **environment_detail,
        }
    if returncode == 0 and task_public.get("state") != "completed":
        return "unknown_prior_outcome", {"task": task_public}
    if role == "tests":
        if returncode == 0:
            return "already_succeeded", {"receipt_sha256": receipt.get("receipt_sha256")}
        return "semantic_test_failure", {
            "receipt_sha256": receipt.get("receipt_sha256"),
            "returncode": returncode,
            "failure_classification": failure_classification,
        }
    verdict = receipt.get("verdict")
    if verdict == "PASS" and returncode == 0:
        return "already_succeeded", {"receipt_sha256": receipt.get("receipt_sha256")}
    if verdict in {"NEEDS_CHANGE", "BLOCK"}:
        return "review_verdict_blocks_retry", {
            "verdict": verdict,
            "receipt_sha256": receipt.get("receipt_sha256"),
        }
    return "invalid_receipt", {
        "verdict": verdict,
        "receipt_sha256": receipt.get("receipt_sha256"),
        "failure_classification": failure_classification,
    }

def _collection_incomplete_roles(collection: Any) -> list[str]:
    if not isinstance(collection, dict) or collection.get("state") != "complete":
        return list(READ_ONLY_ROLES)
    incomplete: list[str] = []
    tests = collection.get("tests")
    if not (
        isinstance(tests, dict)
        and tests.get("status") in {"passed", "failed"}
        and isinstance(tests.get("returncode"), int)
        and not isinstance(tests.get("returncode"), bool)
        and isinstance(tests.get("receipt_sha256"), str)
        and SHA256_RE.fullmatch(tests["receipt_sha256"]) is not None
    ):
        incomplete.append("tests")
    review = collection.get("review")
    if not (
        isinstance(review, dict)
        and review.get("status") in {"passed", "failed"}
        and isinstance(review.get("returncode"), int)
        and not isinstance(review.get("returncode"), bool)
        and review.get("verdict") in {"PASS", "NEEDS_CHANGE", "BLOCK", "INVALID"}
        and isinstance(review.get("findings"), list)
        and all(isinstance(item, dict) for item in review["findings"])
        and isinstance(review.get("receipt_sha256"), str)
        and SHA256_RE.fullmatch(review["receipt_sha256"]) is not None
    ):
        incomplete.append("review")
    return incomplete


def _collection_failed_roles(collection: Any) -> list[str]:
    if _collection_incomplete_roles(collection):
        return []
    failed: list[str] = []
    tests = collection["tests"]
    if tests["status"] != "passed" or tests["returncode"] != 0:
        failed.append("tests")
    review = collection["review"]
    if (
        review["status"] != "passed"
        or review["returncode"] != 0
        or review["verdict"] != "PASS"
        or review["findings"]
    ):
        failed.append("review")
    return failed


def _role_retry_state(
    manifest: dict[str, Any], role: str
) -> tuple[dict[str, Any] | None, str | None]:
    """Return one structurally valid retry state or a fail-closed error."""
    retries = manifest.get("role_retries", {})
    if not isinstance(retries, dict):
        return None, "role_retries_not_object"
    raw = retries.get(role)
    if raw is None:
        return {"count": 0, "attempts": []}, None
    if not isinstance(raw, dict):
        return None, "role_retry_state_not_object"
    count = raw.get("count", 0)
    attempts = raw.get("attempts", [])
    if (
        isinstance(count, bool)
        or not isinstance(count, int)
        or count < 0
        or not isinstance(attempts, list)
        or count != len(attempts)
        or any(not isinstance(item, dict) for item in attempts)
    ):
        return None, "role_retry_state_invalid"
    return {**raw, "count": count, "attempts": list(attempts)}, None


def _role_recovery_attempts_used(
    manifest: dict[str, Any], role: str, retry_state: dict[str, Any],
) -> int:
    """Count actual retries; the first frozen-Candidate handoff is attempt one.

    Keep the complete attempt ledger for exact command/receipt provenance.
    Only the authenticated initial pending-controller handoff is exempt from
    the recovery budget; subsequent environmental retries remain counted.
    """
    count = retry_state["count"]
    if (
        role != "review"
        or manifest.get("commands", {}).get("review")
        != list(CONTROLLER_SELF_REVIEW_PENDING_ARGV)
        or not retry_state["attempts"]
    ):
        return count
    first = retry_state["attempts"][0]
    if (
        first.get("attempt") == 1
        and first.get("selected_final_attempt") == 1
        and first.get("previous_task_id") is None
        and first.get("previous_failure_classification") == "controller_self_review_pending"
        and first.get("retry_reason") == "controller_self_review_optional_role_handoff"
    ):
        return count - 1
    return count


def _status_role_retry(manifest: dict[str, Any], *, read_only: bool = False) -> dict[str, Any]:
    frozen = manifest.get("frozen_writer")
    result: dict[str, Any] = {}
    for role_name in READ_ONLY_ROLES:
        if not isinstance(frozen, dict):
            result[role_name] = {"classification": "not_collected", "eligible": False}
            continue
        classification, detail = _role_retry_classification(
            manifest, role_name, frozen, read_only=read_only
        )
        role_retry_state, retry_state_error = _role_retry_state(manifest, role_name)
        if retry_state_error is not None or role_retry_state is None:
            result[role_name] = {
                "classification": "retry_state_invalid",
                "eligible": False,
                "retries_used": None,
                "max_retries": MAX_ROLE_RETRIES,
                "error": retry_state_error,
                **detail,
            }
            continue
        retries_used = _role_recovery_attempts_used(manifest, role_name, role_retry_state)
        eligible = classification == "eligible" and retries_used < MAX_ROLE_RETRIES
        effective_classification = classification
        if classification == "eligible" and not eligible:
            effective_classification = "retry_limit_reached"
        result[role_name] = {
            "classification": effective_classification,
            "eligible": eligible,
            "retries_used": retries_used,
            "max_retries": MAX_ROLE_RETRIES,
            **detail,
        }
    return result


def _prospective_closure_outcome(manifest: dict[str, Any], collection: Any) -> str:
    close_receipt = manifest.get("close_receipt")
    if isinstance(close_receipt, dict):
        if not _close_integrity_status(manifest, close_receipt)["valid"]:
            return "unknown"
        outcome = close_receipt.get("closure_outcome")
        return outcome if isinstance(outcome, str) else "unknown"
    if not isinstance(collection, dict) or collection.get("state") != "complete":
        return "not_ready"
    if _collection_incomplete_roles(collection):
        return "incomplete_role_evidence"
    return "would_abandon_failed_roles" if _collection_failed_roles(collection) else "would_be_successful"


def _candidate_revision_status(manifest: dict[str, Any], *, read_only: bool = False) -> dict[str, Any]:
    collection = manifest.get("collection")
    if not isinstance(collection, dict) or collection.get("state") != "complete":
        return {
            "eligible": False,
            "reasons": ["complete_collection_missing"],
            "max": 1,
            "used": 1 if _candidate_round(manifest) > 1 else 0,
        }
    try:
        observed, candidate, _receipts, summary, snapshot = (
            _revision_collection_evidence(manifest, read_only=read_only)
        )
    except Exception as exc:
        return {
            "eligible": False,
            "reasons": ["candidate_revision_preconditions_not_met"],
            "error": _error_summary(exc),
            "max": 1,
            "used": 1 if _candidate_round(manifest) > 1 else 0,
        }
    return {
        "eligible": True,
        "reasons": [],
        "max": 1,
        "used": 0,
        "candidate_id": candidate["candidate_id"],
        "round": candidate["round"],
        "next_round": 2,
        "verification_outcome": summary["outcome"],
        "result_sha256": observed["result_sha256"],
        "preimage_sha256": snapshot["diff_sha256"],
        "tool": "grabowski_agent_workspace_writer_handoff",
    }


def _recommended_next_action(
    *,
    creation_ready: bool,
    closed: bool,
    route_gate_passed: bool,
    closeable: bool,
    success_ready: bool,
    role_retry: dict[str, Any],
    failed_roles: list[str],
    incomplete_roles: list[str],
    writer_terminal_failure: bool = False,
) -> str:
    if closed:
        return "none_closed"
    if not creation_ready:
        return "await_creation"
    if not route_gate_passed:
        return "recreate_with_route_evidence"
    if writer_terminal_failure:
        return "salvage_or_close_failed_writer"
    if any(
        value.get("classification") == "role_start_outcome_unknown"
        for value in role_retry.values()
        if isinstance(value, dict)
    ):
        return "reconcile_role_start_outcome"
    if any(
        value.get("classification") == "unknown_prior_outcome"
        and value.get("reconcile_required") is True
        for value in role_retry.values()
        if isinstance(value, dict)
    ):
        return "reconcile_role_task_outcome"
    for role_name in sorted(role_retry):
        if role_retry[role_name].get("eligible"):
            return f"retry_role:{role_name}"
    if incomplete_roles:
        return "recollect_or_reconcile_incomplete_role_evidence"
    if not closeable:
        return "await_collection_or_reconcile"
    if success_ready:
        return "close"
    if failed_roles:
        return "close_with_abandon_failed_roles"
    return "collect"


def _external_closeout_checklist(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    close_receipt = manifest.get("close_receipt")
    close_valid = bool(
        isinstance(close_receipt, dict)
        and _close_integrity_status(manifest, close_receipt)["valid"]
    )
    resource_close_verified = bool(
        close_valid
        and _resource_close_contract_satisfied(manifest, close_receipt)
    )
    checkout_decision = (
        close_receipt.get("checkout_lifecycle_decision")
        if isinstance(close_receipt, dict)
        else None
    )
    checkout_decision_verified = bool(
        close_valid
        and isinstance(checkout_decision, dict)
        and checkout_decision.get("automatic_cleanup_authorized") is False
        and checkout_decision.get("selected_action")
        in {
            "retain",
            "register_or_retain",
            "archive",
            "cleanup_dry_run",
            "preserve_lane_owned",
        }
    )
    return [
        {
            "item": "pr_integration_truth",
            "description": (
                "Confirm pull request and branch integration truth with Git/GitHub tools; "
                "this workspace only observes local Git state, never merge or PR status."
            ),
            "status": "unknown",
            "source_of_truth": "git_github",
        },
        {
            "item": "bureau_task_reconciliation",
            "description": (
                "Reconcile the bound Bureau binding or task with Bureau directly; "
                "binding_evidence is a point-in-time snapshot, not live truth."
            ),
            "status": "unknown",
            "source_of_truth": "bureau",
            "binding": manifest.get("binding"),
        },
        {
            "item": "workspace_lease_release",
            "description": (
                "Preserve Work Lane leases when lane-backed; otherwise release this workspace's "
                "own leases. Either mode must be proven by the close receipt."
            ),
            "status": "verified" if resource_close_verified else "unknown",
            "source_of_truth": "grabowski_resources",
            "evidence": (
                {
                    "close_receipt_sha256": close_receipt.get("receipt_sha256"),
                    "resources_released": close_receipt.get("resources_released"),
                    "lane_resources_preserved": close_receipt.get(
                        "lane_resources_preserved"
                    ),
                }
                if resource_close_verified
                else None
            ),
        },
        {
            "item": "writer_worktree_archive_or_cleanup",
            "description": (
                "Use the recorded lifecycle decision for the preserved writer checkout; "
                "close never deletes it and external GitHub/Bureau truth remains authoritative."
            ),
            "status": "verified" if checkout_decision_verified else "unknown",
            "source_of_truth": "grabowski_checkouts",
            "evidence": checkout_decision if checkout_decision_verified else None,
        },
        {
            "item": "operator_final_summary",
            "description": (
                "Publish an operator-facing final summary of this workspace's outcome; "
                "Agent Workspace v1 does not itself produce or track one."
            ),
            "status": "unknown",
            "source_of_truth": "operator",
        },
    ]


OUTCOME_RECEIPT_PHASES = frozenset({"collection", "close"})


def _outcome_identity(manifest: dict[str, Any], phase: str) -> str:
    if phase == "collection":
        collection = manifest.get("collection")
        identity = collection.get("result_sha256") if isinstance(collection, dict) else None
    elif phase == "close":
        close_receipt = manifest.get("close_receipt")
        identity = close_receipt.get("receipt_sha256") if isinstance(close_receipt, dict) else None
    else:
        raise AgentWorkspaceError("workspace outcome phase is invalid")
    if not isinstance(identity, str) or SHA256_RE.fullmatch(identity) is None:
        raise AgentWorkspaceError("workspace outcome identity is unavailable or invalid")
    return identity


def _outcome_receipt_path(manifest: dict[str, Any], phase: str) -> Path:
    identity = _outcome_identity(manifest, phase)
    return (
        _workspace_dir(str(manifest["workspace_id"]))
        / f"outcome-receipt.{phase}.{identity}.json"
    )


def _elapsed_seconds(started_at: Any, ended_at: Any) -> int | None:
    if not isinstance(started_at, str) or not isinstance(ended_at, str):
        return None
    try:
        started = datetime.fromisoformat(started_at)
        ended = datetime.fromisoformat(ended_at)
    except ValueError:
        return None
    seconds = int((ended - started).total_seconds())
    return seconds if seconds >= 0 else None


def _role_attempt_summary(manifest: dict[str, Any]) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    for role in ("writer", "tests", "review"):
        final_attempt = (
            _writer_final_attempt(manifest)
            if role == "writer"
            else _role_final_attempt(manifest, role)
        )
        retry_state, retry_error = (
            ({"count": 0, "attempts": []}, None)
            if role == "writer"
            else _role_retry_state(manifest, role)
        )
        summary[role] = {
            "final_attempt": final_attempt,
            "retries_used": (
                retry_state.get("count")
                if isinstance(retry_state, dict) and retry_error is None
                else None
            ),
            "retry_state_valid": retry_error is None,
        }
    return summary


def _first_pass_role_results(
    manifest: dict[str, Any], collection: dict[str, Any]
) -> dict[str, Any]:
    first_collection = collection
    if _candidate_round(manifest) > 1:
        path = _collection_round_receipt_path(manifest, round_number=1)
        try:
            first_collection = _validate_collection_round_receipt(
                _load_json(path),
                workspace_id=str(manifest["workspace_id"]),
                round_number=1,
            )
        except Exception:
            first_collection = {}
    writer = {
        "state": (
            first_collection.get("writer_task", {}).get("state")
            if isinstance(first_collection.get("writer_task"), dict)
            else None
        ),
        "receipt_sha256": first_collection.get("writer_receipt_sha256"),
    }
    result: dict[str, Any] = {"writer": writer}
    for role in ("tests", "review"):
        path = _role_receipt_path(
            manifest, role, attempt=1, candidate_round=1
        )
        receipt = _load_json(path) if path.exists() else None
        if not isinstance(receipt, dict) or not _receipt_integrity(receipt):
            result[role] = {
                "status": "missing",
                "returncode": None,
                "receipt_sha256": None,
            }
            continue
        returncode = receipt.get("returncode")
        item: dict[str, Any] = {
            "status": "passed" if returncode == 0 else "failed",
            "returncode": returncode,
            "receipt_sha256": receipt.get("receipt_sha256"),
        }
        if role == "review":
            item["verdict"] = receipt.get("verdict")
            findings = receipt.get("findings")
            item["finding_count"] = len(findings) if isinstance(findings, list) else None
        result[role] = item
    return result


def _workspace_event_type_counts(
    manifest: dict[str, Any],
) -> tuple[dict[str, int], bool]:
    workspace_id = _required_string(
        manifest.get("workspace_id"), "workspace_id", max_length=80
    )
    path = _event_log_path(workspace_id)
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return {}, False
    if (
        path.is_symlink()
        or not stat.S_ISREG(metadata.st_mode)
        or metadata.st_nlink != 1
        or metadata.st_size > MAX_WORKSPACE_EVENT_BYTES
    ):
        raise AgentWorkspaceError("workspace event log is unsafe or oversized")
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1:
            raise PermissionError("workspace event log descriptor is unsafe")
        raw = os.read(descriptor, MAX_WORKSPACE_EVENT_BYTES + 1)
    finally:
        os.close(descriptor)
    if len(raw) > MAX_WORKSPACE_EVENT_BYTES:
        raise AgentWorkspaceError("workspace event log byte limit reached")
    counts: dict[str, int] = {}
    expected = 1
    for line in raw.splitlines():
        if not line:
            continue
        if expected > MAX_WORKSPACE_EVENTS:
            raise AgentWorkspaceError("workspace event count limit reached")
        try:
            event = json.loads(line)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AgentWorkspaceError("workspace event log contains invalid JSON") from exc
        if not isinstance(event, dict):
            raise AgentWorkspaceError("workspace event log contains a non-object")
        observed_hash = event.get("event_sha256")
        unsigned = {key: value for key, value in event.items() if key != "event_sha256"}
        if (
            event.get("schema_version") != 1
            or event.get("workspace_id") != workspace_id
            or event.get("sequence") != expected
            or not isinstance(observed_hash, str)
            or observed_hash != _sha256_json(unsigned)
        ):
            raise AgentWorkspaceError("workspace event log integrity is invalid")
        event_type = event.get("event_type")
        if isinstance(event_type, str):
            counts[event_type] = counts.get(event_type, 0) + 1
        expected += 1
    return counts, True


def _known_workspace_tool_calls(manifest: dict[str, Any], phase: str) -> dict[str, Any]:
    retries = manifest.get("role_retries")
    retry_count = 0
    if isinstance(retries, dict):
        for value in retries.values():
            if isinstance(value, dict):
                count = value.get("count")
                if isinstance(count, int) and not isinstance(count, bool) and count > 0:
                    retry_count += count
    event_counts, event_bound = _workspace_event_type_counts(manifest)
    calls = {
        "create": event_counts.get("plan_created", 1),
        "collect": event_counts.get("collection_requested", 1),
        "role_retry": event_counts.get("retry_decision", retry_count),
        "writer_handoff": (
            event_counts.get("writer_handoff_start_intent", 0)
            + event_counts.get("candidate_revision_start_intent", 0)
        ),
        "close": (
            event_counts.get("close_requested", 1) if phase == "close" else 0
        ),
    }
    return {
        "known_mutating_calls": calls,
        "known_mutating_call_count": sum(calls.values()),
        "counting_basis": (
            "integrity_valid_workspace_event_log"
            if event_bound
            else "legacy_conservative_minimum"
        ),
        "event_log_integrity_bound": event_bound,
        "role_task_ids": {
            role: task_id
            for role, task_id in manifest.get("tasks", {}).items()
            if role in {"writer", "tests", "review"}
        },
        "read_only_status_attach_observe_calls_tracked": False,
    }


def _route_gate(manifest: dict[str, Any]) -> tuple[dict[str, Any], bool, bool]:
    if _lane_backed(manifest):
        lane_binding = manifest.get("resources", {}).get("lane_binding", {})
        return (
            {
                "schema_version": 1,
                "status": "work_lane_authority",
                "recommendation_id": None,
                "score": None,
                "recommended_route": None,
                "actual_route": "lane_backed_workspace",
                "input_facts": None,
                "external_candidates": [],
                "deviation_reason": None,
                "evidence_complete": True,
                "lane_id": lane_binding.get("lane_id"),
                "lane_receipt_sha256": lane_binding.get("receipt_sha256"),
            },
            True,
            False,
        )
    if "route_evidence" not in manifest:
        return (
            {
                "schema_version": 1,
                "status": "legacy_absent",
                "recommendation_id": None,
                "score": None,
                "recommended_route": None,
                "actual_route": "full_workspace",
                "input_facts": None,
                "external_candidates": [],
                "deviation_reason": None,
                "evidence_complete": False,
            },
            True,
            True,
        )
    route = manifest.get("route_evidence")
    complete = bool(
        isinstance(route, dict)
        and route.get("status") == "verified"
        and route.get("evidence_complete") is True
    )
    return (dict(route) if isinstance(route, dict) else {}, complete, False)


def _publish_workspace_outcome(
    manifest: dict[str, Any],
    phase: str,
) -> dict[str, Any]:
    if phase not in OUTCOME_RECEIPT_PHASES:
        raise AgentWorkspaceError("workspace outcome phase is invalid")
    collection = manifest.get("collection")
    if not isinstance(collection, dict) or collection.get("state") != "complete":
        raise AgentWorkspaceError("workspace outcome requires a complete collection")
    close_receipt = manifest.get("close_receipt") if phase == "close" else None
    if phase == "close" and (
        not isinstance(close_receipt, dict)
        or close_receipt.get("state") != "complete"
        or not _close_integrity_status(manifest, close_receipt)["valid"]
    ):
        raise AgentWorkspaceError("close outcome requires a valid complete close receipt")
    recorded_at = (
        close_receipt.get("closed_at")
        if isinstance(close_receipt, dict)
        else collection.get("collected_at")
    )
    checklist = _external_closeout_checklist(manifest)
    route_evidence, route_complete, legacy_route = _route_gate(manifest)
    first_pass = _first_pass_role_results(manifest, collection)
    elapsed = _elapsed_seconds(manifest.get("created_at"), recorded_at)
    frozen_identity = {
        "expected_base_head": collection.get("expected_base_head"),
        "writer_head": collection.get("writer_head"),
        "diff_sha256": collection.get("diff_sha256"),
        "result_sha256": collection.get("result_sha256"),
        "writer_patch_sha256": (
            collection.get("writer_result", {}).get("sha256")
            if isinstance(collection.get("writer_result"), dict)
            else None
        ),
    }
    missing_fields: list[str] = []
    if not route_complete:
        missing_fields.append("route_evidence")
    if elapsed is None:
        missing_fields.append("elapsed_seconds")
    if not isinstance(recorded_at, str) or not recorded_at:
        missing_fields.append("recorded_at")
    for field, pattern in (
        ("expected_base_head", SHA40_RE),
        ("writer_head", SHA40_RE),
        ("diff_sha256", SHA256_RE),
        ("result_sha256", SHA256_RE),
        ("writer_patch_sha256", SHA256_RE),
    ):
        value = frozen_identity[field]
        if not isinstance(value, str) or pattern.fullmatch(value) is None:
            missing_fields.append(f"frozen_result_identity.{field}")
    for role in ("writer", "tests", "review"):
        receipt_hash = first_pass.get(role, {}).get("receipt_sha256")
        if not isinstance(receipt_hash, str) or SHA256_RE.fullmatch(receipt_hash) is None:
            missing_fields.append(f"first_pass_role_results.{role}.receipt_sha256")
    receipt = {
        "schema_version": 3,
        "kind": "agent_workspace_outcome",
        "workspace_id": manifest["workspace_id"],
        "phase": phase,
        "outcome_identity": _outcome_identity(manifest, phase),
        "recorded_at": recorded_at,
        "binding": manifest.get("binding"),
        "ownership_mode": _workspace_ownership_mode(manifest),
        "lane_binding": (
            manifest.get("resources", {}).get("lane_binding")
            if _lane_backed(manifest)
            else None
        ),
        "route_evidence": route_evidence,
        "route_legacy_compatibility": legacy_route,
        "first_pass_role_results": first_pass,
        "final_role_results": {
            "writer": first_pass["writer"],
            "tests": dict(collection.get("tests", {})) if isinstance(collection.get("tests"), dict) else {},
            "review": dict(collection.get("review", {})) if isinstance(collection.get("review"), dict) else {},
        },
        "role_attempts": _role_attempt_summary(manifest),
        "retry_measurement": _workspace_retry_measurement(manifest),
        "elapsed_seconds": elapsed,
        "tool_calls": _known_workspace_tool_calls(manifest, phase),
        "frozen_result_identity": frozen_identity,
        "integration_or_salvage_outcome": (
            "workspace_closed_lane_resources_preserved_external_truth_pending"
            if phase == "close" and _lane_backed(manifest)
            else "workspace_closed_patch_preserved_external_truth_pending"
            if phase == "close"
            else "collection_complete_external_truth_pending"
        ),
        "closure_outcome": (
            close_receipt.get("closure_outcome")
            if isinstance(close_receipt, dict)
            else None
        ),
        "external_closeout_completion": [
            {
                "item": item.get("item"),
                "status": item.get("status"),
                "source_of_truth": item.get("source_of_truth"),
            }
            for item in checklist
            if isinstance(item, dict)
        ],
        "evidence_complete": not missing_fields,
        "missing_fields": sorted(missing_fields),
        "missing_fields_fail_closed": True,
        "does_not_establish": [
            "pull request integration",
            "Bureau reconciliation",
            "writer checkout cleanup",
            "operator final summary",
            "read-only tool call count",
            "general productivity improvement",
        ],
    }
    receipt["outcome_sha256"] = _sha256_json(receipt)
    path = _outcome_receipt_path(manifest, phase)
    if path.exists():
        existing = _load_json(path)
        if existing != receipt:
            raise AgentWorkspaceError("existing workspace outcome receipt differs from deterministic outcome")
    else:
        _atomic_json(path, receipt)
    references = dict(manifest.get("outcome_receipts", {}))
    current = references.get(phase)
    history = list(current.get("history", [])) if isinstance(current, dict) and isinstance(current.get("history"), list) else []
    reference = {
        "path": str(path),
        "outcome_identity": receipt["outcome_identity"],
        "outcome_sha256": receipt["outcome_sha256"],
    }
    if not any(
        isinstance(item, dict) and item.get("outcome_sha256") == receipt["outcome_sha256"]
        for item in history
    ):
        history.append(reference)
    references[phase] = {**reference, "history": history}
    manifest["outcome_receipts"] = references
    return receipt


WORKSPACE_RISK_LEVEL_BY_TIER = {
    "R0": "low",
    "R1": "medium",
    "R2": "high",
    "R3": "critical",
}


def _workspace_execution_outcome_binding_path(
    manifest: dict[str, Any], workspace_outcome_sha256: str
) -> Path:
    if SHA256_RE.fullmatch(workspace_outcome_sha256) is None:
        raise AgentWorkspaceError("workspace outcome hash is invalid")
    return (
        _workspace_dir(str(manifest["workspace_id"]))
        / f"execution-outcome-binding.close.{workspace_outcome_sha256}.json"
    )


def _workspace_retry_measurement(manifest: dict[str, Any]) -> dict[str, int]:
    unchanged = 0
    changed = 0
    total = 0
    retries = manifest.get("role_retries", {})
    if not isinstance(retries, dict):
        raise AgentWorkspaceError("workspace role retry state is invalid")
    for role in READ_ONLY_ROLES:
        state = retries.get(role)
        if state is None:
            continue
        if not isinstance(state, dict):
            raise AgentWorkspaceError("workspace role retry state is invalid")
        count = state.get("count")
        attempts = state.get("attempts")
        if (
            isinstance(count, bool)
            or not isinstance(count, int)
            or count < 0
            or count > MAX_ROLE_RETRIES
            or not isinstance(attempts, list)
            or len(attempts) != count
        ):
            raise AgentWorkspaceError("workspace role retry state is invalid")
        for attempt in attempts:
            if not isinstance(attempt, dict):
                raise AgentWorkspaceError("workspace role retry attempt is invalid")
            old_hash = attempt.get("old_command_sha256")
            new_hash = attempt.get("new_command_sha256")
            if (
                not isinstance(old_hash, str)
                or SHA256_RE.fullmatch(old_hash) is None
                or not isinstance(new_hash, str)
                or SHA256_RE.fullmatch(new_hash) is None
            ):
                raise AgentWorkspaceError("workspace role retry command identity is invalid")
            total += 1
            if old_hash == new_hash:
                unchanged += 1
            else:
                changed += 1
    return {"total": total, "unchanged": unchanged, "changed": changed}


def _workspace_first_pass_success(outcome: dict[str, Any]) -> bool:
    results = outcome.get("first_pass_role_results")
    if not isinstance(results, dict):
        return False
    writer = results.get("writer")
    tests_result = results.get("tests")
    review = results.get("review")
    return bool(
        isinstance(writer, dict)
        and writer.get("state") == "completed"
        and isinstance(tests_result, dict)
        and tests_result.get("status") == "passed"
        and isinstance(review, dict)
        and review.get("status") == "passed"
        and review.get("verdict") == "PASS"
    )


def _workspace_risk_level(route: dict[str, Any]) -> str:
    tier = route.get("risk_tier")
    if tier is None:
        facts = route.get("input_facts")
        if not isinstance(facts, dict):
            raise AgentWorkspaceError("workspace route risk evidence is unavailable")
        tier = _route_decision(facts).get("risk_tier")
    risk = WORKSPACE_RISK_LEVEL_BY_TIER.get(tier)
    if risk is None:
        raise AgentWorkspaceError("workspace route risk tier is invalid")
    return risk


def _bind_workspace_execution_outcome(
    manifest: dict[str, Any], outcome: dict[str, Any]
) -> dict[str, Any]:
    if outcome.get("phase") != "close":
        raise AgentWorkspaceError("execution outcome binding requires close phase")
    if outcome.get("workspace_id") != manifest.get("workspace_id"):
        raise AgentWorkspaceActionError("workspace outcome belongs to another workspace")
    close_receipt = manifest.get("close_receipt")
    close_integrity = _close_integrity_status(manifest, close_receipt)
    if (
        not isinstance(close_receipt, dict)
        or not _resource_close_contract_satisfied(manifest, close_receipt)
        or close_integrity.get("valid") is not True
    ):
        raise AgentWorkspaceActionError(
            "workspace execution outcome requires a valid complete close receipt"
        )
    workspace_outcome_sha256 = outcome.get("outcome_sha256")
    unsigned_outcome = {
        key: value for key, value in outcome.items() if key != "outcome_sha256"
    }
    if (
        not isinstance(workspace_outcome_sha256, str)
        or SHA256_RE.fullmatch(workspace_outcome_sha256) is None
        or _sha256_json(unsigned_outcome) != workspace_outcome_sha256
    ):
        raise AgentWorkspaceActionError("workspace outcome hash is invalid")
    if _lane_backed(manifest):
        return {
            "schema_version": 1,
            "kind": "agent_workspace_execution_outcome_binding",
            "workspace_id": manifest["workspace_id"],
            "phase": "close",
            "state": "not_applicable_lane_backed",
            "recorded": False,
            "does_not_establish": ["execution governor outcome", "learning"],
        }
    route = outcome.get("route_evidence")
    if not isinstance(route, dict):
        raise AgentWorkspaceError("workspace route evidence is unavailable")
    if outcome.get("route_legacy_compatibility") is True:
        return {
            "schema_version": 1,
            "kind": "agent_workspace_execution_outcome_binding",
            "workspace_id": manifest["workspace_id"],
            "phase": "close",
            "state": "not_applicable_legacy_route",
            "recorded": False,
            "does_not_establish": ["execution governor outcome"],
        }
    if outcome.get("schema_version") != 3:
        return {
            "schema_version": 1,
            "kind": "agent_workspace_execution_outcome_binding",
            "workspace_id": manifest["workspace_id"],
            "phase": "close",
            "state": "not_applicable_legacy_outcome_schema",
            "recorded": False,
            "does_not_establish": ["execution governor outcome"],
        }
    if outcome.get("evidence_complete") is not True:
        missing = outcome.get("missing_fields")
        raise AgentWorkspaceActionError(
            "workspace execution outcome evidence is incomplete: "
            + ", ".join(str(item) for item in missing if isinstance(item, str))
        )
    if route.get("status") != "verified" or route.get("evidence_complete") is not True:
        raise AgentWorkspaceActionError("workspace route evidence is not verified")
    recommendation_id = route.get("recommendation_id")
    recommended_route = route.get("recommended_route")
    actual_route = route.get("actual_route")
    if (
        not isinstance(recommendation_id, str)
        or SHA256_RE.fullmatch(recommendation_id) is None
        or recommended_route not in ROUTE_EXECUTION_MODES
        or actual_route not in ROUTE_EXECUTION_MODES
    ):
        raise AgentWorkspaceActionError("workspace route binding is invalid")
    elapsed_seconds = outcome.get("elapsed_seconds")
    if (
        isinstance(elapsed_seconds, bool)
        or not isinstance(elapsed_seconds, int)
        or elapsed_seconds < 0
        or elapsed_seconds > 86_400
    ):
        raise AgentWorkspaceActionError(
            "workspace elapsed time is outside the execution governor bound"
        )
    tool_calls = outcome.get("tool_calls")
    tool_call_count = (
        tool_calls.get("known_mutating_call_count")
        if isinstance(tool_calls, dict)
        else None
    )
    if (
        not isinstance(tool_calls, dict)
        or tool_calls.get("event_log_integrity_bound") is not True
        or tool_calls.get("counting_basis")
        != "integrity_valid_workspace_event_log"
        or isinstance(tool_call_count, bool)
        or not isinstance(tool_call_count, int)
        or tool_call_count < 1
        or tool_call_count > 1000
    ):
        raise AgentWorkspaceActionError(
            "workspace tool-call evidence is not integrity-bound"
        )
    retry_measurement = outcome.get("retry_measurement")
    if (
        not isinstance(retry_measurement, dict)
        or set(retry_measurement) != {"total", "unchanged", "changed"}
        or any(
            isinstance(retry_measurement.get(key), bool)
            or not isinstance(retry_measurement.get(key), int)
            or retry_measurement.get(key) < 0
            for key in ("total", "unchanged", "changed")
        )
        or retry_measurement["total"]
        != retry_measurement["unchanged"] + retry_measurement["changed"]
        or retry_measurement["total"] > len(READ_ONLY_ROLES) * MAX_ROLE_RETRIES
    ):
        raise AgentWorkspaceActionError(
            "workspace retry measurement is invalid or unbound"
        )
    first_pass_success = _workspace_first_pass_success(outcome)
    mapped = {
        "recommendation_id": recommendation_id,
        "operation_class": "long_running",
        "risk_level": _workspace_risk_level(route),
        "recommended_route": recommended_route,
        "actual_route": actual_route,
        "first_pass_success": first_pass_success,
        "unchanged_retries": retry_measurement["unchanged"],
        "ambiguous_mutation_outcomes": 0,
        "tool_call_count": tool_call_count,
        "elapsed_ms": elapsed_seconds * 1000,
        "evidence_ref": (
            f"artifact:agent-workspace:{manifest['workspace_id']}:"
            f"close:{workspace_outcome_sha256}"
        ),
        "regression_signal": not first_pass_success,
        "friction_event_ids": [],
    }
    binding_material = {
        "schema_version": 1,
        "kind": "agent_workspace_execution_outcome_binding",
        "workspace_id": manifest["workspace_id"],
        "phase": "close",
        "workspace_outcome_sha256": workspace_outcome_sha256,
        "mapped_outcome": mapped,
    }
    binding_id = _sha256_json(binding_material)
    import grabowski_friction as friction

    ledger = friction.record_execution_outcome_once(
        binding_id=binding_id,
        **mapped,
    )
    receipt = {
        **binding_material,
        "binding_id": binding_id,
        "state": "recorded",
        "recorded": True,
        "execution_outcome_id": ledger["outcome_id"],
        "shadow_mode": ledger["shadow_mode"],
        "measurement_basis": {
            "operation_class": "agent workspace is a durable multi-role execution",
            "risk_level": "deterministic route-policy risk tier mapping",
            "first_pass_success": "writer completed and tests/review first attempts passed with review verdict PASS",
            "unchanged_retries": "only retry attempts whose old and new command SHA-256 values are identical",
            "changed_retries_excluded": retry_measurement["changed"],
            "total_role_retries_observed": retry_measurement["total"],
            "ambiguous_mutation_outcomes": "zero only after a valid complete close receipt, frozen Git readback and verified resource release",
            "tool_call_count": tool_calls.get("counting_basis"),
            "read_only_tool_calls_counted": False,
            "elapsed_ms": "exact whole elapsed seconds from workspace creation to close",
        },
        "does_not_establish": [
            "general productivity improvement",
            "read-only tool call count",
            "live routing promotion",
            "merge or deployment success",
        ],
    }
    receipt["receipt_sha256"] = _sha256_json(receipt)
    receipt_path = _workspace_execution_outcome_binding_path(
        manifest, workspace_outcome_sha256
    )
    if receipt_path.exists():
        existing = _load_json(receipt_path)
        if existing != receipt:
            raise AgentWorkspaceActionError(
                "existing workspace execution outcome binding differs"
            )
    else:
        _atomic_json(receipt_path, receipt)
    references = dict(manifest.get("execution_outcome_bindings", {}))
    references["close"] = {
        "path": str(receipt_path),
        "binding_id": binding_id,
        "execution_outcome_id": ledger["outcome_id"],
        "receipt_sha256": receipt["receipt_sha256"],
    }
    manifest["execution_outcome_bindings"] = references
    return receipt


def _ensure_workspace_closed_event(
    manifest: dict[str, Any],
    close_receipt: dict[str, Any],
    execution_outcome_binding: dict[str, Any],
) -> None:
    counts, _integrity_bound = _workspace_event_type_counts(manifest)
    count = counts.get("workspace_closed", 0)
    if count > 1:
        raise AgentWorkspaceActionError(
            "workspace event log contains duplicate close events"
        )
    if count == 0:
        _append_workspace_event(
            manifest,
            "workspace_closed",
            outcome=str(close_receipt["closure_outcome"]),
            evidence={
                "receipt_sha256": close_receipt["receipt_sha256"],
                "resources_released": close_receipt["resources_released"],
                "execution_outcome_binding_state": execution_outcome_binding.get(
                    "state"
                ),
                "execution_outcome_binding_id": execution_outcome_binding.get(
                    "binding_id"
                ),
            },
        )
        return
    workspace_id = _required_string(
        manifest.get("workspace_id"), "workspace_id", max_length=80
    )
    observed_sequence = _event_log_sequence(
        _event_log_path(workspace_id), workspace_id
    )
    manifest_sequence = manifest.get("event_sequence", 0)
    if (
        isinstance(manifest_sequence, bool)
        or not isinstance(manifest_sequence, int)
        or manifest_sequence < 0
        or manifest_sequence > observed_sequence
    ):
        raise AgentWorkspaceActionError(
            "workspace manifest event sequence is invalid during close readback"
        )
    manifest["event_sequence"] = observed_sequence


def _status_data(manifest: dict[str, Any], runner: CommandRunner = _run) -> dict[str, Any]:
    snapshot: dict[str, Any]
    try:
        snapshot = _git_snapshot(manifest, runner)
    except Exception as exc:
        snapshot = {"error": _error_summary(exc), "dirty": None}
    attempt_refs = []
    try:
        attempt_refs = _writer_attempt_refs(manifest)
        writer_attempt = _effective_writer_attempt(manifest)
        writer_attempts = _writer_attempts(manifest)
        writer_final_attempt = _writer_final_attempt(manifest)
        writer_attempt_error = None
        writer_task_id = str(writer_attempt["task_id"])
    except Exception as exc:
        writer_attempt = None
        writer_attempts = []
        writer_final_attempt = None
        writer_attempt_error = _error_summary(exc)
        writer_task_id = manifest.get("tasks", {}).get("writer")
    task_state = {
        "writer": _task_public(writer_task_id, read_only=True),
        "tests": _task_public(manifest.get("tasks", {}).get("tests"), read_only=True),
        "review": _task_public(manifest.get("tasks", {}).get("review"), read_only=True),
    }
    try:
        tmux_live = _tmux_has_session(str(manifest["session_name"]))
    except Exception as exc:
        tmux_live = False
        tmux_error = _error_summary(exc)
    else:
        tmux_error = None
    collection = manifest.get("collection")
    findings: list[dict[str, Any]] = []
    if isinstance(collection, dict):
        review = collection.get("review")
        if isinstance(review, dict) and isinstance(review.get("findings"), list):
            findings = [item for item in review["findings"] if isinstance(item, dict)]
    all_terminal = all(task_state[role]["terminal"] for role in ("writer", "tests", "review"))
    all_completed = all(task_state[role]["state"] == "completed" for role in ("writer", "tests", "review"))
    task_start_intents = manifest.get("task_start_intents", {})
    start_intents_clear = isinstance(task_start_intents, dict) and not task_start_intents
    collection_integrity = _collection_integrity_status(manifest, collection)
    collection_complete = bool(
        isinstance(collection, dict)
        and collection.get("state") == "complete"
        and collection_integrity["valid"]
    )
    snapshot_matches = (
        collection_complete
        and isinstance(snapshot.get("writer_head"), str)
        and collection.get("writer_head") == snapshot.get("writer_head")
        and collection.get("diff_sha256") == snapshot.get("diff_sha256")
    )
    lane_binding_status = _lane_binding_status(manifest, runner)
    creation_ready = bool(
        manifest.get("creation_state") == "ready"
        and lane_binding_status.get("valid") is True
    )
    route_evidence, route_gate_passed, legacy_route = _route_gate(manifest)
    incomplete_roles = _collection_incomplete_roles(collection) if collection_complete else []
    closeable = bool(
        creation_ready
        and route_gate_passed
        and all_terminal
        and collection_complete
        and not incomplete_roles
        and snapshot_matches
        and start_intents_clear
    )
    collected_result = collection.get("writer_result", {}) if isinstance(collection, dict) else {}
    result_valid = bool(
        collected_result.get("type") == "patch"
        and snapshot.get("dirty") is True
        and snapshot.get("writer_head") == snapshot.get("expected_base_head")
        and _verify_patch_artifact(
            collected_result,
            expected_path=_writer_patch_path(manifest),
        )
    )
    success_ready = bool(
        closeable
        and not incomplete_roles
        and all_completed
        and result_valid
        and not snapshot.get("base_drift")
        and snapshot.get("writer_branch_matches") is True
        and snapshot.get("scope_passed") is True
        and not findings
        and collection.get("tests", {}).get("status") == "passed"
        and collection.get("review", {}).get("status") == "passed"
        and collection.get("review", {}).get("verdict") == "PASS"
    )
    close_integrity = _close_integrity_status(manifest, manifest.get("close_receipt"))
    failed_roles = _collection_failed_roles(collection)
    writer_terminal_failure = bool(
        task_state["writer"]["terminal"]
        and task_state["writer"]["state"] in WRITER_HANDOFF_TERMINAL_STATES
        and not collection_complete
    )
    try:
        writer_handoff = _writer_handoff_eligibility(
            manifest, task_state["writer"], snapshot, read_only=True
        )
    except Exception as exc:
        writer_handoff = {"eligible": False, "reasons": ["writer_attempt_history_invalid"], "error": _error_summary(exc), "max": MAX_WRITER_HANDOFFS, "used": None}
    candidate_revision = _candidate_revision_status(manifest, read_only=True)
    if writer_terminal_failure and "writer" not in failed_roles:
        failed_roles = ["writer", *failed_roles]
    role_retry = _status_role_retry(manifest, read_only=True)
    closure_outcome = _prospective_closure_outcome(manifest, collection)
    recommended_next_action = _recommended_next_action(
        creation_ready=creation_ready,
        closed=close_integrity["valid"],
        route_gate_passed=route_gate_passed,
        closeable=closeable,
        success_ready=success_ready,
        role_retry=role_retry,
        failed_roles=failed_roles,
        incomplete_roles=incomplete_roles,
        writer_terminal_failure=writer_terminal_failure,
    )
    if isinstance(task_start_intents, dict) and "writer_handoff" in task_start_intents:
        recommended_next_action = "repeat_identical_writer_handoff_to_reconcile_start"
    elif candidate_revision.get("eligible"):
        recommended_next_action = "writer_handoff_for_candidate_revision"
    elif writer_handoff.get("eligible"):
        recommended_next_action = "writer_handoff"
    elif "writer_outcome_reconcile_required" in writer_handoff.get("reasons", []):
        recommended_next_action = "reconcile_writer_outcome"
    return {
        "workspace_id": manifest["workspace_id"],
        "creation_state": manifest.get("creation_state"),
        "creation_ready": creation_ready,
        "binding": manifest["binding"],
        "ownership_mode": _workspace_ownership_mode(manifest),
        "lane_binding_status": lane_binding_status,
        "route_evidence": route_evidence,
        "route_evidence_complete": route_gate_passed,
        "route_legacy_compatibility": legacy_route,
        "repository": manifest["repository"],
        "expected_base_head": manifest["expected_base_head"],
        "writer": snapshot,
        "roles": manifest["roles"],
        "tasks": task_state,
        "original_writer_task": _task_public(manifest.get("tasks", {}).get("writer"), read_only=True),
        "writer_attempts": attempt_refs,
        "writer_final_attempt": writer_final_attempt,
        "writer_attempt_error": writer_attempt_error,
        "writer_handoff": writer_handoff,
        "candidate_revision": candidate_revision,
        "candidate_round": _candidate_round(manifest),
        "revision_history": manifest.get("revision_history", []),
        "task_start_intents": task_start_intents,
        "role_start_reconcile_required": not start_intents_clear,
        "tmux": {
            "session_name": manifest["session_name"],
            "live": tmux_live,
            "pane_ids": manifest.get("pane_ids", {}),
            "establishes_success": False,
            "error": tmux_error,
        },
        "collection": collection,
        "collection_integrity": collection_integrity,
        "unresolved_findings": findings,
        "failed_roles": failed_roles,
        "writer_terminal_failure": writer_terminal_failure,
        "incomplete_roles": incomplete_roles,
        "role_retry": role_retry,
        "closeable": closeable,
        "success_ready": success_ready,
        "closure_outcome": closure_outcome,
        "recommended_next_action": recommended_next_action,
        "close_integrity": close_integrity,
        "closed": close_integrity["valid"],
        "outcome_receipts": manifest.get("outcome_receipts", {}),
        "external_closeout_checklist": _external_closeout_checklist(manifest),
    }


def _bound_task_host(manifest: dict[str, Any]) -> str:
    resources_value = manifest.get("resources")
    if not isinstance(resources_value, dict) or resources_value.get("task_host") != AGENT_WORKSPACE_TASK_HOST:
        raise AgentWorkspaceError("workspace task host binding is invalid")
    return AGENT_WORKSPACE_TASK_HOST


def _validate_started_task(
    public: Any,
    *,
    role: str,
    expected_host: str,
    expected_argv: list[str],
    expected_cwd: str,
) -> dict[str, Any]:
    if not isinstance(public, dict) or not isinstance(public.get("task_id"), str):
        raise AgentWorkspaceActionError(f"{role} task did not return a task id")
    errors: list[str] = []
    if public.get("host") != expected_host:
        errors.append("host_mismatch")
    if public.get("argv_sha256") != _task_argv_sha256(expected_argv):
        errors.append("argv_sha256_mismatch")
    if public.get("cwd") != expected_cwd:
        errors.append("cwd_mismatch")
    if public.get("attempt") != 1:
        errors.append("attempt_mismatch")
    if public.get("resume_policy") != "never":
        errors.append("resume_policy_mismatch")
    if errors:
        raise AgentWorkspaceActionError(
            f"{role} task binding mismatch: {', '.join(errors)}"
        )
    return public


def _start_role_task(manifest: dict[str, Any], role: str, snapshot: dict[str, Any]) -> dict[str, Any]:
    if role not in READ_ONLY_ROLES:
        raise AgentWorkspaceError("only read-only roles may be started from collect")
    host = _bound_task_host(manifest)
    argv = _role_task_argv(
        manifest,
        role,
        str(snapshot["writer_head"]),
        str(snapshot["diff_sha256"]),
        bool(snapshot["dirty"]),
        output_path=_role_receipt_path(
            manifest, role, attempt=_role_final_attempt(manifest, role)
        ),
    )
    cwd = str(manifest["writer_worktree"])
    task = tasks.grabowski_task_start(
        host=host,
        argv=argv,
        cwd=cwd,
        runtime_seconds=int(manifest["resources"]["runtime_seconds"]),
        resume_policy="never",
        cpu_weight=100,
        io_weight=100,
        memory_max_bytes=manifest["resources"]["memory_max_bytes"],
        resource_keys=None,
        chronik_outbox=True,
    )
    public = task.get("task") if isinstance(task, dict) else None
    return _validate_started_task(
        public,
        role=role,
        expected_host=host,
        expected_argv=argv,
        expected_cwd=cwd,
    )

def _writer_checkout_lifecycle_purpose(manifest: dict[str, Any]) -> str:
    binding = manifest.get("binding")
    if not isinstance(binding, dict):
        raise AgentWorkspaceError("workspace checkout lifecycle requires a binding")
    kind = _required_string(binding.get("kind"), "binding.kind", max_length=32)
    identifier = _required_string(binding.get("id"), "binding.id", max_length=256)
    return f"agent workspace {manifest['workspace_id']} for {kind}:{identifier}"


def _writer_checkout_lifecycle_contract(manifest: dict[str, Any]) -> dict[str, Any]:
    binding = manifest.get("binding")
    if not isinstance(binding, dict):
        raise AgentWorkspaceError("workspace checkout lifecycle requires a binding")
    runtime_seconds = int(manifest["resources"]["runtime_seconds"] or 0)
    return {
        "owner_id": str(manifest["resources"]["owner_id"]),
        "purpose": _writer_checkout_lifecycle_purpose(manifest),
        "source_kind": str(binding["kind"]),
        "source_id": str(binding["id"]),
        "artifact_class": "agent_workspace_writer",
        "retention_until_unix": _now()
        + max(WORKSPACE_CLEANUP_RETENTION_SECONDS, runtime_seconds + 900),
    }


def _reserve_writer_checkout_lifecycle(manifest: dict[str, Any]) -> dict[str, Any]:
    repo = Path(str(manifest["repository"]))
    checkout = Path(str(manifest["writer_worktree"]))
    top_level = checkouts._git_top_level(repo)
    common_dir = checkouts._git_common_dir(repo)
    contract = _writer_checkout_lifecycle_contract(manifest)
    reservation = checkouts._reserve_checkout_lifecycle(
        repo_common_dir=common_dir,
        repo_path=top_level,
        checkout_path=checkout,
        owner_id=contract["owner_id"],
        purpose=contract["purpose"],
        source_kind=contract["source_kind"],
        source_id=contract["source_id"],
        artifact_class=contract["artifact_class"],
        retention_until_unix=contract["retention_until_unix"],
        expected_head=str(manifest["expected_base_head"]),
        expected_branch=str(manifest["writer_branch"]),
    )
    manifest["checkout_lifecycle_reservation"] = reservation
    return reservation


def _bind_writer_checkout_lifecycle(manifest: dict[str, Any]) -> dict[str, Any]:
    repo = Path(str(manifest["repository"]))
    checkout = Path(str(manifest["writer_worktree"]))
    top_level, common_dir, record = checkouts._worktree_for_path(repo, checkout)
    checkouts._require_linked(record)
    checkouts._require_expected(
        record,
        str(manifest["expected_base_head"]),
        str(manifest["writer_branch"]),
    )
    contract = _writer_checkout_lifecycle_contract(manifest)
    owner_id = checkouts._owner(str(contract["owner_id"]))
    retention_until_unix = int(contract["retention_until_unix"])
    purpose = str(contract["purpose"])
    lifecycle_binding = _reserve_writer_checkout_lifecycle(manifest)
    retention = checkouts._upsert_retention(
        checkout_key=str(record["checkout_key"]),
        repo_common_dir=common_dir,
        repo_path=top_level,
        checkout_path=checkout,
        owner_id=owner_id,
        purpose=purpose,
        retention_until_unix=retention_until_unix,
        expected_head=str(manifest["expected_base_head"]),
        expected_branch=str(manifest["writer_branch"]),
    )
    binding = manifest["binding"]
    return {
        "schema_version": 1,
        "state": "retained",
        "checkout_key": retention["checkout_key"],
        "checkout_path": retention["checkout_path"],
        "repo_common_dir": retention["repo_common_dir"],
        "owner_id": retention["owner_id"],
        "source": lifecycle_binding["source"],
        "artifact_class": lifecycle_binding["artifact_class"],
        "phase": lifecycle_binding["phase"],
        "limit": lifecycle_binding["limit"],
        "task": {
            "binding_kind": binding["kind"],
            "binding_id": binding["id"],
            "writer_task_id": None,
        },
        "purpose": retention["purpose"],
        "created_at_unix": retention["created_at_unix"],
        "updated_at_unix": retention["updated_at_unix"],
        "expires_at_unix": retention["retention_until_unix"],
        "expected_head": retention["expected_head"],
        "expected_branch": retention["expected_branch"],
        "automatic_cleanup_authorized": False,
    }


def _release_failed_workspace_checkout_lifecycle(manifest: dict[str, Any]) -> bool:
    checkout = Path(str(manifest.get("writer_worktree") or ""))
    if os.path.lexists(checkout):
        return False
    reservation = manifest.get("checkout_lifecycle_reservation")
    binding_released = True
    if isinstance(reservation, dict):
        binding_released = checkouts._release_checkout_lifecycle_exact(reservation)
    lifecycle = manifest.get("checkout_lifecycle")
    if not isinstance(lifecycle, dict):
        return binding_released
    checkout_key = lifecycle.get("checkout_key")
    owner_id = lifecycle.get("owner_id")
    if not isinstance(checkout_key, str) or not isinstance(owner_id, str):
        return False
    created_at_unix = lifecycle.get("created_at_unix")
    updated_at_unix = lifecycle.get("updated_at_unix")
    expected_head = lifecycle.get("expected_head")
    expected_branch = lifecycle.get("expected_branch")
    if not all(
        isinstance(value, int) and not isinstance(value, bool)
        for value in (created_at_unix, updated_at_unix)
    ):
        return False
    with closing(checkouts._database()) as connection, connection:
        row = connection.execute(
            """
            SELECT owner_id, created_at_unix, updated_at_unix,
                   expected_head, expected_branch
            FROM retention WHERE checkout_key=?
            """,
            (checkout_key,),
        ).fetchone()
        if row is None:
            return True
        expected_identity = (
            owner_id,
            created_at_unix,
            updated_at_unix,
            expected_head,
            expected_branch,
        )
        observed_identity = (
            row["owner_id"],
            row["created_at_unix"],
            row["updated_at_unix"],
            row["expected_head"],
            row["expected_branch"],
        )
        if observed_identity != expected_identity:
            return False
        deleted = connection.execute(
            """
            DELETE FROM retention
            WHERE checkout_key=? AND owner_id=?
              AND created_at_unix=? AND updated_at_unix=?
              AND expected_head IS ? AND expected_branch IS ?
            """,
            (
                checkout_key,
                owner_id,
                created_at_unix,
                updated_at_unix,
                expected_head,
                expected_branch,
            ),
        )
        connection.commit()
    return binding_released and deleted.rowcount == 1


def _terminal_writer_checkout_decision(
    manifest: dict[str, Any], snapshot: dict[str, Any]
) -> dict[str, Any]:
    lifecycle = manifest.get("checkout_lifecycle")
    if not isinstance(lifecycle, dict):
        return {
            "schema_version": 1,
            "state": "unregistered",
            "selected_action": "register_or_retain",
            "reason": "workspace predates checkout lifecycle binding",
            "checkout_path": manifest["writer_worktree"],
            "automatic_cleanup_authorized": False,
            "does_not_establish": [
                "permission_to_delete_checkout",
                "pull_request_integration_truth",
                "bureau_task_completion",
            ],
        }
    dirty = bool(snapshot.get("dirty"))
    observed_head = str(snapshot.get("writer_head") or "")
    completed_binding = checkouts._mark_checkout_completed_retained(
        checkout_key=str(lifecycle["checkout_key"]),
        owner_id=str(lifecycle["owner_id"]),
        expected_head=observed_head,
        expected_branch=str(lifecycle["expected_branch"]),
    )
    return {
        "schema_version": 1,
        "state": "terminal_decision_recorded",
        "selected_action": "retain",
        "reason": (
            "writer checkout is dirty and requires owner review"
            if dirty
            else "GitHub integration and Bureau completion remain external truth"
        ),
        "checkout_key": lifecycle.get("checkout_key"),
        "checkout_path": lifecycle.get("checkout_path"),
        "owner_id": lifecycle.get("owner_id"),
        "source": completed_binding.get("source"),
        "artifact_class": completed_binding.get("artifact_class"),
        "lifecycle_phase": completed_binding.get("phase"),
        "limit": completed_binding.get("limit"),
        "task": lifecycle.get("task"),
        "purpose": lifecycle.get("purpose"),
        "created_at_unix": lifecycle.get("created_at_unix"),
        "expires_at_unix": lifecycle.get("expires_at_unix"),
        "expected_head": lifecycle.get("expected_head"),
        "expected_branch": lifecycle.get("expected_branch"),
        "observed_head": snapshot.get("writer_head"),
        "observed_dirty": dirty,
        "next_action": "archive_after_external_truth_reconciliation",
        "automatic_cleanup_authorized": False,
        "does_not_establish": [
            "permission_to_delete_checkout",
            "pull_request_integration_truth",
            "bureau_task_completion",
        ],
    }


def _lane_owned_checkout_decision(
    manifest: dict[str, Any], snapshot: dict[str, Any]
) -> dict[str, Any]:
    lane_status = _require_live_lane_binding(manifest, _run)
    lifecycle = manifest.get("checkout_lifecycle")
    if not isinstance(lifecycle, dict):
        raise AgentWorkspaceError("lane-backed workspace checkout lifecycle is missing")
    return {
        "schema_version": 1,
        "state": "lane_ownership_preserved",
        "selected_action": "preserve_lane_owned",
        "reason": "workspace close cannot alter the Work Lane checkout lifecycle",
        "checkout_key": lifecycle.get("checkout_key"),
        "checkout_path": lifecycle.get("checkout_path"),
        "owner_id": lifecycle.get("owner_id"),
        "lane_id": lane_status.get("lane_id"),
        "lane_receipt_sha256": lane_status.get("receipt_sha256"),
        "source": lifecycle.get("source"),
        "artifact_class": lifecycle.get("artifact_class"),
        "lifecycle_phase": "active",
        "task": lifecycle.get("task"),
        "purpose": lifecycle.get("purpose"),
        "created_at_unix": lifecycle.get("created_at_unix"),
        "expires_at_unix": lifecycle.get("expires_at_unix"),
        "expected_head": lifecycle.get("expected_head"),
        "expected_branch": lifecycle.get("expected_branch"),
        "observed_head": snapshot.get("writer_head"),
        "observed_dirty": snapshot.get("dirty"),
        "ownership_satisfied": True,
        "next_action": "continue_lifecycle_only_through_work_lane_closeout",
        "automatic_cleanup_authorized": False,
        "does_not_establish": [
            "permission_to_release_lane_resources",
            "permission_to_delete_checkout",
            "pull_request_integration_truth",
            "bureau_task_completion",
        ],
    }


def _terminal_lane_owned_checkout_decision(
    manifest: dict[str, Any],
    checkout: dict[str, Any],
    terminal_lane: dict[str, Any],
) -> dict[str, Any]:
    """Preserve Work Lane checkout ownership after a bound terminal closeout."""
    if terminal_lane.get("valid") is not True:
        raise AgentWorkspaceError("terminal Work Lane reconciliation evidence is invalid")
    lifecycle = manifest.get("checkout_lifecycle")
    resources_value = manifest.get("resources")
    if not isinstance(lifecycle, dict):
        raise AgentWorkspaceError("lane-backed workspace checkout lifecycle is missing")
    if (
        not isinstance(resources_value, dict)
        or lifecycle.get("owner_id") != resources_value.get("owner_id")
    ):
        raise AgentWorkspaceError(
            "lane-backed workspace checkout lifecycle owner mismatches resources"
        )
    return {
        "schema_version": 1,
        "state": "lane_terminal_ownership_preserved",
        "selected_action": "preserve_lane_owned",
        "reason": (
            "workspace stale reconciliation cannot retroactively own or release "
            "resources settled by the terminal Work Lane"
        ),
        "checkout_key": lifecycle.get("checkout_key"),
        "checkout_path": lifecycle.get("checkout_path"),
        "owner_id": lifecycle.get("owner_id"),
        "lane_id": terminal_lane.get("lane_id"),
        "lane_receipt_sha256": terminal_lane.get("terminal_receipt_sha256"),
        "lane_preimage_receipt_sha256": terminal_lane.get("expected_receipt_sha256"),
        "lane_closeout_assessment_sha256": terminal_lane.get("assessment_sha256"),
        "lane_closeout_state": terminal_lane.get("closeout_state"),
        "source": lifecycle.get("source"),
        "artifact_class": lifecycle.get("artifact_class"),
        "lifecycle_phase": "terminal",
        "task": lifecycle.get("task"),
        "purpose": lifecycle.get("purpose"),
        "created_at_unix": lifecycle.get("created_at_unix"),
        "expires_at_unix": lifecycle.get("expires_at_unix"),
        "expected_head": lifecycle.get("expected_head"),
        "expected_branch": lifecycle.get("expected_branch"),
        "observed_head": checkout.get("head"),
        "observed_dirty": (
            None if not checkout.get("exists") else not bool(checkout.get("clean"))
        ),
        "ownership_satisfied": True,
        "next_action": "continue_cleanup_only_from_terminal_work_lane_truth",
        "automatic_cleanup_authorized": False,
        "does_not_establish": [
            "permission_to_release_lane_resources",
            "permission_to_delete_checkout",
            "pull_request_integration_truth",
            "bureau_task_completion",
        ],
    }


def _resource_close_contract_satisfied(
    manifest: dict[str, Any], close_receipt: Any
) -> bool:
    if not isinstance(close_receipt, dict) or close_receipt.get("state") != "complete":
        return False
    remaining = close_receipt.get("remaining_resource_keys")
    if _lane_backed(manifest):
        resources_value = manifest.get("resources")
        expected = (
            sorted(resources_value.get("lease_keys", []))
            if isinstance(resources_value, dict)
            and isinstance(resources_value.get("lease_keys"), list)
            else None
        )
        decision = close_receipt.get("checkout_lifecycle_decision")
        return bool(
            expected is not None
            and close_receipt.get("resources_released") is False
            and close_receipt.get("lane_resources_preserved") is True
            and close_receipt.get("workspace_resources_owned") is False
            and close_receipt.get("released_resource_keys") == []
            and remaining == expected
            and isinstance(decision, dict)
            and decision.get("selected_action") == "preserve_lane_owned"
            and decision.get("ownership_satisfied") is True
            and decision.get("owner_id") == resources_value.get("owner_id")
        )
    return bool(
        close_receipt.get("resources_released") is True
        and remaining == []
    )


def _validate_new_workspace_collisions(plan: dict[str, Any], runner: CommandRunner) -> None:
    worktree = Path(str(plan["writer_worktree"]))
    if worktree.exists():
        raise AgentWorkspaceError("writer_worktree already exists")
    if _remote_branch_collision(
        Path(str(plan["repository"])),
        str(plan["writer_branch"]),
        runner,
    ):
        raise AgentWorkspaceError("writer_branch already exists locally or remotely")


def _plan_from_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    return {field: manifest.get(field) for field in PLAN_FIELDS}


def _optional_state(path: Path) -> dict[str, Any] | None:
    try:
        path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise AgentWorkspaceError(f"workspace state is not observable: {path}: {exc}") from exc
    return _load_json(path)


def _create_completion_errors(manifest: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if manifest.get("creation_state") != "ready":
        errors.append("creation_state_not_ready")
    tasks_value = manifest.get("tasks")
    writer_task_id = tasks_value.get("writer") if isinstance(tasks_value, dict) else None
    if not isinstance(writer_task_id, str) or not writer_task_id:
        errors.append("writer_task_not_bound")
    pane_ids = manifest.get("pane_ids")
    if not isinstance(pane_ids, dict) or set(pane_ids) != set(ALL_ROLES):
        errors.append("pane_inventory_incomplete")
    else:
        values = list(pane_ids.values())
        if any(not isinstance(value, str) or PANE_ID_RE.fullmatch(value) is None for value in values):
            errors.append("pane_inventory_invalid")
        elif len(set(values)) != len(values):
            errors.append("pane_inventory_not_unique")
    intents = manifest.get("task_start_intents", {})
    if not isinstance(intents, dict):
        errors.append("task_start_intents_invalid")
    elif intents:
        errors.append("role_start_outcome_unknown")
    if manifest.get("close_receipt") is not None:
        errors.append("workspace_already_closed")
    return errors


def _failure_summary(failure: dict[str, Any]) -> dict[str, Any]:
    return {
        "failed_at": failure.get("failed_at"),
        "writer_task_id": failure.get("writer_task_id"),
        "writer_start_attempted": failure.get("writer_start_attempted"),
        "writer_task_argv_sha256": failure.get("writer_task_argv_sha256"),
        "writer_cancel_confirmed": failure.get("writer_cancel_confirmed"),
        "worktree_create_attempted": failure.get("worktree_create_attempted"),
        "worktree_created": failure.get("worktree_created"),
        "worktree_cleanup_confirmed": failure.get("worktree_cleanup_confirmed"),
        "lease_retained": failure.get("lease_retained"),
        "worktree_preserved": failure.get("worktree_preserved"),
    }


def _validate_failure_identity(
    failure: dict[str, Any],
    *,
    workspace_id: str,
    plan_sha256: str,
) -> None:
    if (
        failure.get("schema_version") != SCHEMA_VERSION
        or failure.get("workspace_id") != workspace_id
        or failure.get("plan_sha256") != plan_sha256
    ):
        raise AgentWorkspaceError("workspace failure receipt belongs to a different plan or identity")


def _existing_workspace_response(
    *,
    directory: Path,
    plan: dict[str, Any],
    plan_sha256: str,
) -> dict[str, Any]:
    try:
        directory_metadata = directory.lstat()
    except OSError as exc:
        raise PermissionError(f"workspace directory is not safely observable: {exc}") from exc
    if (
        not stat.S_ISDIR(directory_metadata.st_mode)
        or directory_metadata.st_uid != os.getuid()
        or stat.S_IMODE(directory_metadata.st_mode) & 0o077
    ):
        raise PermissionError("workspace directory must be one private owner-controlled directory")
    workspace_id = str(plan["workspace_id"])
    failure = _optional_state(directory / "create-failure.json")
    if failure is not None:
        _validate_failure_identity(
            failure,
            workspace_id=workspace_id,
            plan_sha256=plan_sha256,
        )
    manifest = _optional_state(directory / "manifest.json")
    if manifest is None:
        if failure is not None:
            return {
                "workspace_id": workspace_id,
                "state": "creation_failed",
                "failure_receipt_present": True,
                "failure": _failure_summary(failure),
                "idempotent": False,
                "retry_requires_recovery": True,
                "receipt_status": "blocked",
            }
        return {
            "workspace_id": workspace_id,
            "state": "creation_in_progress",
            "failure_receipt_present": False,
            "idempotent": False,
            "receipt_status": "blocked",
        }
    if manifest.get("schema_version") != SCHEMA_VERSION or manifest.get("workspace_id") != workspace_id:
        raise AgentWorkspaceError("workspace manifest identity mismatch")
    stored_plan_sha256 = _sha256_json(_plan_from_manifest(manifest))
    if manifest.get("plan_sha256") != stored_plan_sha256:
        raise AgentWorkspaceError("workspace manifest plan digest mismatch")
    if stored_plan_sha256 != plan_sha256:
        raise AgentWorkspaceError("workspace id already exists with a different plan")
    if failure is not None:
        return {
            "workspace_id": workspace_id,
            "workspace": manifest,
            "state": "creation_failed",
            "failure_receipt_present": True,
            "failure": _failure_summary(failure),
            "idempotent": False,
            "retry_requires_recovery": True,
            "receipt_status": "blocked",
        }
    completion_errors = _create_completion_errors(manifest)
    if completion_errors:
        return {
            "workspace_id": workspace_id,
            "workspace": manifest,
            "state": "creation_incomplete",
            "completion_errors": completion_errors,
            "failure_receipt_present": False,
            "idempotent": False,
            "retry_requires_recovery": True,
            "receipt_status": "blocked",
        }
    owner_id = str(plan["resources"]["owner_id"])
    expected_lease_keys = set(plan["resources"]["lease_keys"])
    expected_pane_ids = set(manifest["pane_ids"].values())
    expected_writer_task_id = str(manifest["tasks"]["writer"])
    try:
        # Workspace create/reuse is MUTATING. Preserve WAL-aware readers,
        # but admit resource writes before the lane lock or SQLite access.
        if _lane_backed(manifest):
            operator._require_operator_mutation("resource_lease")
        lane_status = _lane_binding_status(manifest, _run, read_only=False)
        live_leases = resources.list_resources(
            owner_id=owner_id, include_expired=False, limit=MAX_PATHS + 8,
            read_only=False,
        )
        observed_lease_keys = {str(item.get("resource_key")) for item in live_leases}
        tmux_live = _tmux_has_session(str(plan["session_name"]))
        observed_pane_ids = _tmux_pane_ids(str(plan["session_name"])) if tmux_live else set()
        writer_task = _task_public(expected_writer_task_id)
        writer_identity = _writer_create_identity(manifest, _run)
    except Exception as exc:
        return {
            "workspace_id": workspace_id,
            "workspace": manifest,
            "state": "creation_runtime_unobservable",
            "error": _error_summary(exc),
            "idempotent": False,
            "receipt_status": "blocked",
        }
    runtime_errors: list[str] = []
    if lane_status.get("valid") is not True:
        runtime_errors.append("work_lane_binding_invalid")
    if not expected_lease_keys.issubset(observed_lease_keys):
        runtime_errors.append("workspace_lease_missing")
    if not tmux_live:
        runtime_errors.append("tmux_session_missing")
    elif observed_pane_ids != expected_pane_ids:
        runtime_errors.append("tmux_pane_inventory_mismatch")
    if writer_task.get("state") in {"not_started", "observation_error"}:
        runtime_errors.append("writer_task_unobservable")
    if writer_task.get("task_id") != expected_writer_task_id:
        runtime_errors.append("writer_task_id_mismatch")
    if writer_task.get("host") != AGENT_WORKSPACE_TASK_HOST:
        runtime_errors.append("writer_task_host_mismatch")
    try:
        expected_argv = _observed_writer_argv_sha256(
            manifest, expected_writer_task_id, _writer_task_argv(manifest),
            expected_digest=writer_task.get("argv_sha256"),
        )
    except AgentWorkspaceError:
        expected_argv = None
    if not expected_argv or writer_task.get("argv_sha256") != expected_argv:
        runtime_errors.append("writer_task_argv_mismatch")
    if writer_task.get("cwd") != manifest["writer_worktree"]:
        runtime_errors.append("writer_task_cwd_mismatch")
    if writer_identity.get("writer_branch_matches") is not True:
        runtime_errors.append("writer_branch_mismatch")
    if writer_identity.get("writer_head") != manifest["expected_base_head"]:
        runtime_errors.append("writer_head_mismatch")
    if runtime_errors:
        return {
            "workspace_id": workspace_id,
            "workspace": manifest,
            "state": "creation_runtime_incomplete",
            "runtime_errors": runtime_errors,
            "writer_task": writer_task,
            "writer_identity": writer_identity,
            "live_lease_keys": sorted(observed_lease_keys),
            "lane_binding_status": lane_status,
            "tmux_live": tmux_live,
            "observed_pane_ids": sorted(observed_pane_ids),
            "idempotent": False,
            "retry_requires_recovery": True,
            "receipt_status": "blocked",
        }
    return {
        "workspace": manifest,
        "writer_task": writer_task,
        "writer_identity": writer_identity,
        "live_lease_keys": sorted(observed_lease_keys),
        "lane_binding_status": lane_status,
        "tmux_live": True,
        "observed_pane_ids": sorted(observed_pane_ids),
        "idempotent": True,
    }


def _capture_routing_shadow_prospective_best_effort(
    manifest: dict[str, Any],
) -> dict[str, Any]:
    """Freeze proposal-only route eligibility without adding a workspace failure path."""
    try:
        import grabowski_operator_routing_shadow_capture as shadow_capture

        configured_origin = os.environ.get("GRABOWSKI_ROUTING_SHADOW_CASE_ORIGIN")
        if configured_origin is None or not configured_origin.strip():
            case_origin = "production"
        else:
            requested_origin = configured_origin.strip().lower()
            case_origin = (
                requested_origin
                if requested_origin in {"test", "synthetic", "quarantined"}
                else "quarantined"
            )
        result = shadow_capture.capture_workspace_eligibility_best_effort(
            manifest,
            case_origin=case_origin,
            prestart_attestation=shadow_capture._WORKSPACE_PRESTART_ATTESTATION,
        )
    except Exception:
        result = {
            "schema_version": 1,
            "status": "error",
            "reason_code": "hook_import_or_capture_error",
            "prospective_eligibility_id": None,
            "attempt_id": None,
            "no_effect": {
                "proposal_only": True,
                "routing": False,
                "policy": False,
                "queue": False,
                "merge": False,
                "runtime": False,
            },
        }
    try:
        base._append_audit(
            {
                "timestamp_unix": _now(),
                "operation": "operator-routing-shadow-prospective-freeze",
                "workspace_id": manifest.get("workspace_id"),
                "plan_sha256": manifest.get("plan_sha256"),
                "status": result.get("status"),
                "reason_code": result.get("reason_code"),
                "prospective_eligibility_id": result.get(
                    "prospective_eligibility_id"
                ),
                "attempt_id": result.get("attempt_id"),
                "decision_effect": False,
            }
        )
    except Exception:
        pass
    return result


def _assess_new_agent_workspace(
    plan: dict[str, Any],
) -> dict[str, Any]:
    return work_admission.require_repository_admission(
        mode="normal",
        repo=str(plan["repository"]),
        owner_id=str(plan["resources"]["owner_id"]),
        operation="agent_workspace_create",
        requested_scope={
            "allowed_paths": list(plan["scope"]["allowed_paths"]),
            "forbidden_paths": list(plan["scope"]["forbidden_paths"]),
            "branch": str(plan["writer_branch"]),
        },
        target_path=str(plan["writer_worktree"]),
        branch=str(plan["writer_branch"]),
        source_kind=str(plan["binding"]["kind"]),
        source_id=str(plan["binding"]["id"]),
    )


def _existing_lane_runtime_deadline(
    *, lane_id: str, binding_id: str, repository: str
) -> int | None:
    identifier = _required_string(lane_id, "lane_id", max_length=32).lower()
    if re.fullmatch(r"[0-9a-f]{32}", identifier) is None:
        raise AgentWorkspaceError("lane_id must be a lowercase 32-character hex identity")
    binding = _required_string(binding_id, "binding_id", max_length=256)
    repo = _absolute_path(repository, "repository", must_exist=True)
    workspace_id, _session = _lane_workspace_identity(binding, repo, identifier)
    directory = _ensure_root() / workspace_id
    try:
        metadata = directory.lstat()
    except FileNotFoundError:
        return None
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.getuid()
        or stat.S_IMODE(metadata.st_mode) & 0o077
    ):
        raise PermissionError(
            "workspace directory must be one private owner-controlled directory"
        )
    manifest = _optional_state(directory / "manifest.json")
    if manifest is None:
        return None
    if (
        manifest.get("schema_version") != SCHEMA_VERSION
        or manifest.get("workspace_id") != workspace_id
        or manifest.get("plan_sha256") != _sha256_json(_plan_from_manifest(manifest))
    ):
        raise AgentWorkspaceError("existing lane-backed workspace plan is invalid")
    resources_value = manifest.get("resources")
    lane_binding = (
        resources_value.get("lane_binding")
        if isinstance(resources_value, dict)
        else None
    )
    if (
        not isinstance(resources_value, dict)
        or resources_value.get("ownership_mode") != WORKSPACE_OWNERSHIP_WORK_LANE
        or not isinstance(lane_binding, dict)
        or lane_binding.get("lane_id") != identifier
    ):
        raise AgentWorkspaceError("existing workspace does not match the requested work lane")
    deadline = resources_value.get("runtime_deadline_unix")
    if isinstance(deadline, bool) or not isinstance(deadline, int) or deadline <= 0:
        raise AgentWorkspaceError("existing workspace runtime deadline is invalid")
    return deadline


@mcp.tool(name="grabowski_agent_workspace_create", annotations=MUTATING)
def grabowski_agent_workspace_create(
    binding_kind: str,
    binding_id: str,
    repository: str,
    expected_base_head: str,
    writer_branch: str,
    writer_worktree: str,
    allowed_paths: list[str],
    writer_argv: list[str],
    test_argv: list[str],
    review_argv: list[str],
    route_evidence: dict[str, Any] | None = None,
    forbidden_paths: list[str] | None = None,
    runtime_seconds: int = 3600,
    memory_max_bytes: int | None = None,
    lane_id: str | None = None,
    expected_lane_receipt_sha256: str | None = None,
) -> dict[str, Any]:
    """Create one explicit advisory contrast workspace; direct work stays authoritative."""
    lane_mode = lane_id is not None or expected_lane_receipt_sha256 is not None
    if lane_mode:
        if (
            not isinstance(lane_id, str)
            or not isinstance(expected_lane_receipt_sha256, str)
        ):
            raise AgentWorkspaceError(
                "lane-backed workspace requires lane_id and expected_lane_receipt_sha256 together"
            )
        if route_evidence is not None:
            raise AgentWorkspaceError(
                "lane-backed workspace may not combine Work Lane authority with legacy advisory route evidence"
            )
    else:
        if not isinstance(route_evidence, dict) or route_evidence.get("schema_version") != 2:
            raise AgentWorkspaceError(
                "direct-first workspace creation requires schema-v2 advisory route evidence"
            )
        normalized_route = _normalize_route_evidence(route_evidence)
        if (
            normalized_route.get("status") != "verified"
            or normalized_route.get("route_policy_version") != ROUTE_POLICY_VERSION
            or normalized_route.get("actual_route")
            not in {"workspace_with_contrast", "workspace_with_competition"}
        ):
            raise AgentWorkspaceError(
                "direct-first workspace creation requires verified advisory contrast evidence"
            )
    operator._require_operator_mutation("tmux_interaction")
    operator._require_operator_mutation("durable_job")
    operator._require_operator_mutation("git_cli")
    if lane_mode:
        operator._require_operator_capability("resource_lease")
    else:
        operator._require_operator_mutation("resource_lease")
    runtime_deadline_unix = (
        _existing_lane_runtime_deadline(
            lane_id=lane_id,
            binding_id=binding_id,
            repository=repository,
        )
        if lane_mode and isinstance(lane_id, str)
        else None
    )
    plan = _normalize_create(
        binding_kind=binding_kind,
        binding_id=binding_id,
        repository=repository,
        expected_base_head=expected_base_head,
        writer_branch=writer_branch,
        writer_worktree=writer_worktree,
        allowed_paths=allowed_paths,
        forbidden_paths=forbidden_paths or [],
        writer_argv=writer_argv,
        test_argv=test_argv,
        review_argv=review_argv,
        route_evidence=route_evidence,
        lane_id=lane_id,
        expected_lane_receipt_sha256=expected_lane_receipt_sha256,
        runtime_deadline_unix=runtime_deadline_unix,
        runtime_seconds=runtime_seconds,
        memory_max_bytes=memory_max_bytes,
        runner=_run,
    )
    workspace_id = str(plan["workspace_id"])
    directory = _ensure_root() / workspace_id
    plan_sha256 = _sha256_json(plan)
    try:
        directory.lstat()
    except FileNotFoundError:
        directory_exists = False
    else:
        directory_exists = True
    if directory_exists:
        return _existing_workspace_response(
            directory=directory,
            plan=plan,
            plan_sha256=plan_sha256,
        )
    if _lane_backed(plan):
        _require_live_lane_binding(plan, _run)
    else:
        _validate_new_workspace_collisions(plan, _run)
    try:
        directory.mkdir(mode=0o700)
    except FileExistsError:
        return _existing_workspace_response(
            directory=directory,
            plan=plan,
            plan_sha256=plan_sha256,
        )
    lease = None
    writer_task: dict[str, Any] | None = None
    writer_start_attempted = False
    worktree_create_attempted = False
    worktree_created = False
    tmux_created = False
    manifest = {
        **plan,
        "plan_sha256": plan_sha256,
        "creation_state": "creating",
        "created_at": _utc(),
        "updated_at": _utc(),
        "tasks": {"writer": None, "tests": None, "review": None},
        "task_start_intents": {},
        "pane_ids": {},
        "collection": None,
        "close_receipt": None,
        "event_sequence": 0,
        "runtime_identity": _workspace_runtime_identity(),
        "truth_model": {
            "bureau": "binding and ball truth",
            "git_github": "code, branch, diff, PR and merge truth",
            "grabowski": "task, lease, execution and receipt truth",
            "tmux": "non-authoritative process UI only",
        },
    }
    _append_workspace_event(
        manifest,
        "plan_created",
        outcome="planned",
        evidence={"plan_sha256": plan_sha256, "binding": manifest["binding"]},
    )
    _write_manifest(manifest)
    if not _lane_backed(manifest):
        _capture_routing_shadow_prospective_best_effort(manifest)
    writer_task_argv = _writer_task_argv(manifest)
    writer_task_argv_sha256 = _task_argv_sha256(writer_task_argv)
    try:
        repo = Path(str(plan["repository"]))
        worktree = Path(str(plan["writer_worktree"]))
        if _lane_backed(plan):
            _require_live_lane_binding(plan, _run)
            lane_binding = plan["resources"]["lane_binding"]
            admission = lane_binding["repository_admission"]
            manifest["work_admission"] = admission
            manifest["checkout_lifecycle"] = dict(lane_binding["checkout_lifecycle"])
            _append_workspace_event(
                manifest,
                "repository_work_admission",
                role="writer",
                outcome="reused",
                evidence={
                    "decision": admission.get("decision"),
                    "assessment_sha256": admission.get("assessment_sha256"),
                    "lane_id": lane_binding["lane_id"],
                },
            )
            _append_workspace_event(
                manifest,
                "writer_checkout_lifecycle_reused",
                role="writer",
                outcome="preserved_lane_owned",
                evidence={
                    "checkout_key": manifest["checkout_lifecycle"]["checkout_key"],
                    "owner_id": manifest["checkout_lifecycle"]["owner_id"],
                    "lane_id": lane_binding["lane_id"],
                    "automatic_cleanup_authorized": False,
                },
            )
            _write_manifest(manifest)
        else:
            lease = resources.acquire_resources(
                str(plan["resources"]["owner_id"]),
                list(plan["resources"]["lease_keys"]),
                purpose=f"agent workspace {workspace_id}",
                ttl_seconds=min(resources.MAX_TTL_SECONDS, int(plan["resources"]["runtime_seconds"]) + 900),
                metadata={
                    "workspace_id": workspace_id,
                    "binding": plan["binding"],
                    "base_head": plan["expected_base_head"],
                    "plan_sha256": plan_sha256,
                },
            )
            try:
                admission = _assess_new_agent_workspace(plan)
            except work_admission.WorkAdmissionBlocked as exc:
                manifest["work_admission"] = exc.assessment
                _append_workspace_event(
                    manifest,
                    "repository_work_admission",
                    role="writer",
                    outcome="blocked",
                    evidence={
                        "decision": exc.assessment.get("decision"),
                        "assessment_sha256": exc.assessment.get(
                            "assessment_sha256"
                        ),
                        "blocker_codes": list(
                            exc.assessment.get("blocker_codes", [])
                        ),
                    },
                )
                _write_manifest(manifest)
                raise AgentWorkspaceActionError(str(exc)) from exc
            manifest["work_admission"] = admission
            _append_workspace_event(
                manifest,
                "repository_work_admission",
                role="writer",
                outcome="allowed",
                evidence={
                    "decision": admission.get("decision"),
                    "assessment_sha256": admission.get("assessment_sha256"),
                },
            )
            _write_manifest(manifest)
            lifecycle_reservation = _reserve_writer_checkout_lifecycle(manifest)
            _append_workspace_event(
                manifest,
                "writer_checkout_lifecycle_reserved",
                role="writer",
                outcome="reserved",
                evidence={
                    "checkout_key": lifecycle_reservation["checkout_key"],
                    "source": lifecycle_reservation["source"],
                    "artifact_class": lifecycle_reservation["artifact_class"],
                    "limit": lifecycle_reservation["limit"],
                },
            )
            _write_manifest(manifest)
            worktree_create_attempted = True
            with checkouts._operation_lock():
                _checked(
                    _run,
                    repo,
                    [
                        "git",
                        "worktree",
                        "add",
                        "-b",
                        str(plan["writer_branch"]),
                        str(worktree),
                        str(plan["expected_base_head"]),
                    ],
                    label="writer worktree creation",
                )
            worktree_created = True
        initial_preflights: dict[str, Any] = {}
        for preflight_role in ("writer", "tests", "review"):
            role_preflight = _creation_role_preflight(
                manifest, preflight_role, list(plan["commands"][preflight_role])
            )
            initial_preflights[preflight_role] = role_preflight
            manifest["initial_role_preflights"] = dict(initial_preflights)
            if preflight_role == "writer":
                manifest["writer_toolchain_preflight"] = role_preflight
            _append_workspace_event(
                manifest,
                "role_preflight",
                role=preflight_role,
                outcome=(
                    "deferred" if role_preflight.get("deferred") is True
                    else "passed" if role_preflight.get("passed") is True
                    else "blocked"
                ),
                evidence={
                    "phase": "workspace_creation",
                    "command_sha256": role_preflight.get("command_sha256"),
                    "environment_sha256": (
                        role_preflight.get("environment", {}).get("environment_sha256")
                        if isinstance(role_preflight.get("environment"), dict)
                        else None
                    ),
                    "cache_hit": (
                        role_preflight.get("cache", {}).get("hit")
                        if isinstance(role_preflight.get("cache"), dict)
                        else None
                    ),
                    "external_agent_profile": role_preflight.get("external_agent_profile"),
                    "failure_classification": role_preflight.get("failure_classification"),
                },
            )
            _write_manifest(manifest)
            pending_controller_handoff = (
                preflight_role == "review"
                and list(plan["commands"]["review"]) == list(CONTROLLER_SELF_REVIEW_PENDING_ARGV)
                and role_preflight.get("deferred") is True
                and role_preflight.get("passed") is False
                and role_preflight.get("failure_classification") == "controller_self_review_pending"
                and role_preflight.get("executed") is False
            )
            if role_preflight.get("passed") is not True and not pending_controller_handoff:
                classification = role_preflight.get("failure_classification") or "toolchain_probe_error"
                raise AgentWorkspaceActionError(
                    f"{preflight_role} toolchain preflight failed: {classification}"
                )
        if not _lane_backed(plan):
            manifest["checkout_lifecycle"] = _bind_writer_checkout_lifecycle(manifest)
            _append_workspace_event(
                manifest,
                "writer_checkout_lifecycle_bound",
                role="writer",
                outcome="retained",
                evidence={
                    "checkout_key": manifest["checkout_lifecycle"]["checkout_key"],
                    "owner_id": manifest["checkout_lifecycle"]["owner_id"],
                    "task": manifest["checkout_lifecycle"]["task"],
                    "expires_at_unix": manifest["checkout_lifecycle"]["expires_at_unix"],
                    "expected_head": manifest["checkout_lifecycle"]["expected_head"],
                    "expected_branch": manifest["checkout_lifecycle"]["expected_branch"],
                    "automatic_cleanup_authorized": False,
                },
            )
            _write_manifest(manifest)
        else:
            _require_live_lane_binding(manifest, _run)
        writer_intents = dict(manifest.get("task_start_intents", {}))
        writer_intents["writer"] = {
            "role": "writer",
            "created_at": _utc(),
            "nonce": hashlib.sha256(
                f"{workspace_id}:writer:{time.time_ns()}".encode("utf-8")
            ).hexdigest()[:24],
            "expected_base_head": plan["expected_base_head"],
            "command_sha256": _sha256_json(plan["commands"]["writer"]),
            "task_argv_sha256": writer_task_argv_sha256,
            "task_host": plan["resources"]["task_host"],
            "task_cwd": plan["writer_worktree"],
        }
        manifest["task_start_intents"] = writer_intents
        _write_manifest(manifest)
        writer_start_attempted = True
        started = tasks.grabowski_task_start(
            host=_bound_task_host(manifest),
            argv=writer_task_argv,
            cwd=str(worktree),
            runtime_seconds=int(plan["resources"]["runtime_seconds"]),
            resume_policy="never",
            cpu_weight=100,
            io_weight=100,
            memory_max_bytes=plan["resources"]["memory_max_bytes"],
            resource_keys=None,
            chronik_outbox=True,
        )
        writer_task = started.get("task") if isinstance(started, dict) else None
        writer_task = _validate_started_task(
            writer_task,
            role="writer",
            expected_host=_bound_task_host(manifest),
            expected_argv=writer_task_argv,
            expected_cwd=str(worktree),
        )
        manifest["tasks"]["writer"] = writer_task["task_id"]
        checkout_lifecycle = manifest.get("checkout_lifecycle")
        if isinstance(checkout_lifecycle, dict):
            task_binding = dict(checkout_lifecycle.get("task") or {})
            task_binding["writer_task_id"] = writer_task["task_id"]
            checkout_lifecycle["task"] = task_binding
            checkout_lifecycle["updated_at_unix"] = _now()
            manifest["checkout_lifecycle"] = checkout_lifecycle
        _append_workspace_event(
            manifest, "role_started", role="writer", outcome="started",
            evidence={"task_id": writer_task["task_id"], "command_sha256": plan["commands"] and _sha256_json(plan["commands"]["writer"])},
        )
        writer_intents = dict(manifest.get("task_start_intents", {}))
        writer_intents.pop("writer", None)
        manifest["task_start_intents"] = writer_intents
        _write_manifest(manifest)
        panes = _create_tmux(manifest)
        tmux_created = True
        manifest["pane_ids"] = panes
        _write_manifest(manifest)
        base._append_audit(
            {
                "timestamp_unix": _now(),
                "operation": "agent-workspace-create-runtime-ready",
                "workspace_id": workspace_id,
                "plan_sha256": plan_sha256,
                "writer_task_id": manifest["tasks"]["writer"],
                "session_name": manifest["session_name"],
                "creation_state": "runtime_ready",
            }
        )
        manifest["creation_state"] = "ready"
        _append_workspace_event(manifest, "workspace_ready", outcome="ready", evidence={"pane_count": len(panes)})
        _write_manifest(manifest)
    except Exception as exc:
        writer_cancel_confirmed = not writer_start_attempted
        writer_cancel_returncode: int | None = None
        writer_cancel_error: str | None = (
            "writer task start outcome is unknown"
            if writer_start_attempted and writer_task is None
            else None
        )
        if writer_task is not None:
            try:
                cancelled = tasks.grabowski_task_cancel(str(writer_task["task_id"]))
                cancelled_task = cancelled.get("task") if isinstance(cancelled, dict) else None
                cancel_result = cancelled.get("result") if isinstance(cancelled, dict) else None
                if isinstance(cancel_result, dict):
                    returncode = cancel_result.get("returncode")
                    if isinstance(returncode, int) and not isinstance(returncode, bool):
                        writer_cancel_returncode = returncode
                writer_cancel_confirmed = bool(
                    writer_cancel_returncode == 0
                    and isinstance(cancelled_task, dict)
                    and cancelled_task.get("state") == "cancelled"
                )
            except Exception as cancel_exc:
                writer_cancel_error = _error_summary(cancel_exc)
        if tmux_created:
            try:
                _tmux_result(["kill-session", "-t", str(plan["session_name"])])
            except Exception:
                pass
        worktree_cleanup_confirmed = not worktree_create_attempted or writer_start_attempted
        worktree_cleanup_error: str | None = None
        if worktree_create_attempted and not writer_start_attempted:
            try:
                worktree_cleanup_confirmed = _remove_created_worktree(
                    Path(str(plan["repository"])),
                    Path(str(plan["writer_worktree"])),
                    str(plan["writer_branch"]),
                    str(plan["expected_base_head"]),
                    _run,
                )
            except Exception as cleanup_exc:
                worktree_cleanup_confirmed = False
                worktree_cleanup_error = _error_summary(cleanup_exc)
        lane_resources_preserved = _lane_backed(plan)
        checkout_lifecycle_released = not lane_resources_preserved
        if (
            not lane_resources_preserved
            and worktree_cleanup_confirmed
            and not writer_start_attempted
        ):
            try:
                checkout_lifecycle_released = _release_failed_workspace_checkout_lifecycle(
                    manifest
                )
            except Exception:
                checkout_lifecycle_released = False
        lease_released = False
        lease_release_error: str | None = None
        if (
            lease is not None
            and writer_cancel_confirmed
            and worktree_cleanup_confirmed
            and checkout_lifecycle_released
        ):
            try:
                resources.release_resources(
                    str(plan["resources"]["owner_id"]),
                    list(plan["resources"]["lease_keys"]),
                )
                lease_released = True
            except Exception as release_exc:
                lease_release_error = _error_summary(release_exc)
        failure = {
            "schema_version": 1,
            "workspace_id": workspace_id,
            "plan_sha256": plan_sha256,
            "failed_at": _utc(),
            "error": _error_summary(exc),
            "writer_task_id": None if writer_task is None else writer_task.get("task_id"),
            "writer_start_attempted": writer_start_attempted,
            "writer_task_argv_sha256": writer_task_argv_sha256,
            "writer_task_host": plan["resources"]["task_host"],
            "writer_task_cwd": plan["writer_worktree"],
            "writer_cancel_confirmed": writer_cancel_confirmed,
            "writer_cancel_returncode": writer_cancel_returncode,
            "writer_cancel_error": writer_cancel_error,
            "worktree_create_attempted": worktree_create_attempted,
            "worktree_created": worktree_created,
            "worktree_cleanup_confirmed": worktree_cleanup_confirmed,
            "worktree_cleanup_error": worktree_cleanup_error,
            "checkout_lifecycle_released": checkout_lifecycle_released,
            "lane_resources_preserved": lane_resources_preserved,
            "workspace_resources_owned": not lane_resources_preserved,
            "lease_released": lease_released,
            "lease_retained": (
                lane_resources_preserved or (lease is not None and not lease_released)
            ),
            "lease_release_error": lease_release_error,
            "worktree_preserved": Path(str(plan["writer_worktree"])).exists(),
            "work_admission": (
                {
                    "decision": manifest["work_admission"].get("decision"),
                    "assessment_sha256": manifest["work_admission"].get(
                        "assessment_sha256"
                    ),
                    "blocker_codes": list(
                        manifest["work_admission"].get("blocker_codes", [])
                    ),
                }
                if isinstance(manifest.get("work_admission"), dict)
                else None
            ),
        }
        try:
            _atomic_json(directory / "create-failure.json", failure)
        except Exception as receipt_exc:
            raise AgentWorkspaceActionError(
                "agent workspace creation failed and its failure receipt could not be published: "
                f"create={_error_summary(exc)}; receipt={_error_summary(receipt_exc)}"
            ) from exc
        raise
    return {
        "workspace": manifest,
        "writer_task": writer_task,
        "resource_lease": lease,
        "lane_binding": (
            plan["resources"].get("lane_binding") if _lane_backed(plan) else None
        ),
        "idempotent": False,
        "tmux_establishes_success": False,
    }


@mcp.tool(name="grabowski_agent_workspace_status", annotations=READ_ONLY)
def grabowski_agent_workspace_status(workspace_id: str) -> dict[str, Any]:
    """Derive live workspace status from Grabowski tasks, Git and tmux without trusting pane state."""
    operator._require_operator_capability("durable_job")
    operator._require_operator_capability("git_cli")
    operator._require_operator_capability("tmux_interaction")
    return _status_data(_manifest(workspace_id))


@mcp.tool(name="grabowski_agent_workspace_attach", annotations=READ_ONLY)
def grabowski_agent_workspace_attach(workspace_id: str) -> dict[str, Any]:
    """Return the exact attach command for an existing workspace tmux session."""
    operator._require_operator_capability("tmux_interaction")
    manifest = _manifest(workspace_id)
    session = str(manifest["session_name"])
    live = _tmux_has_session(session)
    return {
        "workspace_id": workspace_id,
        "session_name": session,
        "session_live": live,
        "creation_state": manifest.get("creation_state"),
        "workspace_ready": manifest.get("creation_state") == "ready",
        "attach_argv": [str(TMUX), "attach-session", "-t", session],
        "creates_state": False,
        "establishes_success": False,
    }


@mcp.tool(name="grabowski_agent_workspace_collect", annotations=MUTATING)
def grabowski_agent_workspace_collect(workspace_id: str) -> dict[str, Any]:
    """Freeze writer evidence, start/read read-only checks, and write one head/diff-bound receipt."""
    operator._require_operator_mutation("durable_job")
    operator._require_operator_mutation("git_cli")
    identifier = _required_string(workspace_id, "workspace_id", max_length=80)
    with _lock(identifier):
        manifest = _manifest(identifier)
        _require_live_lane_binding(manifest, _run)
        _append_workspace_event(manifest, "collection_requested", outcome="observing")
        _write_manifest(manifest)
        if manifest.get("creation_state") != "ready":
            return {
                "workspace_id": identifier,
                "state": "creation_incomplete",
                "completion_errors": ["creation_state_not_ready"],
                "receipt_status": "blocked",
            }
        if manifest.get("close_receipt") is not None:
            raise AgentWorkspaceError("workspace is already closed")
        try:
            effective_writer = _effective_writer_attempt(manifest)
            writer_final_attempt = _writer_final_attempt(manifest)
        except Exception as exc:
            return {"workspace_id": identifier, "state": "writer_attempt_binding_invalid", "error": _error_summary(exc), "receipt_status": "blocked"}
        writer = _task_public(str(effective_writer["task_id"]))
        if writer["state"] in {"observation_error", "outcome_unknown", "interrupted"}:
            try:
                reconcile = tasks.grabowski_task_reconcile_check(str(writer["task_id"]))
            except Exception as exc:
                reconcile = {"error": _error_summary(exc)}
            return {
                "workspace_id": identifier,
                "state": "writer_outcome_unknown",
                "writer_task": writer,
                "reconcile": reconcile,
                "receipt_status": "blocked",
            }
        if not writer["terminal"]:
            return {
                "workspace_id": identifier,
                "state": "writer_running",
                "writer_task": writer,
                "reconcile": None,
                "receipt_status": "blocked",
            }
        if writer["state"] != "completed":
            return {
                "workspace_id": identifier,
                "state": "writer_failed",
                "writer_task": writer,
                "worktree_preserved": True,
                "receipt_status": "blocked",
            }
        if writer_final_attempt > 1 and (
            writer.get("host") != _bound_task_host(manifest)
            or writer.get("argv_sha256") != effective_writer.get("task_argv_sha256")
            or writer.get("cwd") != manifest["writer_worktree"]
        ):
            return {"workspace_id": identifier, "state": "writer_task_binding_mismatch", "writer_task": writer, "receipt_status": "blocked"}
        writer_receipt = _role_receipt(manifest, "writer", attempt=writer_final_attempt)
        if writer_receipt is None:
            return {
                "workspace_id": identifier,
                "state": "writer_receipt_missing",
                "writer_task": writer,
                "worktree_preserved": True,
                "receipt_status": "blocked",
            }
        if (
            not _receipt_integrity(writer_receipt)
            or writer_receipt.get("role") != "writer"
            or writer_receipt.get("expected_base_head") != manifest["expected_base_head"]
            or writer_receipt.get("expected_branch") != manifest["writer_branch"]
            or writer_receipt.get("allowed_paths") != manifest["scope"]["allowed_paths"]
            or writer_receipt.get("allowed_paths_sha256") != _sha256_json(manifest["scope"]["allowed_paths"])
            or writer_receipt.get("command_sha256") != effective_writer.get("command_sha256")
            or (
                writer_final_attempt > 1
                and writer_receipt.get("launch_nonce") != effective_writer.get("launch_nonce")
            )
            or writer_receipt.get("head_before") != manifest["expected_base_head"]
            or writer_receipt.get("branch_before") != manifest["writer_branch"]
            or writer_receipt.get("head_after") != manifest["expected_base_head"]
            or writer_receipt.get("branch_after") != manifest["writer_branch"]
            or writer_receipt.get("sandbox") != "bubblewrap-minimal-root-bounded-writable-paths-v1"
            or writer_receipt.get("git_common_dir_mode") != "read_only"
            or writer_receipt.get("returncode") != 0
            or writer_receipt.get("expected_dirty_preimage_sha256")
            != effective_writer.get("revision_preimage_sha256")
            or writer_receipt.get("observed_dirty_preimage_sha256")
            != effective_writer.get("revision_preimage_sha256")
        ):
            return {
                "workspace_id": identifier,
                "state": "writer_receipt_invalid",
                "writer_task": writer,
                "writer_receipt": writer_receipt,
                "worktree_preserved": True,
                "receipt_status": "blocked",
            }
        snapshot = _git_snapshot(manifest, _run)
        if not snapshot["writer_branch_matches"]:
            return {
                "workspace_id": identifier,
                "state": "writer_branch_mismatch",
                "snapshot": snapshot,
                "worktree_preserved": True,
                "receipt_status": "blocked",
            }
        if snapshot["writer_head"] != manifest["expected_base_head"]:
            return {
                "workspace_id": identifier,
                "state": "writer_head_changed",
                "snapshot": snapshot,
                "worktree_preserved": True,
                "receipt_status": "blocked",
            }
        if snapshot["result_type"] == "none":
            return {
                "workspace_id": identifier,
                "state": "writer_result_missing",
                "snapshot": snapshot,
                "worktree_preserved": True,
                "receipt_status": "blocked",
            }
        if not snapshot["scope_passed"]:
            return {
                "workspace_id": identifier,
                "state": "scope_violation",
                "snapshot": snapshot,
                "worktree_preserved": True,
                "receipt_status": "blocked",
            }
        if snapshot["base_drift"]:
            return {
                "workspace_id": identifier,
                "state": "base_drift",
                "snapshot": snapshot,
                "worktree_preserved": True,
                "receipt_status": "blocked",
            }
        tasks_map = dict(manifest["tasks"])
        started_roles: list[str] = []
        frozen = manifest.get("frozen_writer")
        if not isinstance(frozen, dict):
            writer_result = _materialize_writer_patch(manifest, snapshot, _run)
            freeze_stable, verified_snapshot = _settled_writer_snapshot(manifest, snapshot, _run)
            if not freeze_stable:
                return {
                    "workspace_id": identifier,
                    "state": "writer_changed_during_freeze",
                    "snapshot_before": snapshot,
                    "snapshot_after": verified_snapshot,
                    "untrusted_patch_artifact": writer_result,
                    "receipt_status": "blocked",
                }
            snapshot = verified_snapshot
            manifest["frozen_writer"] = {
                "writer_head": snapshot["writer_head"],
                "diff_sha256": snapshot["diff_sha256"],
                "dirty": snapshot["dirty"],
                "writer_result": writer_result,
                "frozen_at": _utc(),
            }
            _write_manifest(manifest)
            frozen = manifest["frozen_writer"]
        elif (
            frozen.get("writer_head") != snapshot["writer_head"]
            or frozen.get("diff_sha256") != snapshot["diff_sha256"]
            or frozen.get("dirty") != snapshot["dirty"]
        ):
            return {
                "workspace_id": identifier,
                "state": "writer_changed_after_freeze",
                "snapshot": snapshot,
                "frozen_writer": frozen,
                "receipt_status": "blocked",
            }
        writer_result = frozen.get("writer_result")
        if (
            not isinstance(writer_result, dict)
            or writer_result.get("type") != "patch"
            or not _verify_patch_artifact(
                writer_result,
                expected_path=_writer_patch_path(manifest),
            )
        ):
            return {
                "workspace_id": identifier,
                "state": "writer_result_artifact_invalid",
                "snapshot": snapshot,
                "frozen_writer": frozen,
                "receipt_status": "blocked",
            }
        try:
            candidate_manifest, candidate_reference = _persist_candidate_evidence(
                manifest,
                snapshot,
                writer_result,
                writer_receipt,
                round_number=_candidate_round(manifest),
            )
        except (
            AgentWorkspaceError,
            candidate_verification.CandidateVerificationError,
            OSError,
            PermissionError,
        ) as exc:
            return {
                "workspace_id": identifier,
                "state": "candidate_evidence_invalid",
                "error": _error_summary(exc),
                "worktree_preserved": True,
                "receipt_status": "blocked",
            }
        intents_value = manifest.get("task_start_intents", {})
        if not isinstance(intents_value, dict):
            return {
                "workspace_id": identifier,
                "state": "role_start_intents_invalid",
                "receipt_status": "blocked",
            }
        unresolved_intents = {
            role: intents_value[role]
            for role in READ_ONLY_ROLES
            if role in intents_value
        }
        if unresolved_intents:
            return {
                "workspace_id": identifier,
                "state": "role_start_outcome_unknown",
                "task_start_intents": unresolved_intents,
                "reconcile_required": True,
                "receipt_status": "blocked",
            }
        def _existing_role_reconciliation_block() -> dict[str, Any] | None:
            # Task peek observes live systemd state without writing it; an
            # unobserved Rootbroker task instead requires reconciliation.
            # A persisted state mutation is not needed to block role admission.
            existing_tasks: dict[str, dict[str, Any]] = {}
            for existing_role in READ_ONLY_ROLES:
                task_id = tasks_map.get(existing_role)
                if task_id is None:
                    continue
                value = _task_public(task_id, read_only=True)
                if (
                    value.get("reconcile_required") is True
                    and value.get("observation_mode") == "unpersisted_readonly_probe"
                    and value.get("persisted_state") in {"running", "launching"}
                    and value.get("state") in TERMINAL_TASK_STATES
                ):
                    # Collect is already mutation-admitted; its role-start path
                    # rechecks this under the reentrant task mutation lock.
                    # A *known local terminal* may now be persisted through the
                    # ordinary status writer before admitting its sibling.
                    # Unknown, remote and privileged outcomes remain blocked.
                    refreshed = _task_public(task_id)
                    if (
                        refreshed.get("state") == value["state"]
                        and refreshed.get("terminal") is True
                        and refreshed.get("reconcile_required") is not True
                    ):
                        value = _task_public(task_id, read_only=True)
                    else:
                        value = refreshed
                existing_tasks[existing_role] = value
            reconcile_roles = sorted(
                existing_role
                for existing_role, value in existing_tasks.items()
                if value.get("state") in {"observation_error", "outcome_unknown", "interrupted", "unknown"}
                or value.get("reconcile_required") is True
            )
            if not reconcile_roles:
                return None
            return {
                "workspace_id": identifier,
                "state": "role_outcome_unknown",
                "tasks": existing_tasks,
                "reconcile_roles": reconcile_roles,
                "snapshot": snapshot,
                "reconcile_required": True,
                "receipt_status": "blocked",
            }

        for role in READ_ONLY_ROLES:
            if (
                role == "review"
                and tasks_map.get("review") is None
                and manifest.get("commands", {}).get("review")
                == list(CONTROLLER_SELF_REVIEW_PENDING_ARGV)
            ):
                # Freeze the full Candidate first; start real tests normally.
                # No synthetic BLOCK/PASS is run as a review role, so the
                # existing retry/NEEDS_CHANGE contracts remain meaningful.
                return {
                    "workspace_id": identifier,
                    "state": "controller_self_review_pending",
                    "candidate_id": candidate_manifest["candidate_id"],
                    "writer_head": snapshot["writer_head"],
                    "diff_sha256": snapshot["diff_sha256"],
                    "dirty": snapshot["dirty"],
                    "patch_sha256": writer_result["sha256"],
                    "test_task_id": tasks_map.get("tests"),
                    "review_task_started": False,
                    "next_action": "controller_self_review_bound_candidate",
                    "worktree_preserved": True,
                    "receipt_status": "passed",
                }
            if tasks_map.get(role) is None:
                # Do not preflight a sibling if reconciliation is already required.
                reconciliation_block = _existing_role_reconciliation_block()
                if reconciliation_block is not None:
                    return reconciliation_block
                cached_preflight = _cached_role_preflight_block(
                    manifest, role, manifest["commands"][role]
                )
                if cached_preflight is not None:
                    return {
                        "workspace_id": identifier,
                        "state": "role_toolchain_preflight_cached_failure",
                        "role": role,
                        "preflight": cached_preflight,
                        "retry_required": True,
                        "retry_tool": "grabowski_agent_workspace_role_retry",
                        "receipt_status": "blocked",
                    }
                preflight = _role_toolchain_preflight(manifest, role, manifest["commands"][role])
                _append_workspace_event(
                    manifest, "role_preflight", role=role,
                    outcome="passed" if preflight["passed"] else "environment_failure",
                    evidence={"command_sha256": preflight.get("command_sha256"), "failure_classification": preflight.get("failure_classification")},
                )
                if not preflight["passed"]:
                    blocks = dict(manifest.get("role_preflight_blocks", {}))
                    role_blocks = list(blocks.get(role, []))
                    role_blocks.append({**preflight, "attempt": None, "attempt_consumed": False, "proposed_attempt": 1, "source": "collect"})
                    blocks[role] = role_blocks
                    manifest["role_preflight_blocks"] = blocks
                    _write_manifest(manifest)
                    return {
                        "workspace_id": identifier,
                        "state": "role_toolchain_preflight_failed",
                        "role": role,
                        "preflight": preflight,
                        "receipt_status": "blocked",
                    }
                # The task-status refresher and task start share a reentrant mutation lock.
                # Keep the final sibling observation, intent, and launch atomic.
                with tasks._task_mutation_lock():
                    # A sibling can become uncertain during a long toolchain preflight.
                    reconciliation_block = _existing_role_reconciliation_block()
                    if reconciliation_block is not None:
                        return reconciliation_block
                    intents = dict(manifest.get("task_start_intents", {}))
                    role_task_argv = _role_task_argv(
                        manifest,
                        role,
                        str(snapshot["writer_head"]),
                        str(snapshot["diff_sha256"]),
                        bool(snapshot["dirty"]),
                        output_path=_role_receipt_path(
                            manifest, role, attempt=_role_final_attempt(manifest, role)
                        ),
                    )
                    intent = {
                        "role": role,
                        "created_at": _utc(),
                        "nonce": hashlib.sha256(
                            f"{identifier}:{role}:{time.time_ns()}".encode("utf-8")
                        ).hexdigest()[:24],
                        "writer_head": snapshot["writer_head"],
                        "diff_sha256": snapshot["diff_sha256"],
                        "dirty": snapshot["dirty"],
                        "command_sha256": _sha256_json(manifest["commands"][role]),
                        "task_argv_sha256": _task_argv_sha256(role_task_argv),
                        "task_host": _bound_task_host(manifest),
                        "task_cwd": manifest["writer_worktree"],
                    }
                    intents[role] = intent
                    manifest["task_start_intents"] = intents
                    _write_manifest(manifest)
                    public = _start_role_task(manifest, role, snapshot)
                    tasks_map[role] = public["task_id"]
                    manifest["tasks"] = dict(tasks_map)
                    _append_workspace_event(
                        manifest, "role_started", role=role, outcome="started",
                        evidence={"task_id": public["task_id"], "writer_head": snapshot["writer_head"], "diff_sha256": snapshot["diff_sha256"]},
                    )
                    intents = dict(manifest.get("task_start_intents", {}))
                    intents.pop(role, None)
                    manifest["task_start_intents"] = intents
                    _write_manifest(manifest)
                    started_roles.append(role)
        role_tasks = {role: _task_public(tasks_map[role]) for role in READ_ONLY_ROLES}
        reconcile_roles = sorted(
            role for role, value in role_tasks.items()
            if value.get("state") in {"observation_error", "outcome_unknown", "interrupted", "unknown"}
            or value.get("reconcile_required") is True
        )
        if reconcile_roles:
            return {
                "workspace_id": identifier,
                "state": "role_outcome_unknown",
                "tasks": role_tasks,
                "reconcile_roles": reconcile_roles,
                "snapshot": snapshot,
                "reconcile_required": True,
                "receipt_status": "blocked",
            }
        if started_roles:
            return {
                "workspace_id": identifier,
                "state": "collecting",
                "started_roles": started_roles,
                "tasks": role_tasks,
                "snapshot": snapshot,
                "receipt_status": "passed",
            }
        if not all(value["terminal"] for value in role_tasks.values()):
            return {
                "workspace_id": identifier,
                "state": "collecting",
                "tasks": role_tasks,
                "snapshot": snapshot,
                "receipt_status": "passed",
            }
        from grabowski_self_review_producer import verify_workspace_candidate_review
        try:
            verify_workspace_candidate_review(manifest)
        except (ValueError, OSError, RuntimeError) as exc:
            return {"workspace_id": identifier, "state": "candidate_review_provenance_invalid",
                    "error": _error_summary(exc), "receipt_status": "blocked"}
        test_receipt = _role_receipt(manifest, "tests")
        review_receipt = _role_receipt(manifest, "review")
        if test_receipt is None or review_receipt is None:
            return {
                "workspace_id": identifier,
                "state": "role_receipt_missing",
                "tasks": role_tasks,
                "test_receipt_present": test_receipt is not None,
                "review_receipt_present": review_receipt is not None,
                "receipt_status": "blocked",
            }
        for role, receipt in (("tests", test_receipt), ("review", review_receipt)):
            if not _receipt_integrity(receipt):
                return {
                    "workspace_id": identifier,
                    "state": "role_receipt_integrity_mismatch",
                    "role": role,
                    "receipt_status": "blocked",
                }
            receipt_returncode = receipt.get("returncode")
            task_completed = role_tasks[role].get("state") == "completed"
            if (
                isinstance(receipt_returncode, bool)
                or not isinstance(receipt_returncode, int)
                or (receipt_returncode == 0) != task_completed
            ):
                return {
                    "workspace_id": identifier,
                    "state": "role_task_receipt_state_mismatch",
                    "role": role,
                    "task": role_tasks[role],
                    "receipt_returncode": receipt_returncode,
                    "receipt_status": "blocked",
                }
            if (
                receipt.get("role") != role
                or receipt.get("expected_head") != snapshot["writer_head"]
                or receipt.get("expected_base_head") != manifest["expected_base_head"]
                or receipt.get("expected_diff_sha256") != snapshot["diff_sha256"]
                or receipt.get("expected_dirty") != snapshot["dirty"]
                or receipt.get("head_before") != snapshot["writer_head"]
                or receipt.get("head_after") != snapshot["writer_head"]
                or receipt.get("diff_after") != snapshot["diff_sha256"]
                or receipt.get("worktree_dirty_after") != snapshot["dirty"]
                or receipt.get("argv_sha256") != _expected_role_argv_sha256(manifest, role)
                or receipt.get("sandbox") != agent_role.SANDBOX_LABEL
            ):
                return {
                    "workspace_id": identifier,
                    "state": "role_receipt_binding_mismatch",
                    "role": role,
                    "expected": {
                        "head": snapshot["writer_head"],
                        "diff_sha256": snapshot["diff_sha256"],
                        "dirty": snapshot["dirty"],
                    },
                    "observed": {
                        "role": receipt.get("role"),
                        "head": receipt.get("expected_head"),
                        "base_head": receipt.get("expected_base_head"),
                        "diff_sha256": receipt.get("expected_diff_sha256"),
                        "dirty": receipt.get("expected_dirty"),
                        "argv_sha256": receipt.get("argv_sha256"),
                        "sandbox": receipt.get("sandbox"),
                    },
                    "receipt_status": "blocked",
                }
        findings = review_receipt.get("findings")
        if not isinstance(findings, list):
            return {
                "workspace_id": identifier,
                "state": "review_receipt_invalid",
                "error": "review receipt findings must be a list",
                "receipt_status": "blocked",
            }
        try:
            verification_receipts, verification_summary, verification_references = (
                _persist_verification_evidence(
                    manifest,
                    candidate_manifest,
                    test_receipt=test_receipt,
                    review_receipt=review_receipt,
                )
            )
        except (
            AgentWorkspaceError,
            candidate_verification.CandidateVerificationError,
            OSError,
            PermissionError,
        ) as exc:
            return {
                "workspace_id": identifier,
                "state": "verification_evidence_invalid",
                "candidate_id": candidate_manifest["candidate_id"],
                "error": _error_summary(exc),
                "worktree_preserved": True,
                "receipt_status": "blocked",
            }
        for observed_role, observed_receipt in (("tests", test_receipt), ("review", review_receipt)):
            _append_workspace_event(
                manifest, "role_finished", role=observed_role,
                outcome="passed" if observed_receipt.get("returncode") == 0 else "failed",
                evidence={"receipt_sha256": observed_receipt.get("receipt_sha256"), "returncode": observed_receipt.get("returncode")},
            )
        result = {
            "schema_version": 1,
            "workspace_id": identifier,
            "binding": manifest["binding"],
            "repository": manifest["repository"],
            "expected_base_head": manifest["expected_base_head"],
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "writer_result": writer_result,
            "changed_paths": snapshot["changed_paths"],
            "scope_passed": snapshot["scope_passed"],
            "scope_violations": snapshot["scope_violations"],
            "dirty": snapshot["dirty"],
            "base_drift": snapshot["base_drift"],
            "integration_probe": snapshot["integration_probe"],
            "candidate_id": candidate_manifest["candidate_id"],
            "candidate_manifest": candidate_manifest,
            "candidate_receipt": candidate_reference,
            "verification_receipts": verification_receipts,
            "verification_references": verification_references,
            "verification_summary": verification_summary,
            "tests": {
                "status": "passed" if test_receipt.get("returncode") == 0 else "failed",
                "receipt_sha256": test_receipt.get("receipt_sha256"),
                "returncode": test_receipt.get("returncode"),
            },
            "review": {
                "status": "passed" if review_receipt.get("returncode") == 0 else "failed",
                "returncode": review_receipt.get("returncode"),
                "verdict": review_receipt.get("verdict"),
                "findings": findings,
                "receipt_sha256": review_receipt.get("receipt_sha256"),
                "independent_read_only": True,
            },
            "task_ids": tasks_map,
            "writer_task": writer,
            "original_writer_task_id": manifest["tasks"].get("writer"),
            "effective_writer_task_id": effective_writer.get("task_id"),
            "writer_final_attempt": writer_final_attempt,
            "writer_attempts": _writer_attempt_refs(manifest),
            "writer_receipt_sha256": writer_receipt.get("receipt_sha256"),
            "tmux_establishes_success": False,
            "collected_at": _utc(),
        }
        result["state"] = "complete"
        result["result_sha256"] = _collection_result_sha256(result)
        manifest["collection"] = result
        outcome_receipt = _publish_workspace_outcome(manifest, "collection")
        _append_workspace_event(
            manifest, "collection_completed", outcome="complete",
            evidence={"result_sha256": result["result_sha256"], "writer_head": result["writer_head"], "diff_sha256": result["diff_sha256"]},
        )
        _write_manifest(manifest)
        _atomic_json(_workspace_dir(identifier) / "collection-receipt.json", result)
        base._append_audit(
            {
                "timestamp_unix": _now(),
                "operation": "agent-workspace-collect",
                "workspace_id": identifier,
                "writer_head": result["writer_head"],
                "diff_sha256": result["diff_sha256"],
                "result_sha256": result["result_sha256"],
            }
        )
        return {
            "workspace_id": identifier,
            "state": "complete",
            "result": result,
            "receipt_status": "passed",
            "outcome_receipt": outcome_receipt,
            "external_closeout_checklist": _external_closeout_checklist(manifest),
        }


@mcp.tool(name="grabowski_agent_workspace_adopt", annotations=MUTATING)
def grabowski_agent_workspace_adopt(
    workspace_id: str,
    expected_candidate_id: str,
    expected_result_sha256: str,
) -> dict[str, Any]:
    """Adopt one exact PASS-verified lane Candidate as a controller-owned commit."""
    operator._require_operator_mutation("durable_job")
    operator._require_operator_mutation("git_cli")
    operator._require_operator_mutation("resource_lease")
    identifier = _required_string(workspace_id, "workspace_id", max_length=80)
    with _lock(identifier):
        manifest = _manifest(identifier)
        collection, candidate, receipts, summary = _adoption_collection_evidence(
            manifest,
            expected_candidate_id=expected_candidate_id,
            expected_result_sha256=expected_result_sha256,
        )
        _require_closed_lane_workspace_for_adoption(manifest, collection)
        try:
            intent = _adoption_intent_evidence(
                manifest,
                candidate=candidate,
                receipts=receipts,
                summary=summary,
            )
            existing = _adoption_existing_receipt(
                manifest,
                candidate=candidate,
                receipts=receipts,
                summary=summary,
                intent=intent,
            )
        except candidate_adoption.CandidateAdoptionError as exc:
            raise AgentWorkspaceError(
                f"candidate adoption evidence is invalid: {_error_summary(exc)}"
            ) from exc
        paths = _adoption_receipt_paths(
            manifest, round_number=int(candidate["round"])
        )
        if existing is not None:
            live_head = _git_head(_run, Path(str(manifest["writer_worktree"])))
            if live_head != existing.get("resulting_commit_sha"):
                return {
                    "workspace_id": identifier,
                    "state": "adoption_readback_drifted",
                    "candidate_id": candidate["candidate_id"],
                    "adoption_receipt": existing,
                    "expected_commit_sha": existing["resulting_commit_sha"],
                    "observed_head": live_head,
                    "reconcile_required": True,
                    "replayed": True,
                    "lane_closeout_ready": False,
                    "receipt_status": "blocked",
                }
            try:
                live_readback = _adoption_git_readback(manifest)
            except AgentWorkspaceError as exc:
                return {
                    "workspace_id": identifier,
                    "state": "adoption_readback_unknown",
                    "candidate_id": candidate["candidate_id"],
                    "adoption_receipt": existing,
                    "error": _error_summary(exc),
                    "reconcile_required": True,
                    "replayed": True,
                    "lane_closeout_ready": False,
                    "receipt_status": "blocked",
                }
            if live_readback != existing.get("integration_readback"):
                return {
                    "workspace_id": identifier,
                    "state": "adoption_readback_drifted",
                    "candidate_id": candidate["candidate_id"],
                    "adoption_receipt": existing,
                    "expected_commit_sha": existing["resulting_commit_sha"],
                    "observed_head": live_readback.get("head_sha"),
                    "reconcile_required": True,
                    "replayed": True,
                    "lane_closeout_ready": False,
                    "receipt_status": "blocked",
                }
            lane_status = _lane_binding_status(manifest, _run)
            lane_closeout_ready = lane_status.get("valid") is True
            return {
                "workspace_id": identifier,
                "state": "adopted",
                "candidate_id": candidate["candidate_id"],
                "adoption_receipt": existing,
                "adoption_reference": {
                    "path": str(paths["receipt"]),
                    "receipt_sha256": existing["receipt_sha256"],
                    "candidate_id": candidate["candidate_id"],
                    "resulting_commit_sha": existing["resulting_commit_sha"],
                    "created": False,
                },
                "reconciled": False,
                "replayed": True,
                "lane_closeout_ready": lane_closeout_ready,
                "lane_closeout_evidence": {
                    "closeout_state": "candidate_adopted",
                    "lane_id": candidate["lane_id"],
                    "candidate_id": candidate["candidate_id"],
                    "adoption_receipt_sha256": existing["receipt_sha256"],
                    "adoption_commit_sha": existing["resulting_commit_sha"],
                },
                "lane_binding_status": lane_status,
                "receipt_status": "passed",
            }
        authority = _require_adoption_lane_authority(manifest)
        controller_actor = str(authority["controller_actor"])
        worktree = Path(str(manifest["writer_worktree"]))
        base_head = str(candidate["base_head"])
        branch = str(manifest["writer_branch"])
        intent_preexisting = intent is not None
        current_head = _git_head(_run, worktree)
        if intent is not None:
            if (
                intent.get("controller_actor") != controller_actor
                or intent.get("integration_target") != branch
                or intent.get("integration_base_head") != base_head
            ):
                raise AgentWorkspaceError(
                    "immutable adoption intent differs from current controller authority"
                )
        if intent is None:
            _require_live_lane_binding(manifest, _run)
            live_snapshot = _adoption_candidate_snapshot(manifest, collection, candidate)
            git_tree_sha = _stage_candidate_for_adoption(
                manifest, collection, candidate,
                expected_worktree_sha256=live_snapshot["stage_worktree_sha256"],
            )
            commit_sha = _create_adoption_commit_object(
                manifest,
                candidate_id=candidate["candidate_id"],
                git_tree_sha=git_tree_sha,
            )
            intent = candidate_adoption.build_adoption_intent(
                candidate_manifest=candidate,
                verification_receipts=receipts,
                verification_summary=summary,
                controller_actor=controller_actor,
                integration_target=branch,
                expected_git_tree_sha=git_tree_sha,
                expected_commit_sha=commit_sha,
            )
            try:
                created = candidate_adoption.persist_adoption_intent(
                    paths["intent"],
                    intent,
                    candidate_manifest=candidate,
                    verification_receipts=receipts,
                    verification_summary=summary,
                )
                observed_intent = candidate_adoption.read_adoption_intent(
                    paths["intent"],
                    candidate_manifest=candidate,
                    verification_receipts=receipts,
                    verification_summary=summary,
                )
            except candidate_adoption.CandidateAdoptionError as exc:
                restore = _run(
                    worktree,
                    ["git", "reset", "--mixed", "--quiet", base_head],
                )
                if (
                    not isinstance(restore, dict)
                    or restore.get("returncode") != 0
                ):
                    raise AgentWorkspaceError(
                        "candidate adoption intent persistence failed and the "
                        "pre-effect index could not be restored"
                    ) from exc
                raise AgentWorkspaceError(
                    f"candidate adoption intent could not be persisted: {_error_summary(exc)}"
                ) from exc
            if observed_intent != intent:
                raise AgentWorkspaceError(
                    "candidate adoption intent readback differs from prepared effect"
                )
            manifest["adoption_intent"] = observed_intent
            _append_workspace_event(
                manifest,
                "candidate_adoption_intent_persisted",
                outcome="created" if created else "reused",
                evidence={
                    "candidate_id": candidate["candidate_id"],
                    "intent_sha256": intent["intent_sha256"],
                    "expected_commit_sha": intent["expected_commit_sha"],
                    "expected_git_tree_sha": intent["expected_git_tree_sha"],
                },
            )
            _write_manifest(manifest)
            current_head = _git_head(_run, worktree)
        elif current_head == base_head:
            _require_live_lane_binding(manifest, _run)
            _checked(
                _run,
                worktree,
                ["git", "reset", "--mixed", "--quiet", base_head],
                label="candidate adoption reconcile index reset",
            )
            live_snapshot = _adoption_candidate_snapshot(manifest, collection, candidate)
            observed_tree = _stage_candidate_for_adoption(
                manifest, collection, candidate,
                expected_worktree_sha256=live_snapshot["stage_worktree_sha256"],
            )
            if observed_tree != intent.get("expected_git_tree_sha"):
                return {
                    "workspace_id": identifier,
                    "state": "adoption_outcome_unknown",
                    "candidate_id": candidate["candidate_id"],
                    "reconcile_required": True,
                    "reason": "prepared_tree_drifted_from_immutable_intent",
                    "intent_sha256": intent["intent_sha256"],
                    "receipt_status": "blocked",
                }
        assert intent is not None
        try:
            _validate_prepared_adoption_commit(manifest, intent)
        except AgentWorkspaceError:
            return {
                "workspace_id": identifier,
                "state": "adoption_outcome_unknown",
                "candidate_id": candidate["candidate_id"],
                "reconcile_required": True,
                "reason": "prepared_commit_evidence_unavailable",
                "intent_sha256": intent["intent_sha256"],
                "receipt_status": "blocked",
            }
        expected_commit_sha = str(intent["expected_commit_sha"])
        current_head = _git_head(_run, worktree)
        update_result: dict[str, Any] | None = None
        if current_head == base_head:
            refreshed_authority = _require_adoption_lane_authority(manifest)
            if refreshed_authority != authority:
                raise AgentWorkspaceError(
                    "candidate adoption Work Lane authority changed before ref mutation"
                )
            update_result = _run(
                worktree,
                [
                    "git",
                    "update-ref",
                    f"refs/heads/{branch}",
                    expected_commit_sha,
                    base_head,
                ],
            )
            observed_head = _git_head(_run, worktree)
            if observed_head == base_head:
                return {
                    "workspace_id": identifier,
                    "state": "adoption_effect_not_applied",
                    "candidate_id": candidate["candidate_id"],
                    "intent_sha256": intent["intent_sha256"],
                    "update_returncode": (
                        update_result.get("returncode")
                        if isinstance(update_result, dict)
                        else None
                    ),
                    "retry_safe_after_readback": True,
                    "receipt_status": "blocked",
                }
            if observed_head != expected_commit_sha:
                return {
                    "workspace_id": identifier,
                    "state": "adoption_outcome_unknown",
                    "candidate_id": candidate["candidate_id"],
                    "intent_sha256": intent["intent_sha256"],
                    "observed_head": observed_head,
                    "reconcile_required": True,
                    "receipt_status": "blocked",
                }
        elif current_head != expected_commit_sha:
            return {
                "workspace_id": identifier,
                "state": "adoption_outcome_unknown",
                "candidate_id": candidate["candidate_id"],
                "intent_sha256": intent["intent_sha256"],
                "observed_head": current_head,
                "reconcile_required": True,
                "receipt_status": "blocked",
            }
        readback = _adoption_git_readback(manifest)
        try:
            return _persist_adoption_success(
                manifest,
                candidate=candidate,
                receipts=receipts,
                summary=summary,
                intent=intent,
                readback=readback,
                reconciled=(
                    intent_preexisting
                    or (
                        isinstance(update_result, dict)
                        and update_result.get("returncode") != 0
                    )
                ),
            )
        except candidate_adoption.CandidateAdoptionError as exc:
            return {
                "workspace_id": identifier,
                "state": "adoption_outcome_unknown",
                "candidate_id": candidate["candidate_id"],
                "intent_sha256": intent["intent_sha256"],
                "error": _error_summary(exc),
                "reconcile_required": True,
                "receipt_status": "blocked",
            }


def _bind_writer_handoff_attempt(
    manifest: dict[str, Any],
    *,
    attempts: list[dict[str, Any]],
    effective: dict[str, Any],
    previous_state: str,
    command: list[str],
    task_argv: list[str],
    public: dict[str, Any],
    output: Path,
    launch_nonce: str,
    reconciled: bool,
    actor: str = "operator_handoff",
    revision: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if actor not in {"operator_handoff", "candidate_revision"}:
        raise AgentWorkspaceError("writer attempt actor is invalid")
    command_sha = _sha256_json(command)
    record: dict[str, Any] = {
        "attempt": 2,
        "actor": actor,
        "task_id": public["task_id"],
        "command": command,
        "command_sha256": command_sha,
        "task_argv_sha256": _task_argv_sha256(task_argv),
        "receipt_path": str(output),
        "expected_base_head": manifest["expected_base_head"],
        "expected_branch": manifest["writer_branch"],
        "previous_task_id": effective["task_id"],
        "previous_state": previous_state,
        "started_at": _utc(),
        "start_reconciled": reconciled,
        "launch_nonce": launch_nonce,
        "launch_nonce_sha256": hashlib.sha256(launch_nonce.encode()).hexdigest(),
    }
    transition: dict[str, Any] | None = None
    if actor == "candidate_revision":
        if not isinstance(revision, dict):
            raise AgentWorkspaceError("candidate revision binding is missing")
        collection = revision.get("collection")
        candidate = revision.get("candidate")
        preimage_sha256 = revision.get("preimage_sha256")
        revision_request = revision.get("revision_request")
        revision_request_reference = revision.get("revision_request_reference")
        try:
            validated_revision_request = execution_plan.validate_revision_request(
                revision_request
            )
        except execution_plan.ExecutionPlanError as exc:
            raise AgentWorkspaceError(
                f"candidate RevisionRequest.v1 binding is invalid: {_error_summary(exc)}"
            ) from exc
        if (
            not isinstance(collection, dict)
            or not isinstance(candidate, dict)
            or not isinstance(preimage_sha256, str)
            or SHA256_RE.fullmatch(preimage_sha256) is None
            or candidate.get("round") != 1
            or collection.get("candidate_id") != candidate.get("candidate_id")
            or collection.get("diff_sha256") != preimage_sha256
            or validated_revision_request.get("candidate_id") != candidate.get("candidate_id")
            or validated_revision_request.get("collection_result_sha256")
            != collection.get("result_sha256")
            or validated_revision_request.get("verification_summary_sha256")
            != collection.get("verification_summary", {}).get("summary_sha256")
            or not isinstance(revision_request_reference, dict)
            or revision_request_reference.get("revision_request_id")
            != validated_revision_request.get("revision_request_id")
            or revision_request_reference.get("revision_request_sha256")
            != _sha256_json(validated_revision_request)
            or revision_request_reference.get("path")
            != str(_revision_request_receipt_path(manifest))
        ):
            raise AgentWorkspaceError("candidate revision binding is invalid")
        record.update(
            {
                "candidate_round": 1,
                "next_candidate_round": 2,
                "revision_candidate_id": candidate["candidate_id"],
                "revision_result_sha256": collection["result_sha256"],
                "revision_preimage_sha256": preimage_sha256,
                "revision_request_id": validated_revision_request["revision_request_id"],
                "revision_request_sha256": _sha256_json(validated_revision_request),
                "revision_request_path": str(_revision_request_receipt_path(manifest)),
            }
        )
    elif revision is not None:
        raise AgentWorkspaceError("failure handoff may not carry candidate revision binding")
    manifest["writer_attempts"] = [attempts[0], record]
    manifest["writer_final_attempt"] = 2
    if actor == "candidate_revision":
        assert isinstance(revision, dict)
        transition = _transition_to_candidate_revision(
            manifest,
            collection=revision["collection"],
            candidate=revision["candidate"],
            preimage_sha256=revision["preimage_sha256"],
            revision_request_reference=revision["revision_request_reference"],
        )
    lifecycle = manifest.get("checkout_lifecycle")
    if isinstance(lifecycle, dict):
        task_binding = dict(lifecycle.get("task") or {})
        original_task_id = task_binding.get("writer_task_id") or attempts[0].get("task_id")
        task_binding["writer_task_id"] = original_task_id
        task_binding["effective_writer_task_id"] = public["task_id"]
        task_binding["writer_attempt_task_ids"] = [original_task_id, public["task_id"]]
        lifecycle["task"] = task_binding
        lifecycle["updated_at_unix"] = _now()
        manifest["checkout_lifecycle"] = lifecycle
    intents = dict(manifest.get("task_start_intents", {}))
    intents.pop("writer_handoff", None)
    manifest["task_start_intents"] = intents
    if actor == "candidate_revision":
        event_type = (
            "candidate_revision_start_reconciled"
            if reconciled
            else "candidate_revision_started"
        )
        state = (
            "writer_revision_start_reconciled"
            if reconciled
            else "writer_revision_started"
        )
        operation = (
            "agent-workspace-candidate-revision-reconcile"
            if reconciled
            else "agent-workspace-candidate-revision"
        )
    else:
        event_type = "writer_handoff_start_reconciled" if reconciled else "writer_handoff_started"
        state = "writer_handoff_start_reconciled" if reconciled else "writer_handoff_started"
        operation = (
            "agent-workspace-writer-handoff-reconcile"
            if reconciled
            else "agent-workspace-writer-handoff"
        )
    evidence = {
        "attempt": 2,
        "actor": actor,
        "task_id": public["task_id"],
        "previous_task_id": effective["task_id"],
        "previous_state": previous_state,
        "command_sha256": command_sha,
        "task_argv_sha256": record["task_argv_sha256"],
    }
    if actor == "candidate_revision":
        evidence.update(
            {
                "candidate_round": 1,
                "next_candidate_round": 2,
                "revision_candidate_id": record["revision_candidate_id"],
                "revision_result_sha256": record["revision_result_sha256"],
                "revision_preimage_sha256": record["revision_preimage_sha256"],
                "revision_request_id": record["revision_request_id"],
                "revision_request_sha256": record["revision_request_sha256"],
            }
        )
    _append_workspace_event(
        manifest,
        event_type,
        role="writer",
        outcome="bound" if reconciled else "started",
        evidence=evidence,
    )
    _write_manifest(manifest)
    base._append_audit(
        {
            "timestamp_unix": _now(),
            "operation": operation,
            "workspace_id": manifest["workspace_id"],
            **evidence,
        }
    )
    return {
        "workspace_id": manifest["workspace_id"],
        "state": state,
        "attempt": 2,
        "task": public,
        "attempt_record": _writer_attempt_refs(manifest)[-1],
        "revision_transition": transition,
        "handoff_status": "reconciled" if reconciled else "passed",
    }

def _reconcile_writer_handoff_start(
    manifest: dict[str, Any],
    *,
    attempts: list[dict[str, Any]],
    effective: dict[str, Any],
    writer: dict[str, Any],
    command: list[str],
    intent: dict[str, Any],
) -> dict[str, Any]:
    del writer
    command_sha = _sha256_json(command)
    launch_nonce = intent.get("launch_nonce")
    kind = intent.get("kind")
    if kind == "candidate_revision":
        actor = "candidate_revision"
        dirty_preimage_sha256 = intent.get("revision_preimage_sha256")
    elif kind == "operator_handoff":
        actor = "operator_handoff"
        dirty_preimage_sha256 = None
    else:
        return {
            "workspace_id": manifest["workspace_id"],
            "state": "writer_handoff_start_intent_invalid",
            "handoff_status": "blocked",
            "reconcile_required": True,
        }
    if not isinstance(launch_nonce, str) or len(launch_nonce) != 24:
        return {
            "workspace_id": manifest["workspace_id"],
            "state": "writer_handoff_start_intent_invalid",
            "handoff_status": "blocked",
            "reconcile_required": True,
        }
    task_argv = _writer_task_argv(
        manifest,
        command=command,
        attempt=2,
        launch_nonce=launch_nonce,
        dirty_preimage_sha256=(
            dirty_preimage_sha256 if isinstance(dirty_preimage_sha256, str) else None
        ),
    )
    expected_task_argv_sha = _task_argv_sha256(task_argv)
    host = _bound_task_host(manifest)
    cwd = str(manifest["writer_worktree"])
    previous_state = intent.get("previous_state")
    previous_state_valid = (
        previous_state == "completed"
        if actor == "candidate_revision"
        else previous_state in WRITER_HANDOFF_TERMINAL_STATES
    )
    revision: dict[str, Any] | None = None
    revision_valid = actor != "candidate_revision"
    if actor == "candidate_revision":
        collection = manifest.get("collection")
        raw_candidate = collection.get("candidate_manifest") if isinstance(collection, dict) else None
        try:
            candidate = (
                candidate_verification.validate_candidate_manifest(raw_candidate)
                if isinstance(raw_candidate, dict)
                else None
            )
            revision_request, revision_request_reference = _read_revision_request(manifest)
        except (candidate_verification.CandidateVerificationError, AgentWorkspaceError):
            candidate = None
            revision_request = None
            revision_request_reference = None
        summary = (
            collection.get("verification_summary")
            if isinstance(collection, dict)
            and isinstance(collection.get("verification_summary"), dict)
            else None
        )
        revision_valid = bool(
            isinstance(collection, dict)
            and collection.get("state") == "complete"
            and _collection_integrity_status(manifest, collection).get("valid")
            and isinstance(candidate, dict)
            and candidate.get("round") == 1
            and intent.get("candidate_round") == 1
            and intent.get("next_candidate_round") == 2
            and intent.get("revision_candidate_id") == candidate.get("candidate_id")
            and intent.get("revision_result_sha256") == collection.get("result_sha256")
            and intent.get("revision_preimage_sha256") == collection.get("diff_sha256")
            and isinstance(dirty_preimage_sha256, str)
            and SHA256_RE.fullmatch(dirty_preimage_sha256) is not None
            and isinstance(summary, dict)
            and summary.get("outcome") == "NEEDS_CHANGE"
            and isinstance(revision_request, dict)
            and isinstance(revision_request_reference, dict)
            and revision_request.get("candidate_id") == candidate.get("candidate_id")
            and revision_request.get("collection_result_sha256")
            == collection.get("result_sha256")
            and revision_request.get("verification_summary_sha256")
            == summary.get("summary_sha256")
            and revision_request.get("findings_sha256") == summary.get("findings_sha256")
            and intent.get("revision_request_id")
            == revision_request.get("revision_request_id")
            and intent.get("revision_request_sha256")
            == revision_request_reference.get("revision_request_sha256")
            and intent.get("revision_request_path")
            == revision_request_reference.get("path")
        )
        if revision_valid:
            revision = {
                "collection": collection,
                "candidate": candidate,
                "preimage_sha256": dirty_preimage_sha256,
                "revision_request": revision_request,
                "revision_request_reference": {**revision_request_reference, "created": False},
            }
    if (
        intent.get("attempt") != 2
        or intent.get("command_sha256") != command_sha
        or intent.get("task_argv_sha256") != expected_task_argv_sha
        or intent.get("task_host") != host
        or intent.get("task_cwd") != cwd
        or intent.get("previous_task_id") != effective["task_id"]
        or not previous_state_valid
        or not revision_valid
        or intent.get("launch_nonce_sha256")
        != hashlib.sha256(launch_nonce.encode()).hexdigest()
    ):
        return {
            "workspace_id": manifest["workspace_id"],
            "state": "writer_handoff_start_intent_mismatch",
            "handoff_status": "blocked",
            "reconcile_required": True,
        }
    created_at_unix = intent.get("created_at_unix")
    if isinstance(created_at_unix, bool) or not isinstance(created_at_unix, int):
        return {
            "workspace_id": manifest["workspace_id"],
            "state": "writer_handoff_start_intent_invalid",
            "handoff_status": "blocked",
            "reconcile_required": True,
        }
    candidates: list[dict[str, Any]] = []
    cursor: str | None = None
    exhausted = False
    for _ in range(10):
        page = tasks.grabowski_task_list(limit=100, view="standard", cursor=cursor)
        page_tasks = page.get("tasks") if isinstance(page, dict) else None
        if not isinstance(page_tasks, list):
            return {
                "workspace_id": manifest["workspace_id"],
                "state": "writer_handoff_start_reconcile_unobservable",
                "handoff_status": "blocked",
                "reconcile_required": True,
            }
        for item in page_tasks:
            if not isinstance(item, dict):
                continue
            observed_created = item.get("created_at_unix")
            if (
                item.get("host") == host
                and item.get("cwd") == cwd
                and item.get("argv_sha256") == expected_task_argv_sha
                and isinstance(observed_created, int)
                and not isinstance(observed_created, bool)
                and observed_created >= created_at_unix - 2
            ):
                candidates.append(item)
        pagination = page.get("pagination") if isinstance(page, dict) else None
        has_more = bool(isinstance(pagination, dict) and pagination.get("has_more"))
        if not has_more:
            exhausted = True
            break
        oldest = min(
            (
                item.get("created_at_unix")
                for item in page_tasks
                if isinstance(item, dict)
                and isinstance(item.get("created_at_unix"), int)
                and not isinstance(item.get("created_at_unix"), bool)
            ),
            default=None,
        )
        if oldest is not None and oldest < created_at_unix - 2:
            exhausted = True
            break
        cursor = pagination.get("next_cursor") if isinstance(pagination, dict) else None
        if not isinstance(cursor, str) or not cursor:
            break
    unique = {
        str(item.get("task_id")): item
        for item in candidates
        if isinstance(item.get("task_id"), str)
    }
    if len(unique) != 1:
        if not unique and exhausted and _now() - created_at_unix >= 10:
            intents = dict(manifest.get("task_start_intents", {}))
            intent_sha256 = _sha256_json(intent)
            intents.pop("writer_handoff", None)
            manifest["task_start_intents"] = intents
            _append_workspace_event(
                manifest,
                "writer_handoff_start_absent",
                role="writer",
                outcome="intent_cleared",
                evidence={
                    "attempt": 2,
                    "actor": actor,
                    "intent_sha256": intent_sha256,
                    "task_argv_sha256": expected_task_argv_sha,
                    "scan_exhausted": True,
                    "candidate_count": 0,
                },
            )
            _write_manifest(manifest)
            base._append_audit(
                {
                    "timestamp_unix": _now(),
                    "operation": "agent-workspace-writer-handoff-start-absent",
                    "workspace_id": manifest["workspace_id"],
                    "attempt": 2,
                    "actor": actor,
                    "intent_sha256": intent_sha256,
                    "task_argv_sha256": expected_task_argv_sha,
                }
            )
            return {
                "workspace_id": manifest["workspace_id"],
                "state": "writer_handoff_start_absent_intent_cleared",
                "scan_exhausted": True,
                "handoff_status": "aborted",
                "reconcile_required": False,
                "retry_allowed_on_new_call": True,
            }
        return {
            "workspace_id": manifest["workspace_id"],
            "state": (
                "writer_handoff_start_unresolved"
                if not unique
                else "writer_handoff_start_ambiguous"
            ),
            "candidate_task_ids": sorted(unique),
            "scan_exhausted": exhausted,
            "handoff_status": "blocked",
            "reconcile_required": True,
        }
    candidate_task = next(iter(unique.values()))
    public = _validate_started_task(
        candidate_task,
        role="writer",
        expected_host=host,
        expected_argv=task_argv,
        expected_cwd=cwd,
    )
    return _bind_writer_handoff_attempt(
        manifest,
        attempts=attempts,
        effective=effective,
        previous_state=str(previous_state),
        command=command,
        task_argv=task_argv,
        public=public,
        output=_role_receipt_path(manifest, "writer", attempt=2),
        launch_nonce=launch_nonce,
        reconciled=True,
        actor=actor,
        revision=revision,
    )


def _candidate_revision_handoff(
    manifest: dict[str, Any],
    *,
    attempts: list[dict[str, Any]],
    effective: dict[str, Any],
    command: list[str],
) -> dict[str, Any]:
    identifier = str(manifest["workspace_id"])
    command_sha = _sha256_json(command)
    intents_value = manifest.get("task_start_intents", {})
    if not isinstance(intents_value, dict):
        return {
            "workspace_id": identifier,
            "state": "writer_handoff_start_intents_invalid",
            "handoff_status": "blocked",
            "reconcile_required": True,
        }
    existing_intent = intents_value.get("writer_handoff")
    writer = _task_public(str(effective["task_id"]))
    if existing_intent is not None:
        if not isinstance(existing_intent, dict):
            return {
                "workspace_id": identifier,
                "state": "writer_handoff_start_intent_invalid",
                "handoff_status": "blocked",
                "reconcile_required": True,
            }
        return _reconcile_writer_handoff_start(
            manifest,
            attempts=attempts,
            effective=effective,
            writer=writer,
            command=command,
            intent=existing_intent,
        )
    try:
        collection, candidate, _receipts, summary, snapshot = (
            _revision_collection_evidence(manifest)
        )
    except Exception as exc:
        return {
            "workspace_id": identifier,
            "state": "candidate_revision_blocked",
            "error": _error_summary(exc),
            "handoff_status": "blocked",
        }
    preflight = _role_toolchain_preflight(manifest, "writer", command)
    _append_workspace_event(
        manifest,
        "role_preflight",
        role="writer",
        outcome="passed" if preflight["passed"] else "environment_failure",
        evidence={
            "command_sha256": preflight.get("command_sha256"),
            "failure_classification": preflight.get("failure_classification"),
            "candidate_revision": True,
            "candidate_id": candidate["candidate_id"],
            "attempt_consumed": False,
        },
    )
    if not preflight["passed"]:
        blocks_value = manifest.get("writer_handoff_preflight_blocks", [])
        if not isinstance(blocks_value, list) or any(
            not isinstance(item, dict) for item in blocks_value
        ):
            return {
                "workspace_id": identifier,
                "state": "writer_handoff_preflight_history_invalid",
                "attempt_consumed": False,
                "handoff_status": "blocked",
            }
        blocks = [
            *blocks_value,
            {
                **preflight,
                "candidate_revision": True,
                "candidate_id": candidate["candidate_id"],
                "attempt_consumed": False,
                "proposed_attempt": 2,
            },
        ][-MAX_WRITER_HANDOFF_PREFLIGHT_BLOCKS:]
        manifest["writer_handoff_preflight_blocks"] = blocks
        _write_manifest(manifest)
        return {
            "workspace_id": identifier,
            "state": "writer_toolchain_preflight_failed",
            "preflight": preflight,
            "attempt_consumed": False,
            "candidate_revision": True,
            "handoff_status": "blocked",
        }
    try:
        re_collection, re_candidate, _re_receipts, re_summary, re_snapshot = (
            _revision_collection_evidence(manifest)
        )
    except Exception as exc:
        _append_workspace_event(
            manifest,
            "candidate_revision_revalidation",
            role="writer",
            outcome="blocked",
            evidence={
                "candidate_id": candidate["candidate_id"],
                "command_sha256": command_sha,
                "error": _error_summary(exc),
            },
        )
        _write_manifest(manifest)
        return {
            "workspace_id": identifier,
            "state": "candidate_revision_revalidation_blocked",
            "error": _error_summary(exc),
            "handoff_status": "blocked",
        }
    if (
        re_candidate.get("candidate_id") != candidate.get("candidate_id")
        or re_collection.get("result_sha256") != collection.get("result_sha256")
        or re_snapshot.get("diff_sha256") != snapshot.get("diff_sha256")
        or re_summary.get("outcome") != summary.get("outcome")
    ):
        return {
            "workspace_id": identifier,
            "state": "candidate_revision_revalidation_drifted",
            "handoff_status": "blocked",
        }
    lane_status = _require_live_lane_binding(manifest, _run)
    _append_workspace_event(
        manifest,
        "writer_handoff_lane_authority_revalidated",
        role="writer",
        outcome="preserved_lane_owned",
        evidence={
            "attempt": 2,
            "candidate_revision": True,
            "lane_id": lane_status.get("lane_id"),
            "lane_receipt_sha256": lane_status.get("receipt_sha256"),
        },
    )
    try:
        revision_request, revision_request_reference = _persist_revision_request(
            manifest,
            collection=re_collection,
            candidate=re_candidate,
            summary=re_summary,
        )
    except Exception as exc:
        _append_workspace_event(
            manifest,
            "candidate_revision_request",
            role="writer",
            outcome="blocked",
            evidence={
                "candidate_id": re_candidate["candidate_id"],
                "result_sha256": re_collection["result_sha256"],
                "error": _error_summary(exc),
            },
        )
        _write_manifest(manifest)
        return {
            "workspace_id": identifier,
            "state": "candidate_revision_request_blocked",
            "error": _error_summary(exc),
            "handoff_status": "blocked",
        }
    output = _role_receipt_path(manifest, "writer", attempt=2)
    if os.path.lexists(output):
        return {
            "workspace_id": identifier,
            "state": "writer_handoff_receipt_already_exists",
            "receipt_path": str(output),
            "handoff_status": "blocked",
        }
    preimage_sha256 = str(re_collection["diff_sha256"])
    launch_nonce = hashlib.sha256(
        f"{identifier}:writer:revision:{time.time_ns()}".encode()
    ).hexdigest()[:24]
    task_argv = _writer_task_argv(
        manifest,
        command=command,
        attempt=2,
        launch_nonce=launch_nonce,
        dirty_preimage_sha256=preimage_sha256,
    )
    host = _bound_task_host(manifest)
    cwd = str(manifest["writer_worktree"])
    intent = {
        "role": "writer",
        "kind": "candidate_revision",
        "attempt": 2,
        "created_at": _utc(),
        "created_at_unix": _now(),
        "nonce": hashlib.sha256(
            f"{identifier}:writer:revision-intent:{time.time_ns()}".encode()
        ).hexdigest()[:24],
        "launch_nonce": launch_nonce,
        "launch_nonce_sha256": hashlib.sha256(launch_nonce.encode()).hexdigest(),
        "previous_task_id": effective["task_id"],
        "previous_state": "completed",
        "candidate_round": 1,
        "next_candidate_round": 2,
        "revision_candidate_id": re_candidate["candidate_id"],
        "revision_result_sha256": re_collection["result_sha256"],
        "revision_preimage_sha256": preimage_sha256,
        "revision_request_id": revision_request["revision_request_id"],
        "revision_request_sha256": revision_request_reference["revision_request_sha256"],
        "revision_request_path": revision_request_reference["path"],
        "command_sha256": command_sha,
        "task_argv_sha256": _task_argv_sha256(task_argv),
        "task_host": host,
        "task_cwd": cwd,
    }
    intents = dict(manifest.get("task_start_intents", {}))
    intents["writer_handoff"] = intent
    manifest["task_start_intents"] = intents
    _append_workspace_event(
        manifest,
        "candidate_revision_start_intent",
        role="writer",
        outcome="persisted",
        evidence={
            "attempt": 2,
            "candidate_id": re_candidate["candidate_id"],
            "result_sha256": re_collection["result_sha256"],
            "preimage_sha256": preimage_sha256,
            "revision_request_id": revision_request["revision_request_id"],
            "revision_request_sha256": revision_request_reference["revision_request_sha256"],
            "command_sha256": command_sha,
            "task_argv_sha256": intent["task_argv_sha256"],
        },
    )
    _write_manifest(manifest)
    started = tasks.grabowski_task_start(
        host=host,
        argv=task_argv,
        cwd=cwd,
        runtime_seconds=int(manifest["resources"]["runtime_seconds"]),
        resume_policy="never",
        cpu_weight=100,
        io_weight=100,
        memory_max_bytes=manifest["resources"]["memory_max_bytes"],
        resource_keys=None,
        chronik_outbox=True,
    )
    public = _validate_started_task(
        started.get("task") if isinstance(started, dict) else None,
        role="writer",
        expected_host=host,
        expected_argv=task_argv,
        expected_cwd=cwd,
    )
    return _bind_writer_handoff_attempt(
        manifest,
        attempts=attempts,
        effective=effective,
        previous_state="completed",
        command=command,
        task_argv=task_argv,
        public=public,
        output=output,
        launch_nonce=launch_nonce,
        reconciled=False,
        actor="candidate_revision",
        revision={
            "collection": re_collection,
            "candidate": re_candidate,
            "preimage_sha256": preimage_sha256,
            "revision_request": revision_request,
            "revision_request_reference": revision_request_reference,
        },
    )


@mcp.tool(name="grabowski_agent_workspace_writer_handoff", annotations=MUTATING)
def grabowski_agent_workspace_writer_handoff(workspace_id: str, replacement_argv: list[str]) -> dict[str, Any]:
    """Start one bounded writer attempt after terminal failure or one verified NEEDS_CHANGE Candidate."""
    operator._require_operator_mutation("durable_job")
    operator._require_operator_mutation("git_cli")
    operator._require_operator_capability("resource_lease")
    identifier = _required_string(workspace_id, "workspace_id", max_length=80)
    with _lock(identifier):
        manifest = _manifest(identifier)
        if _lane_backed(manifest):
            _require_live_lane_binding(manifest, _run)
        else:
            operator._require_operator_mutation("resource_lease")
        command = _role_argv(replacement_argv, "replacement_argv", cwd=Path(str(manifest["writer_worktree"])))
        command_sha = _sha256_json(command)
        try:
            attempts = _writer_attempts(manifest)
            final = _writer_final_attempt(manifest)
            effective = _effective_writer_attempt(manifest)
        except Exception as exc:
            return {"workspace_id": identifier, "state": "writer_attempt_binding_invalid", "error": _error_summary(exc), "handoff_status": "blocked"}
        if final > 1:
            if (
                final == 2
                and effective.get("actor") in {"operator_handoff", "candidate_revision"}
                and effective.get("command_sha256") == command_sha
            ):
                writer = _task_public(str(effective["task_id"]))
                binding_reasons = _writer_task_binding_reasons(
                    manifest, effective, writer
                )
                if binding_reasons:
                    return {
                        "workspace_id": identifier,
                        "state": "writer_handoff_task_binding_mismatch",
                        "attempt": 2,
                        "task": writer,
                        "binding_reasons": binding_reasons,
                        "handoff_status": "blocked",
                    }
                return {
                    "workspace_id": identifier,
                    "state": (
                        "writer_revision_already_started"
                        if effective.get("actor") == "candidate_revision"
                        else "writer_handoff_already_started"
                    ),
                    "attempt": 2,
                    "task": writer,
                    "attempt_record": _writer_attempt_refs(manifest)[-1],
                    "handoff_status": "idempotent",
                }
            return {
                "workspace_id": identifier,
                "state": "writer_handoff_limit_reached",
                "handoff_status": "blocked",
            }
        collection_value = manifest.get("collection")
        if isinstance(collection_value, dict) and collection_value.get("state") == "complete":
            return _candidate_revision_handoff(
                manifest,
                attempts=attempts,
                effective=effective,
                command=command,
            )
        writer = _task_public(str(effective["task_id"]))
        intents_value = manifest.get("task_start_intents", {})
        if not isinstance(intents_value, dict):
            return {"workspace_id": identifier, "state": "writer_handoff_start_intents_invalid", "handoff_status": "blocked", "reconcile_required": True}
        existing_intent = intents_value.get("writer_handoff")
        if existing_intent is not None:
            if not isinstance(existing_intent, dict):
                return {"workspace_id": identifier, "state": "writer_handoff_start_intent_invalid", "handoff_status": "blocked", "reconcile_required": True}
            return _reconcile_writer_handoff_start(
                manifest,
                attempts=attempts,
                effective=effective,
                writer=writer,
                command=command,
                intent=existing_intent,
            )
        try:
            snapshot = _git_snapshot(manifest, _run)
            eligibility = _writer_handoff_eligibility(
                manifest, writer, snapshot, read_only=False
            )
        except Exception as exc:
            return {"workspace_id": identifier, "state": "writer_handoff_unobservable", "error": _error_summary(exc), "handoff_status": "blocked"}
        if not eligibility["eligible"]:
            return {"workspace_id": identifier, "state": "writer_handoff_blocked", "writer_handoff": eligibility, "writer_task": writer, "handoff_status": "blocked"}
        preflight = _role_toolchain_preflight(manifest, "writer", command)
        _append_workspace_event(
            manifest,
            "role_preflight",
            role="writer",
            outcome="passed" if preflight["passed"] else "environment_failure",
            evidence={
                "command_sha256": preflight.get("command_sha256"),
                "failure_classification": preflight.get("failure_classification"),
                "writer_handoff": True,
                "attempt_consumed": False,
            },
        )
        if not preflight["passed"]:
            blocks_value = manifest.get("writer_handoff_preflight_blocks", [])
            if not isinstance(blocks_value, list) or any(
                not isinstance(item, dict) for item in blocks_value
            ):
                return {
                    "workspace_id": identifier,
                    "state": "writer_handoff_preflight_history_invalid",
                    "attempt_consumed": False,
                    "handoff_status": "blocked",
                }
            blocks = [
                *blocks_value,
                {**preflight, "attempt_consumed": False, "proposed_attempt": 2},
            ][-MAX_WRITER_HANDOFF_PREFLIGHT_BLOCKS:]
            manifest["writer_handoff_preflight_blocks"] = blocks
            _write_manifest(manifest)
            return {"workspace_id": identifier, "state": "writer_toolchain_preflight_failed", "preflight": preflight, "attempt_consumed": False, "handoff_status": "blocked"}
        revalidated_writer = _task_public(str(effective["task_id"]))
        revalidated_snapshot = _git_snapshot(manifest, _run)
        revalidated = _writer_handoff_eligibility(
            manifest, revalidated_writer, revalidated_snapshot, read_only=False
        )
        if not revalidated["eligible"]:
            _append_workspace_event(
                manifest,
                "writer_handoff_revalidation",
                role="writer",
                outcome="blocked",
                evidence={
                    "attempt": 2,
                    "command_sha256": command_sha,
                    "reasons": list(revalidated["reasons"]),
                },
            )
            _write_manifest(manifest)
            return {
                "workspace_id": identifier,
                "state": "writer_handoff_revalidation_blocked",
                "writer_handoff": revalidated,
                "handoff_status": "blocked",
            }
        resources_value = manifest["resources"]
        if _lane_backed(manifest):
            lane_status = _require_live_lane_binding(manifest, _run)
            _append_workspace_event(
                manifest,
                "writer_handoff_lane_authority_revalidated",
                role="writer",
                outcome="preserved_lane_owned",
                evidence={
                    "attempt": 2,
                    "lane_id": lane_status.get("lane_id"),
                    "lane_receipt_sha256": lane_status.get("receipt_sha256"),
                },
            )
        else:
            renewed = resources.renew_resources(
                str(resources_value["owner_id"]),
                list(resources_value["lease_keys"]),
                ttl_seconds=min(
                    resources.MAX_TTL_SECONDS,
                    int(resources_value["runtime_seconds"]) + 900,
                ),
            )
            _append_workspace_event(
                manifest,
                "writer_handoff_leases_renewed",
                role="writer",
                outcome="renewed",
                evidence={
                    "attempt": 2,
                    "expires_at_unix": renewed.get("expires_at_unix"),
                    "lease_count": len(renewed.get("leases", [])),
                },
            )
        output = _role_receipt_path(manifest, "writer", attempt=2)
        if os.path.lexists(output):
            return {"workspace_id": identifier, "state": "writer_handoff_receipt_already_exists", "receipt_path": str(output), "handoff_status": "blocked"}
        launch_nonce = hashlib.sha256(
            f"{identifier}:writer:handoff:{time.time_ns()}".encode()
        ).hexdigest()[:24]
        task_argv = _writer_task_argv(
            manifest,
            command=command,
            attempt=2,
            launch_nonce=launch_nonce,
        )
        host = _bound_task_host(manifest)
        cwd = str(manifest["writer_worktree"])
        intent = {
            "role": "writer", "kind": "operator_handoff", "attempt": 2, "created_at": _utc(),
            "created_at_unix": _now(),
            "nonce": hashlib.sha256(f"{identifier}:writer:intent:{time.time_ns()}".encode()).hexdigest()[:24],
            "launch_nonce": launch_nonce,
            "launch_nonce_sha256": hashlib.sha256(launch_nonce.encode()).hexdigest(),
            "previous_task_id": effective["task_id"], "previous_state": revalidated_writer.get("state"),
            "command_sha256": command_sha, "task_argv_sha256": _task_argv_sha256(task_argv),
            "task_host": host, "task_cwd": cwd,
        }
        intents = dict(manifest.get("task_start_intents", {}))
        intents["writer_handoff"] = intent
        manifest["task_start_intents"] = intents
        _append_workspace_event(
            manifest,
            "writer_handoff_start_intent",
            role="writer",
            outcome="persisted",
            evidence={
                "attempt": 2,
                "previous_task_id": effective["task_id"],
                "previous_state": revalidated_writer.get("state"),
                "command_sha256": command_sha,
                "task_argv_sha256": intent["task_argv_sha256"],
            },
        )
        _write_manifest(manifest)
        started = tasks.grabowski_task_start(
            host=host, argv=task_argv, cwd=cwd,
            runtime_seconds=int(manifest["resources"]["runtime_seconds"]), resume_policy="never",
            cpu_weight=100, io_weight=100, memory_max_bytes=manifest["resources"]["memory_max_bytes"],
            resource_keys=None, chronik_outbox=True,
        )
        public = _validate_started_task(started.get("task") if isinstance(started, dict) else None, role="writer", expected_host=host, expected_argv=task_argv, expected_cwd=cwd)
        return _bind_writer_handoff_attempt(
            manifest,
            attempts=attempts,
            effective=effective,
            previous_state=str(revalidated_writer["state"]),
            command=command,
            task_argv=task_argv,
            public=public,
            output=output,
            launch_nonce=launch_nonce,
            reconciled=False,
        )


@mcp.tool(name="grabowski_agent_workspace_role_retry", annotations=MUTATING)
def grabowski_agent_workspace_role_retry(
    workspace_id: str,
    role: str,
    replacement_argv: list[str],
) -> dict[str, Any]:
    """Retry one collected-but-not-closed read-only role once with an explicit replacement command bound to the frozen writer snapshot."""
    operator._require_operator_mutation("durable_job")
    operator._require_operator_mutation("git_cli")
    identifier = _required_string(workspace_id, "workspace_id", max_length=80)
    role_name = _required_string(role, "role", max_length=16)
    if role_name not in READ_ONLY_ROLES:
        raise AgentWorkspaceError(f"role_retry supports only {sorted(READ_ONLY_ROLES)}; writer may never be retried")
    with _lock(identifier):
        manifest = _manifest(identifier)
        _require_live_lane_binding(manifest, _run)
        _append_workspace_event(manifest, "retry_decision", role=role_name, outcome="requested")
        _write_manifest(manifest)
        if manifest.get("creation_state") != "ready":
            raise AgentWorkspaceError("workspace creation is incomplete: creation_state_not_ready")
        if manifest.get("close_receipt") is not None:
            return {
                "workspace_id": identifier,
                "role": role_name,
                "state": "workspace_closed",
                "retry_status": "blocked",
            }
        frozen = manifest.get("frozen_writer")
        if not isinstance(frozen, dict):
            return {
                "workspace_id": identifier,
                "role": role_name,
                "state": "not_collected",
                "retry_status": "blocked",
            }
        worktree = Path(str(manifest["writer_worktree"]))
        command = _role_argv(replacement_argv, "replacement_argv", cwd=worktree)
        catalogue_fallback_selected = False
        if (
            role_name == "review"
            and manifest.get("commands", {}).get("review")
            == list(CONTROLLER_SELF_REVIEW_PENDING_ARGV)
        ):
            # Optional explicit recovery via an actual pinned review-only
            # catalogue model. Never let a caller's Python one-liner claim
            # controller self-review PASS. A native first-party Candidate
            # proof still needs its own authenticated signed handoff.
            from grabowski_decision_reviews import _review_route_evidence
            from grabowski_self_review_producer import candidate_review_batch, verify_candidate_review_command
            first_party_batch = candidate_review_batch(command)
            if first_party_batch is not None:
                verify_candidate_review_command(command, repository=worktree)
                from grabowski_self_review_producer import _load_plan
                if _load_plan(first_party_batch)["binding"]["candidate_binding"]["workspace_id"] != identifier:
                    raise AgentWorkspaceError("Candidate review workspace replay")
                manifest["first_party_candidate_review_batch"] = first_party_batch
            elif _review_route_evidence(command) is None:
                return {
                    "workspace_id": identifier,
                    "role": role_name,
                    "state": "authentic_review_route_required",
                    "retry_status": "blocked",
                    "review_task_started": False,
                }
            else:
                from grabowski_self_review_producer import assert_candidate_review_history
                assert_candidate_review_history(identifier)
                catalogue_fallback_selected = True
        start_intent = _role_start_intent_classification(manifest, role_name)
        if start_intent is not None:
            classification, detail = start_intent
            return {
                "workspace_id": identifier,
                "role": role_name,
                "state": classification,
                **detail,
                "retry_status": "blocked",
            }
        live = _git_snapshot(manifest, _run)
        if (
            live["writer_head"] != frozen.get("writer_head")
            or live["diff_sha256"] != frozen.get("diff_sha256")
            or live["dirty"] != frozen.get("dirty")
        ):
            return {
                "workspace_id": identifier,
                "role": role_name,
                "state": "binding_drift",
                "snapshot": live,
                "frozen_writer": {
                    "writer_head": frozen.get("writer_head"),
                    "diff_sha256": frozen.get("diff_sha256"),
                    "dirty": frozen.get("dirty"),
                },
                "retry_status": "blocked",
            }
        classification, detail = _role_retry_classification(manifest, role_name, frozen)
        if classification != "eligible":
            return {
                "workspace_id": identifier,
                "role": role_name,
                "state": classification,
                **detail,
                "retry_status": "blocked",
            }
        role_retry_state, retry_state_error = _role_retry_state(manifest, role_name)
        if retry_state_error is not None or role_retry_state is None:
            return {
                "workspace_id": identifier,
                "role": role_name,
                "state": "retry_state_invalid",
                "error": retry_state_error,
                "retry_status": "blocked",
            }
        retries = dict(manifest.get("role_retries", {}))
        if _role_recovery_attempts_used(manifest, role_name, role_retry_state) >= MAX_ROLE_RETRIES:
            return {
                "workspace_id": identifier,
                "role": role_name,
                "state": "retry_limit_reached",
                "max_retries": MAX_ROLE_RETRIES,
                "retry_status": "blocked",
            }
        previous_task_id = manifest["tasks"].get(role_name)
        previous_attempt = _role_final_attempt(manifest, role_name) if previous_task_id is not None else 0
        attempt_number = previous_attempt + 1
        preflight = _role_toolchain_preflight(manifest, role_name, command)
        _append_workspace_event(
            manifest, "role_preflight", role=role_name,
            outcome="passed" if preflight["passed"] else "environment_failure",
            evidence={"command_sha256": preflight.get("command_sha256"), "failure_classification": preflight.get("failure_classification"), "retry": True},
        )
        if not preflight["passed"]:
            blocks = dict(manifest.get("role_preflight_blocks", {}))
            role_blocks = list(blocks.get(role_name, []))
            role_blocks.append(
                {
                    **preflight,
                    "attempt": None,
                    "attempt_consumed": False,
                    "proposed_attempt": attempt_number,
                    "source": "retry",
                }
            )
            blocks[role_name] = role_blocks
            manifest["role_preflight_blocks"] = blocks
            _write_manifest(manifest)
            return {
                "workspace_id": identifier,
                "role": role_name,
                "state": "role_toolchain_preflight_failed",
                "preflight": preflight,
                "attempt": None,
                "attempt_consumed": False,
                "proposed_attempt": attempt_number,
                "retry_status": "blocked",
            }
        previous_receipt = _role_receipt(manifest, role_name) if previous_task_id is not None else None
        previous_receipt_sha256 = (
            previous_receipt.get("receipt_sha256") if isinstance(previous_receipt, dict) else None
        )
        old_command_sha256 = _expected_role_argv_sha256(manifest, role_name)
        new_command_sha256 = _sha256_json(command)
        output_path = _role_receipt_path(manifest, role_name, attempt=attempt_number)
        try:
            output_path.lstat()
        except FileNotFoundError:
            attempt_receipt_exists = False
        else:
            attempt_receipt_exists = True
        if attempt_receipt_exists:
            return {
                "workspace_id": identifier,
                "role": role_name,
                "state": "attempt_receipt_already_exists",
                "attempt": attempt_number,
                "receipt_path": str(output_path),
                "retry_status": "blocked",
            }
        task_argv = _role_task_argv(
            manifest,
            role_name,
            str(frozen["writer_head"]),
            str(frozen["diff_sha256"]),
            bool(frozen["dirty"]),
            command=command,
            output_path=output_path,
        )
        cwd = str(manifest["writer_worktree"])
        host = _bound_task_host(manifest)
        attempt_preflights = dict(manifest.get("role_attempt_preflights", {}))
        role_attempt_preflights_value = attempt_preflights.get(role_name, {})
        if not isinstance(role_attempt_preflights_value, dict):
            raise AgentWorkspaceError(
                f"{role_name} role_attempt_preflights must be an object"
            )
        role_attempt_preflights = dict(role_attempt_preflights_value)
        attempt_key = str(attempt_number)
        existing_attempt_preflight = role_attempt_preflights.get(attempt_key)
        if existing_attempt_preflight is not None and existing_attempt_preflight != preflight:
            raise AgentWorkspaceError(
                f"{role_name} verifier attempt {attempt_number} preflight changed"
            )
        role_attempt_preflights[attempt_key] = preflight
        attempt_preflights[role_name] = role_attempt_preflights
        manifest["role_attempt_preflights"] = attempt_preflights
        intents = dict(manifest.get("task_start_intents", {}))
        intents[role_name] = {
            "role": role_name,
            "kind": "retry",
            "attempt": attempt_number,
            "created_at": _utc(),
            "nonce": hashlib.sha256(
                f"{identifier}:{role_name}:retry:{attempt_number}:{time.time_ns()}".encode("utf-8")
            ).hexdigest()[:24],
            "writer_head": frozen["writer_head"],
            "diff_sha256": frozen["diff_sha256"],
            "dirty": frozen["dirty"],
            "command_sha256": new_command_sha256,
            "task_argv_sha256": _task_argv_sha256(task_argv),
            "task_host": host,
            "task_cwd": cwd,
        }
        manifest["task_start_intents"] = intents
        _write_manifest(manifest)
        started = tasks.grabowski_task_start(
            host=host,
            argv=task_argv,
            cwd=cwd,
            runtime_seconds=int(manifest["resources"]["runtime_seconds"]),
            resume_policy="never",
            cpu_weight=100,
            io_weight=100,
            memory_max_bytes=manifest["resources"]["memory_max_bytes"],
            resource_keys=None,
            chronik_outbox=True,
        )
        public = started.get("task") if isinstance(started, dict) else None
        public = _validate_started_task(
            public,
            role=role_name,
            expected_host=host,
            expected_argv=task_argv,
            expected_cwd=cwd,
        )
        if catalogue_fallback_selected:
            # The accepted catalogue task replaces an abandoned first-party
            # verifier; source-bound signed REJECT history remains enforced.
            manifest.pop("first_party_candidate_review_batch", None)
        intents = dict(manifest.get("task_start_intents", {}))
        intents.pop(role_name, None)
        manifest["task_start_intents"] = intents
        tasks_map = dict(manifest["tasks"])
        tasks_map[role_name] = public["task_id"]
        manifest["tasks"] = tasks_map
        final_attempts = dict(manifest.get("role_final_attempt", {}))
        final_attempts[role_name] = attempt_number
        manifest["role_final_attempt"] = final_attempts
        previous_failure_classification = detail.get("prior_failure_classification")
        retry_reason = (
            "toolchain_preflight_blocked"
            if previous_failure_classification == "toolchain_preflight_blocked"
            else "controller_self_review_optional_role_handoff"
            if previous_failure_classification == "controller_self_review_pending"
            else "terminal_environment_toolchain_failure"
        )
        attempt_record = {
            "attempt": attempt_number,
            "created_at": _utc(),
            "retry_reason": retry_reason,
            "previous_failure_classification": previous_failure_classification,
            "previous_task_id": previous_task_id,
            "previous_receipt_sha256": previous_receipt_sha256,
            "old_command_sha256": old_command_sha256,
            "new_command_sha256": new_command_sha256,
            "new_task_id": public["task_id"],
            "selected_final_attempt": attempt_number,
        }
        # Every concrete attempt retains its exact replacement-command hash,
        # even when the initial pending handoff costs no recovery allowance.
        role_retry_state["count"] += 1
        role_retry_state["attempts"] = [*role_retry_state["attempts"], attempt_record]
        retries[role_name] = role_retry_state
        manifest["role_retries"] = retries
        _append_workspace_event(
            manifest, "role_retry_started", role=role_name, outcome="started",
            evidence={"attempt": attempt_number, "new_task_id": public["task_id"], "previous_failure_classification": previous_failure_classification, "old_command_sha256": old_command_sha256, "new_command_sha256": new_command_sha256},
        )
        _write_manifest(manifest)
        base._append_audit(
            {
                "timestamp_unix": _now(),
                "operation": "agent-workspace-role-retry",
                "workspace_id": identifier,
                "role": role_name,
                "attempt": attempt_number,
                "new_task_id": public["task_id"],
                "retry_reason": retry_reason,
                "previous_failure_classification": previous_failure_classification,
                "old_command_sha256": old_command_sha256,
                "new_command_sha256": new_command_sha256,
            }
        )
        return {
            "workspace_id": identifier,
            "role": role_name,
            "state": "retry_started",
            "attempt": attempt_number,
            "task": public,
            "attempt_record": attempt_record,
            "retry_status": "passed",
        }


@mcp.tool(name="grabowski_agent_workspace_close", annotations=MUTATING)
def grabowski_agent_workspace_close(
    workspace_id: str,
    expected_head: str,
    expected_diff_sha256: str,
    expected_result_sha256: str,
    cancel_running: bool = False,
    remove_tmux_session: bool = True,
    abandon_failed_roles: bool = False,
) -> dict[str, Any]:
    """Close one collected workspace without deleting its writer worktree or branch."""
    operator._require_operator_mutation("durable_job")
    operator._require_operator_mutation("tmux_interaction")
    operator._require_operator_capability("resource_lease")
    identifier = _required_string(workspace_id, "workspace_id", max_length=80)
    head = _required_string(expected_head, "expected_head", max_length=40).lower()
    diff_sha = _required_string(expected_diff_sha256, "expected_diff_sha256", max_length=64).lower()
    result_sha = _required_string(expected_result_sha256, "expected_result_sha256", max_length=64).lower()
    if SHA40_RE.fullmatch(head) is None or SHA256_RE.fullmatch(diff_sha) is None or SHA256_RE.fullmatch(result_sha) is None:
        raise AgentWorkspaceError("close bindings must be canonical hashes")
    with _lock(identifier):
        manifest = _manifest(identifier)
        lane_mode = _lane_backed(manifest)
        if not lane_mode:
            operator._require_operator_mutation("resource_lease")
        elif not isinstance(manifest.get("close_receipt"), dict):
            _require_live_lane_binding(manifest, _run)
        _append_workspace_event(
            manifest, "close_requested", outcome="requested",
            evidence={"expected_head": head, "expected_diff_sha256": diff_sha, "expected_result_sha256": result_sha, "abandon_failed_roles": abandon_failed_roles},
        )
        _write_manifest(manifest)
        if manifest.get("creation_state") != "ready":
            raise AgentWorkspaceError(
                "workspace creation is incomplete: creation_state_not_ready"
            )
        existing = manifest.get("close_receipt")
        if isinstance(existing, dict):
            if not _close_integrity_status(manifest, existing)["valid"]:
                raise AgentWorkspaceError("existing close receipt integrity is invalid")
            if existing.get("expected_head") != head or existing.get("expected_diff_sha256") != diff_sha or existing.get("expected_result_sha256") != result_sha:
                raise AgentWorkspaceError("workspace was closed with different bindings")
            outcome_path = _outcome_receipt_path(manifest, "close")
            if outcome_path.is_file():
                outcome_receipt = _load_json(outcome_path)
                observed_outcome_sha256 = outcome_receipt.get("outcome_sha256")
                unsigned_outcome = {
                    key: value
                    for key, value in outcome_receipt.items()
                    if key != "outcome_sha256"
                }
                if (
                    not isinstance(observed_outcome_sha256, str)
                    or SHA256_RE.fullmatch(observed_outcome_sha256) is None
                    or _sha256_json(unsigned_outcome) != observed_outcome_sha256
                    or outcome_receipt.get("workspace_id") != identifier
                    or outcome_receipt.get("phase") != "close"
                    or outcome_receipt.get("outcome_identity")
                    != _outcome_identity(manifest, "close")
                ):
                    raise AgentWorkspaceActionError(
                        "existing workspace outcome receipt integrity is invalid"
                    )
                references = dict(manifest.get("outcome_receipts", {}))
                current = references.get("close")
                history = (
                    list(current.get("history", []))
                    if isinstance(current, dict)
                    and isinstance(current.get("history"), list)
                    else []
                )
                reference = {
                    "path": str(outcome_path),
                    "outcome_identity": outcome_receipt["outcome_identity"],
                    "outcome_sha256": observed_outcome_sha256,
                }
                if not any(
                    isinstance(item, dict)
                    and item.get("outcome_sha256") == observed_outcome_sha256
                    for item in history
                ):
                    history.append(reference)
                references["close"] = {**reference, "history": history}
                manifest["outcome_receipts"] = references
            else:
                outcome_receipt = _publish_workspace_outcome(manifest, "close")
            _write_manifest(manifest)
            execution_outcome_binding = _bind_workspace_execution_outcome(
                manifest, outcome_receipt
            )
            _ensure_workspace_closed_event(
                manifest, existing, execution_outcome_binding
            )
            _write_manifest(manifest)
            base._append_audit(
                {
                    "timestamp_unix": _now(),
                    "operation": "agent-workspace-close-readback",
                    "workspace_id": identifier,
                    "writer_head": head,
                    "diff_sha256": diff_sha,
                    "result_sha256": result_sha,
                    "execution_outcome_binding_state": (
                        execution_outcome_binding.get("state")
                    ),
                    "idempotent": True,
                }
            )
            return {
                "workspace_id": identifier,
                "close_receipt": existing,
                "idempotent": True,
                "outcome_receipt": outcome_receipt,
                "execution_outcome_binding": execution_outcome_binding,
                "external_closeout_checklist": _external_closeout_checklist(manifest),
            }
        collection = manifest.get("collection")
        if not isinstance(collection, dict) or collection.get("state") != "complete":
            raise AgentWorkspaceError("workspace has no complete collection receipt")
        collection_integrity = _collection_integrity_status(manifest, collection)
        if not collection_integrity["valid"]:
            raise AgentWorkspaceError("collection receipt integrity is invalid")
        from grabowski_self_review_producer import verify_workspace_candidate_review
        verify_workspace_candidate_review(manifest)
        if collection.get("writer_head") != head or collection.get("diff_sha256") != diff_sha or collection.get("result_sha256") != result_sha:
            raise AgentWorkspaceError("close bindings do not match collection receipt")
        route_evidence, route_gate_passed, legacy_route = _route_gate(manifest)
        if not route_gate_passed:
            return {
                "workspace_id": identifier,
                "state": "route_evidence_incomplete",
                "route_evidence": route_evidence,
                "route_legacy_compatibility": legacy_route,
                "receipt_status": "blocked",
                "recommended_next_action": "recreate_with_route_evidence",
                "external_closeout_checklist": _external_closeout_checklist(manifest),
            }
        snapshot = _git_snapshot(manifest, _run)
        if (
            snapshot["writer_head"] != head
            or snapshot["diff_sha256"] != diff_sha
            or not snapshot["writer_branch_matches"]
        ):
            raise AgentWorkspaceError("writer state changed after collection")
        incomplete_roles = _collection_incomplete_roles(collection)
        if incomplete_roles:
            return {
                "workspace_id": identifier,
                "state": "incomplete_role_evidence",
                "incomplete_roles": incomplete_roles,
                "receipt_status": "blocked",
                "external_closeout_checklist": _external_closeout_checklist(manifest),
            }
        failed_roles = _collection_failed_roles(collection)
        if failed_roles and not abandon_failed_roles:
            return {
                "workspace_id": identifier,
                "state": "failed_roles_require_explicit_abandonment",
                "failed_roles": failed_roles,
                "receipt_status": "blocked",
                "external_closeout_checklist": _external_closeout_checklist(manifest),
            }
        task_states = {
            role: _task_public(manifest["tasks"].get(role))
            for role in ("writer", "tests", "review")
        }
        active = [role for role, value in task_states.items() if not value["terminal"]]
        cancelled: list[str] = []
        if active and not cancel_running:
            return {
                "workspace_id": identifier,
                "state": "active_tasks",
                "active_roles": active,
                "tasks": task_states,
                "receipt_status": "blocked",
                "external_closeout_checklist": _external_closeout_checklist(manifest),
            }
        if active:
            for role in active:
                task_id = manifest["tasks"].get(role)
                if task_id is not None:
                    tasks.grabowski_task_cancel(str(task_id))
                    cancelled.append(role)
            task_states = {
                role: _task_public(manifest["tasks"].get(role))
                for role in ("writer", "tests", "review")
            }
            if not all(value["terminal"] for value in task_states.values()):
                raise AgentWorkspaceActionError("not all tasks reached a terminal state after cancellation")
        receipt = {
            "schema_version": 1,
            "state": "closing",
            "workspace_id": identifier,
            "expected_head": head,
            "expected_diff_sha256": diff_sha,
            "expected_result_sha256": result_sha,
            "closed_at": _utc(),
            "task_states": task_states,
            "cancelled_roles": cancelled,
            "writer_worktree": manifest["writer_worktree"],
            "writer_branch": manifest["writer_branch"],
            "worktree_preserved": True,
            "branch_preserved": True,
            "dirty": snapshot["dirty"],
            "tmux_removed": False,
            "resources_released": False,
            "no_unsecured_changes_discarded": True,
            "failed_roles": failed_roles,
            "abandon_failed_roles": abandon_failed_roles,
            "closure_outcome": "abandoned_failed_roles" if failed_roles else "successful",
        }
        receipt["checkout_lifecycle_decision"] = (
            _lane_owned_checkout_decision(manifest, snapshot)
            if lane_mode
            else _terminal_writer_checkout_decision(manifest, snapshot)
        )
        _atomic_json(_workspace_dir(identifier) / "close-receipt.json", receipt)
        if remove_tmux_session and _tmux_has_session(str(manifest["session_name"])):
            killed = _tmux_result(["kill-session", "-t", str(manifest["session_name"])])
            if killed["returncode"] != 0:
                raise AgentWorkspaceActionError(str(killed.get("stderr") or "tmux session removal failed"))
            receipt["tmux_removed"] = True
        expected_resource_keys = set(manifest["resources"]["lease_keys"])
        if lane_mode:
            lane_status = _require_live_lane_binding(manifest, _run)
            receipt["released_resource_keys"] = []
            receipt["resource_release_error"] = None
            receipt["remaining_resource_keys"] = sorted(expected_resource_keys)
            receipt["resources_released"] = False
            receipt["lane_resources_preserved"] = True
            receipt["workspace_resources_owned"] = False
            receipt["resource_release_not_applicable"] = (
                "Work Lane is the sole lease and checkout lifecycle owner"
            )
            _append_workspace_event(
                manifest,
                "lane_resources_preserved",
                outcome="verified",
                evidence={
                    "lane_id": lane_status.get("lane_id"),
                    "lane_receipt_sha256": lane_status.get("receipt_sha256"),
                    "preserved_resource_keys": sorted(expected_resource_keys),
                },
            )
        else:
            release_error: str | None = None
            released_resource_keys: set[str] = set()
            try:
                released = resources.release_resources(
                    str(manifest["resources"]["owner_id"]),
                    sorted(expected_resource_keys),
                )
                released_items = released.get("released") if isinstance(released, dict) else None
                if not isinstance(released_items, list):
                    raise AgentWorkspaceActionError("resource release returned an invalid receipt")
                released_resource_keys = {
                    str(item.get("resource_key"))
                    for item in released_items
                    if isinstance(item, dict) and isinstance(item.get("resource_key"), str)
                }
            except Exception as release_exc:
                release_error = _error_summary(release_exc)
            receipt["released_resource_keys"] = sorted(released_resource_keys)
            receipt["resource_release_error"] = release_error
            try:
                live_resources = resources.list_resources(
                    owner_id=str(manifest["resources"]["owner_id"]),
                    include_expired=False,
                    limit=MAX_PATHS + 8,
                )
                observed_live_keys = {
                    str(item.get("resource_key"))
                    for item in live_resources
                    if isinstance(item, dict) and isinstance(item.get("resource_key"), str)
                }
            except Exception as observe_exc:
                receipt["state"] = "resource_release_unverified"
                receipt["resource_release_observation_error"] = (
                    _error_summary(observe_exc)
                )
                receipt["receipt_sha256"] = _sha256_json(receipt)
                _atomic_json(_workspace_dir(identifier) / "close-receipt.json", receipt)
                raise AgentWorkspaceActionError(
                    "resource release outcome is unverified; close remains incomplete"
                ) from observe_exc
            remaining_resource_keys = expected_resource_keys & observed_live_keys
            receipt["remaining_resource_keys"] = sorted(remaining_resource_keys)
            receipt["resources_released"] = not remaining_resource_keys
            if remaining_resource_keys:
                receipt["state"] = "resource_release_incomplete"
                receipt["receipt_sha256"] = _sha256_json(receipt)
                _atomic_json(_workspace_dir(identifier) / "close-receipt.json", receipt)
                raise AgentWorkspaceActionError(
                    "resource release incomplete; remaining keys: "
                    + ", ".join(sorted(remaining_resource_keys))
                )
            _append_workspace_event(
                manifest, "workspace_lease_release",
                outcome="verified" if not remaining_resource_keys else "incomplete",
                evidence={"released_resource_keys": sorted(released_resource_keys), "remaining_resource_keys": sorted(remaining_resource_keys)},
            )
        receipt["state"] = "complete"
        receipt["receipt_sha256"] = _sha256_json(receipt)
        _atomic_json(_workspace_dir(identifier) / "close-receipt.json", receipt)
        manifest["close_receipt"] = receipt
        _write_manifest(manifest)
        outcome_receipt = _publish_workspace_outcome(manifest, "close")
        _write_manifest(manifest)
        execution_outcome_binding = _bind_workspace_execution_outcome(
            manifest, outcome_receipt
        )
        _ensure_workspace_closed_event(
            manifest, receipt, execution_outcome_binding
        )
        _write_manifest(manifest)
        base._append_audit(
            {
                "timestamp_unix": _now(),
                "operation": "agent-workspace-close",
                "workspace_id": identifier,
                "writer_head": head,
                "diff_sha256": diff_sha,
                "result_sha256": result_sha,
                "worktree_preserved": True,
            }
        )
        return {
            "workspace_id": identifier,
            "close_receipt": receipt,
            "idempotent": False,
            "outcome_receipt": outcome_receipt,
            "execution_outcome_binding": execution_outcome_binding,
            "external_closeout_checklist": _external_closeout_checklist(manifest),
        }



def _path_identity(value: str) -> str:
    return os.path.realpath(os.path.abspath(os.path.expanduser(value)))


def _workspace_cleanup_owner(workspace_id: str) -> str:
    # Cleanup is the terminal phase of the workspace checkout ownership.
    # A second owner would turn its active retention into foreign retention.
    return checkouts._owner(f"agent-workspace:{workspace_id}")


def _valid_workspace_cleanup_receipt(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    receipt_sha256 = value.get("receipt_sha256")
    if not isinstance(receipt_sha256, str) or SHA256_RE.fullmatch(receipt_sha256) is None:
        return False
    stable = dict(value)
    stable.pop("receipt_sha256", None)
    return _sha256_json(stable) == receipt_sha256


def _workspace_cleanup_integrity_status(
    manifest: dict[str, Any], receipt: Any
) -> dict[str, Any]:
    result = {
        "valid": False,
        "hash_valid": False,
        "receipt_present": False,
        "receipt_matches_manifest": False,
    }
    if isinstance(receipt, dict):
        result["hash_valid"] = _valid_workspace_cleanup_receipt(receipt)
    path = _workspace_dir(str(manifest["workspace_id"])) / "cleanup-receipt.json"
    if not path.exists():
        return result
    try:
        stored = _load_json(path)
    except Exception as exc:
        result["error"] = _error_summary(exc)
        return result
    result["receipt_present"] = True
    result["receipt_matches_manifest"] = isinstance(receipt, dict) and stored == receipt
    result["valid"] = bool(
        result["hash_valid"] and result["receipt_matches_manifest"]
    )
    return result


def _workspace_cleanup_references(
    writer_worktree: str, current_workspace_id: str
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    target = _path_identity(writer_worktree)
    references: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    if not WORKSPACE_ROOT.exists():
        return references, errors
    if WORKSPACE_ROOT.is_symlink() or not WORKSPACE_ROOT.is_dir():
        raise AgentWorkspaceError("workspace root must be one real directory")
    entries = [
        entry
        for entry in sorted(WORKSPACE_ROOT.iterdir(), key=lambda item: item.name)
        if WORKSPACE_ID_RE.fullmatch(entry.name) is not None
    ]
    if len(entries) > MAX_WORKSPACE_REFERENCE_SCAN:
        return references, [
            {
                "code": "workspace_reference_scan_limit_exceeded",
                "observed_entries": len(entries),
                "maximum_entries": MAX_WORKSPACE_REFERENCE_SCAN,
            }
        ]
    for directory in entries:
        if directory.is_symlink() or not directory.is_dir():
            errors.append(
                {
                    "code": "workspace_registry_entry_unsafe",
                    "workspace_id": directory.name,
                }
            )
            continue
        manifest_path = directory / "manifest.json"
        try:
            candidate = _load_json(manifest_path)
        except Exception as exc:
            errors.append(
                {
                    "code": "workspace_manifest_unreadable",
                    "workspace_id": directory.name,
                    "error": _error_summary(exc),
                }
            )
            continue
        candidate_path = candidate.get("writer_worktree")
        candidate_id = candidate.get("workspace_id")
        if candidate_id != directory.name or not isinstance(candidate_path, str):
            errors.append(
                {
                    "code": "workspace_manifest_identity_invalid",
                    "workspace_id": directory.name,
                }
            )
            continue
        if _path_identity(candidate_path) != target:
            continue
        close_receipt = candidate.get("close_receipt")
        close_integrity = _close_integrity_status(candidate, close_receipt)
        fully_closed = bool(
            isinstance(close_receipt, dict)
            and close_receipt.get("state") == "complete"
            and close_integrity["valid"]
            and _resource_close_contract_satisfied(candidate, close_receipt)
        )
        references.append(
            {
                "workspace_id": candidate_id,
                "current": candidate_id == current_workspace_id,
                "creation_state": candidate.get("creation_state"),
                "close_receipt_present": isinstance(close_receipt, dict),
                "close_receipt_valid": close_integrity["valid"],
                "closed": fully_closed,
                "resources_released": (
                    close_receipt.get("resources_released")
                    if isinstance(close_receipt, dict)
                    else None
                ),
            }
        )
    return references, errors


def _workspace_cleanup_task_public(task_id: str | None) -> dict[str, Any]:
    """Read one persisted task row without refreshing task state."""
    if task_id is None:
        return {"task_id": None, "state": "not_started", "terminal": False}
    connection = None
    try:
        connection = checkouts._readonly_connection(tasks.TASK_DB)
        if connection is None:
            raise RuntimeError("task inventory projection is unavailable")
        row = connection.execute(
            """
            SELECT * FROM tasks
            WHERE task_id=?
            """,
            (task_id,),
        ).fetchone()
        if row is None:
            raise RuntimeError(f"task inventory row is missing: {task_id}")
        value = dict(row)
    except Exception as exc:
        return {
            "task_id": task_id,
            "state": "observation_error",
            "terminal": False,
            "error": _error_summary(exc),
            "reconcile_required": True,
        }
    finally:
        if connection is not None:
            connection.close()
    persisted_state = str(value.get("state", "unknown"))
    # A stored terminal state is usable only for an explicitly local
    # user-systemd task. SSH/unknown transports cannot be observed by cleanup:
    # SSH can modify known_hosts and ControlPath sockets even for "show".
    # An unconfigured/legacy backend or scope also cannot certify execution.
    backend = value.get("execution_backend")
    scope = value.get("systemd_scope")
    privileged = backend == "systemd-root-broker" or scope == "system"
    transport = None
    local_confirmed = False
    if not privileged and backend == "systemd-user" and scope == "user":
        try:
            _, target, _ = tasks._resolve_task_dispatch_host(str(value.get("host")))
            transport = target.get("transport")
            local_confirmed = (
                target.get("transport") == "local"
                and target.get("target") == "local"
                and target.get("enabled") is True
            )
        except (OSError, ValueError, RuntimeError, PermissionError, TypeError):
            pass
    unverified = not local_confirmed
    local_terminal_probed = False
    local_probe_error: str | None = None
    if local_confirmed and persisted_state in TERMINAL_TASK_STATES:
        # The store connection has already closed. Cleanup is authorized to
        # observe only a verified local user unit; never probe SSH/rootbroker.
        # A persisted terminal status alone cannot release live resources.
        local_terminal_probed = True
        try:
            observation = tasks._observe(value, bound_local_user=True)
            observed_state = observation.get("state")
            if persisted_state == "cancelled":
                # Systemd cannot report the Grabowski-specific "cancelled"
                # label. Require positive evidence that the exact local user
                # unit is loaded and quiescent, not merely a terminal-looking
                # classification or a missing/unknown unit.
                properties = observation.get("properties")
                probe = observation.get("probe")
                observer = observation.get("observer")
                cancellation_quiescent = bool(
                    observed_state in {"completed", "failed", "timed_out", "signalled"}
                    and isinstance(properties, dict)
                    and properties.get("LoadState") == "loaded"
                    and properties.get("ActiveState") in {"inactive", "failed"}
                    and isinstance(probe, dict)
                    and type(probe.get("returncode")) is int
                    and probe["returncode"] == 0
                    and probe.get("timed_out") is False
                    and isinstance(observer, dict)
                    and observer.get("kind") == "bound-local-user-systemd-show-v1"
                    and observer.get("transport") == "local"
                )
                if not cancellation_quiescent:
                    unverified = True
                    local_probe_error = "cancelled task has no proven quiescent local user-systemd unit"
            elif observed_state != persisted_state:
                unverified = True
                local_probe_error = "local systemd live state differs from persisted terminal state"
        except Exception as exc:
            unverified = True
            local_probe_error = _error_summary(exc)
        if not unverified:
            # A concurrent resume may change the attempted task or unit while
            # the external local terminal probe runs. Never authorize cleanup
            # using the observed terminal state of a superseded attempt.
            recheck = None
            try:
                recheck = checkouts._readonly_connection(tasks.TASK_DB)
                if recheck is None:
                    raise RuntimeError("post-probe task inventory is unavailable")
                current = recheck.execute(
                    "SELECT * FROM tasks WHERE task_id=?", (task_id,)
                ).fetchone()
                if current is None or dict(current) != value:
                    unverified = True
                    local_probe_error = "task row changed during live terminal probe"
            except Exception as exc:
                unverified = True
                local_probe_error = _error_summary(exc)
            finally:
                if recheck is not None:
                    recheck.close()
    # For a mismatched/failed local probe, fail closed just like an unverified
    # remote transport; only an equal, live-observed terminal may unblock cleanup.
    state = (
        "outcome_unknown" if unverified and persisted_state == "outcome_unknown"
        else "observation_error" if unverified
        else persisted_state
    )
    mode = (
        "persisted_only_rootbroker_not_probed" if privileged
        else "persisted_only_ssh_not_probed" if transport == "ssh"
        else "local_user_systemd_terminal_probe_unverified"
        if local_terminal_probed and unverified
        else "persisted_only_transport_unavailable" if unverified
        else "unpersisted_local_user_systemd_terminal"
        if local_terminal_probed
        else "persisted_only_local_user_systemd_nonterminal"
    )
    public = {
        "task_id": task_id,
        "host": value.get("host"),
        "unit": value.get("unit"),
        "state": state,
        "persisted_state": persisted_state,
        "terminal": state in TERMINAL_TASK_STATES,
        "attempt": value.get("attempt"),
        "resume_policy": value.get("resume_policy"),
        "argv_sha256": value.get("argv_sha256"),
        "cwd": value.get("cwd"),
        "outcome_receipt": None,
        "reconcile_required": unverified or state == "outcome_unknown",
        "observation_mode": mode,
    }
    if local_probe_error is not None:
        public["error"] = local_probe_error
    return public


def _workspace_cleanup_resource_snapshot() -> dict[str, Any]:
    """Read all live resource leases once for one cleanup inventory."""
    try:
        leases = checkouts._read_resource_leases()
    except Exception as exc:
        return {
            "complete": False,
            "error": _error_summary(exc),
            "by_key": {},
            "by_owner": {},
        }
    by_key: dict[str, dict[str, Any]] = {}
    by_owner: dict[str, list[dict[str, Any]]] = {}
    for lease in leases:
        if not isinstance(lease, dict):
            return {
                "complete": False,
                "error": "live resource lease snapshot contains a non-object entry",
                "by_key": {},
                "by_owner": {},
            }
        key = lease.get("resource_key")
        owner_id = lease.get("owner_id")
        if not isinstance(key, str) or not key or not isinstance(owner_id, str) or not owner_id:
            return {
                "complete": False,
                "error": "live resource lease snapshot contains an invalid identity",
                "by_key": {},
                "by_owner": {},
            }
        by_key[key] = lease
        by_owner.setdefault(owner_id, []).append(lease)
    return {
        "complete": True,
        "error": None,
        "by_key": by_key,
        "by_owner": by_owner,
    }


def _workspace_cleanup_checkout_coordination(
    checkout_path: Path,
    repo_path: Path,
    repo_common_dir: Path,
    *,
    branch: str | None,
    owner_id: str,
    resource_snapshot: dict[str, Any] | None,
) -> dict[str, Any]:
    """Observe path- and branch-scoped cleanup coordination from one lease snapshot."""
    if resource_snapshot is None:
        return checkouts._linked_checkout_coordination(
            checkout_path,
            repo_path,
            repo_common_dir,
            branch=branch,
            owner_id=owner_id,
            include_processes=True,
            include_tasks=True,
            include_resources=True,
        )
    base = checkouts._linked_checkout_coordination(
        checkout_path,
        repo_path,
        repo_common_dir,
        branch=branch,
        owner_id=owner_id,
        include_processes=True,
        include_tasks=True,
        include_resources=False,
    )
    if resource_snapshot.get("complete") is not True:
        error = str(resource_snapshot.get("error") or "resource lease snapshot incomplete")
        return {
            "resource_leases": [
                {
                    "blocking": True,
                    "observation_error": error,
                }
            ],
            "tasks": list(base.get("tasks") or []),
            "processes": list(base.get("processes") or []),
            "blocking": True,
            "blocking_counts": {
                "resource_leases": 1,
                "tasks": len(base.get("tasks") or []),
                "processes": len(base.get("processes") or []),
            },
        }
    by_key = resource_snapshot.get("by_key")
    if not isinstance(by_key, dict):
        raise AgentWorkspaceActionError("resource lease snapshot key index is invalid")
    branch_resource_key = (
        f"repo:{repo_path}:branch:{branch}"
        if isinstance(branch, str) and branch
        else None
    )
    resource_blockers: list[dict[str, Any]] = []
    for lease in by_key.values():
        if not isinstance(lease, dict):
            raise AgentWorkspaceActionError("resource lease snapshot entry is invalid")
        resource_key = lease.get("resource_key")
        if not isinstance(resource_key, str):
            raise AgentWorkspaceActionError("resource lease snapshot key is invalid")
        if not (
            checkouts._resource_related(resource_key, [checkout_path, repo_common_dir])
            or (
                branch_resource_key is not None
                and resource_key == branch_resource_key
            )
        ):
            continue
        resource_blockers.append({**lease, "blocking": True})
    return checkouts._coordination_result(
        resource_blockers,
        list(base.get("tasks") or []),
        list(base.get("processes") or []),
    )


def _workspace_created_unix(manifest: dict[str, Any]) -> int | None:
    created_at = manifest.get("created_at")
    if not isinstance(created_at, str) or not created_at:
        return None
    try:
        parsed = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return int(parsed.timestamp())


def _closed_workspace_liveness(
    manifest: dict[str, Any],
    *,
    resource_snapshot: dict[str, Any] | None = None,
    task_reader: Callable[[str | None], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    liveness = _workspace_liveness(
        manifest,
        resource_snapshot=resource_snapshot,
        task_reader=task_reader,
    )
    raw_resource_keys = manifest.get("resources", {}).get("lease_keys")
    exact_resource_keys: list[str] = []
    exact_live_resource_keys: list[str] = []
    exact_resource_error: str | None = None
    if not isinstance(raw_resource_keys, list) or any(
        not isinstance(item, str) or not item for item in raw_resource_keys
    ):
        exact_resource_error = "workspace resource lease keys are invalid"
    elif _lane_backed(manifest):
        try:
            exact_resource_keys = resources.normalize_resource_keys(raw_resource_keys)
        except Exception as exc:
            exact_resource_error = _error_summary(exc)
    else:
        try:
            exact_resource_keys = resources.normalize_resource_keys(raw_resource_keys)
            observed_at_unix = _now()
            if resource_snapshot is not None:
                if resource_snapshot.get("complete") is not True:
                    raise AgentWorkspaceActionError(
                        str(resource_snapshot.get("error") or "resource lease snapshot incomplete")
                    )
                by_key = resource_snapshot.get("by_key")
                if not isinstance(by_key, dict):
                    raise AgentWorkspaceActionError("resource lease snapshot key index is invalid")
            else:
                by_key = None
            for key in exact_resource_keys:
                lease = (
                    by_key.get(key)
                    if isinstance(by_key, dict)
                    else resources.inspect_resource(key)
                )
                if lease is None:
                    continue
                expires_at_unix = lease.get("expires_at_unix")
                if not isinstance(expires_at_unix, int) or isinstance(
                    expires_at_unix, bool
                ):
                    raise AgentWorkspaceActionError(
                        f"workspace resource lease expiry is invalid: {key}"
                    )
                if expires_at_unix > observed_at_unix:
                    exact_live_resource_keys.append(key)
        except Exception as exc:
            exact_resource_error = _error_summary(exc)
    errors = [
        value
        for value in (
            liveness.get("resource_observation_error"),
            exact_resource_error,
        )
        if isinstance(value, str) and value
    ]
    return {
        **liveness,
        "live_resource_keys": sorted(
            set(liveness.get("live_resource_keys", []))
            | set(exact_live_resource_keys)
        ),
        "resource_observation_error": "; ".join(errors) if errors else None,
        "exact_resource_keys_checked": exact_resource_keys,
        "source": "live_runtime_after_complete_close_receipt",
    }


def _workspace_liveness(
    manifest: dict[str, Any],
    *,
    resource_snapshot: dict[str, Any] | None = None,
    task_reader: Callable[[str | None], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    task_states: dict[str, dict[str, Any]] = {}
    read_task = task_reader or _task_public
    nonterminal_roles: list[str] = []
    execution_live_roles: list[str] = []
    recovery_attention_roles: list[str] = []
    task_observation_error_roles: list[str] = []
    for role_name in ("writer", "tests", "review"):
        task_id = manifest.get("tasks", {}).get(role_name)
        public = read_task(task_id)
        task_states[role_name] = public
        if task_id is None:
            continue
        state = str(public.get("state", "unknown"))
        if not public.get("terminal"):
            nonterminal_roles.append(role_name)
        if state in {"launching", "running"}:
            execution_live_roles.append(role_name)
        elif state in {"interrupted", "outcome_unknown"}:
            recovery_attention_roles.append(role_name)
        elif not public.get("terminal"):
            task_observation_error_roles.append(role_name)
    resource_owner = manifest.get("resources", {}).get("owner_id")
    live_resource_keys: list[str] = []
    resource_observation_error: str | None = None
    preserved_lane_resource_keys: list[str] = []
    if _lane_backed(manifest):
        raw_keys = manifest.get("resources", {}).get("lease_keys", [])
        if isinstance(raw_keys, list) and all(isinstance(key, str) for key in raw_keys):
            preserved_lane_resource_keys = sorted(raw_keys)
    elif isinstance(resource_owner, str) and resource_owner:
        try:
            if resource_snapshot is not None:
                if resource_snapshot.get("complete") is not True:
                    raise AgentWorkspaceActionError(
                        str(resource_snapshot.get("error") or "resource lease snapshot incomplete")
                    )
                by_owner = resource_snapshot.get("by_owner")
                if not isinstance(by_owner, dict):
                    raise AgentWorkspaceActionError("resource lease snapshot owner index is invalid")
                observed = by_owner.get(resource_owner, [])
            else:
                observed = resources.list_resources(
                    owner_id=resource_owner,
                    include_expired=False,
                    limit=MAX_PATHS + 8,
                )
            live_resource_keys = sorted(
                str(item.get("resource_key"))
                for item in observed
                if isinstance(item, dict) and isinstance(item.get("resource_key"), str)
            )
        except Exception as exc:
            resource_observation_error = _error_summary(exc)
    session_name = manifest.get("session_name")
    session_live = bool(
        isinstance(session_name, str) and session_name and _tmux_has_session(session_name)
    )
    start_intents = manifest.get("task_start_intents", {})
    unresolved_start_roles = sorted(start_intents) if isinstance(start_intents, dict) else ["invalid"]
    operationally_live = bool(
        execution_live_roles
        or task_observation_error_roles
        or live_resource_keys
        or resource_observation_error
        or unresolved_start_roles
    )
    created_unix = _workspace_created_unix(manifest)
    stale_after_unix = (
        created_unix + STALE_WORKSPACE_MINIMUM_AGE_SECONDS
        if created_unix is not None
        else None
    )
    return {
        "created_at": manifest.get("created_at"),
        "created_at_unix": created_unix,
        "stale_after_unix": stale_after_unix,
        "stale_threshold_met": bool(
            stale_after_unix is not None and _now() >= stale_after_unix
        ),
        "task_states": task_states,
        "nonterminal_roles": nonterminal_roles,
        "execution_live_roles": execution_live_roles,
        "recovery_attention_roles": recovery_attention_roles,
        "task_observation_error_roles": task_observation_error_roles,
        "live_resource_keys": live_resource_keys,
        "preserved_lane_resource_keys": preserved_lane_resource_keys,
        "resource_observation_error": resource_observation_error,
        "session_live": session_live,
        "operationally_live": operationally_live,
        "session_only_non_authoritative": bool(session_live and not operationally_live),
        "unresolved_task_start_roles": unresolved_start_roles,
        "source": "live_runtime",
    }


def _terminal_lane_reconciliation_binding(manifest: dict[str, Any]) -> dict[str, Any]:
    if not _lane_backed(manifest):
        return {"required": False, "valid": True}
    resources_value = manifest.get("resources")
    lane_binding = (
        resources_value.get("lane_binding")
        if isinstance(resources_value, dict)
        else None
    )
    if not isinstance(lane_binding, dict):
        return {"required": True, "valid": False, "error": "lane_binding_missing"}
    lane_id = str(lane_binding.get("lane_id", ""))
    expected_receipt = str(lane_binding.get("receipt_sha256", ""))
    try:
        if re.fullmatch(r"[0-9a-f]{32}", lane_id) is None:
            raise AgentWorkspaceError("lane_id is invalid")
        if SHA256_RE.fullmatch(expected_receipt) is None:
            raise AgentWorkspaceError("workspace lane receipt binding is invalid")
        with work_acquire._lane_lock(lane_id) as receipt_path:
            receipt = work_acquire._read_state(receipt_path)
        if receipt is None or receipt.get("lane_id") != lane_id:
            raise AgentWorkspaceError("work lane receipt is missing or mismatched")
        terminal = receipt.get("terminal_closeout")
        assessment = work_acquire._terminal_closeout_assessment(receipt)
        if not isinstance(terminal, dict) or assessment is None:
            raise AgentWorkspaceError("work lane has no valid terminal closeout")
        if terminal.get("expected_receipt_sha256") != expected_receipt:
            raise AgentWorkspaceError(
                "work lane terminal closeout does not descend from workspace binding"
            )
        inputs = receipt.get("inputs")
        if (
            not isinstance(inputs, dict)
            or receipt.get("inputs_sha256") != work_acquire._sha(inputs)
        ):
            raise AgentWorkspaceError("work lane input integrity is invalid")
        lane_identity = {
            key: value
            for key, value in inputs.items()
            if key not in {"lane_id", "lease_owner_id", "ttl_seconds"}
        }
        if work_acquire._sha(lane_identity)[:32] != lane_id:
            raise AgentWorkspaceError("terminal work lane identity digest is invalid")
        try:
            _owner_id, _registered_keys, live_owner_leases = (
                work_acquire._terminal_lane_resource_observation(receipt)
            )
        except Exception as exc:
            raise AgentWorkspaceError(
                f"terminal work lane resources are not safely observable: {_error_summary(exc)}"
            ) from exc
        if live_owner_leases:
            raise AgentWorkspaceError("terminal work lane still has live resource leases")
        if assessment.get("lease_release_ready") is not True:
            raise AgentWorkspaceError(
                "terminal work lane closeout is not resource-release-ready"
            )
        deferred_resource_closeout = None
        if (
            assessment.get("closeout_state")
            in work_acquire.DEFERRED_RESOURCE_RELEASE_CLOSEOUT_STATES
        ):
            deferred_resource_closeout = (
                work_acquire._terminal_resource_closeout_evidence(
                    receipt, assessment=assessment
                )
            )
            if deferred_resource_closeout is None:
                raise AgentWorkspaceError(
                    "terminal work lane deferred resource release lacks durable convergence evidence"
                )
        source = inputs.get("source")
        lifecycle_source = work_acquire._lifecycle_source(inputs)
        worktree_receipt = receipt.get("worktree_receipt")
        lane_lifecycle = (
            worktree_receipt.get("lifecycle")
            if isinstance(worktree_receipt, dict)
            else None
        )
        if (
            not isinstance(lane_lifecycle, dict)
            or lane_lifecycle.get("source") != lifecycle_source
        ):
            raise AgentWorkspaceError(
                "terminal work lane lifecycle source mismatches durable lane receipt"
            )
        terminal_physical_identity = terminal.get("checkout_physical_identity")
        terminal_physical_root = (
            terminal_physical_identity.get("root")
            if isinstance(terminal_physical_identity, dict)
            else None
        )
        if (
            not isinstance(terminal_physical_identity, dict)
            or not isinstance(terminal_physical_root, dict)
            or terminal_physical_root.get("path") != manifest.get("writer_worktree")
            or not isinstance(
                terminal_physical_identity.get("physical_identity_sha256"), str
            )
            or SHA256_RE.fullmatch(
                terminal_physical_identity["physical_identity_sha256"]
            ) is None
        ):
            raise AgentWorkspaceError(
                "terminal work lane lacks original physical checkout identity"
            )
        binding = manifest.get("binding")
        expected_identity = {
            "repo": manifest.get("repository"),
            "base_head": manifest.get("expected_base_head"),
            "branch": manifest.get("writer_branch"),
            "target_path": manifest.get("writer_worktree"),
            "lane_id": lane_id,
            "lease_owner_id": f"lane:{lane_id}",
        }
        if any(inputs.get(key) != value for key, value in expected_identity.items()):
            raise AgentWorkspaceError("terminal work lane identity mismatches workspace")
        if not isinstance(binding, dict) or source != {
            "kind": binding.get("kind"),
            "id": binding.get("id"),
        }:
            raise AgentWorkspaceError("terminal work lane source mismatches workspace")
        receipt_sha256 = receipt.get("receipt_sha256")
        if not isinstance(receipt_sha256, str) or SHA256_RE.fullmatch(receipt_sha256) is None:
            raise AgentWorkspaceError("terminal work lane receipt digest is invalid")
    except Exception as exc:
        return {
            "required": True,
            "valid": False,
            "lane_id": lane_id or None,
            "expected_receipt_sha256": expected_receipt or None,
            "error": _error_summary(exc),
        }
    return {
        "required": True,
        "valid": True,
        "lane_id": lane_id,
        "expected_receipt_sha256": expected_receipt,
        "terminal_receipt_sha256": receipt_sha256,
        "closeout_state": assessment["closeout_state"],
        "assessment_sha256": assessment["assessment_sha256"],
        "terminal_head_sha": assessment.get("terminal_head_sha"),
        "source": dict(source),
        "lifecycle_source": dict(lifecycle_source),
        "deferred_resource_closeout_evidence_sha256": (
            deferred_resource_closeout.get("evidence_sha256")
            if isinstance(deferred_resource_closeout, dict)
            else None
        ),
        "checkout_physical_identity": dict(terminal_physical_identity),
        "live_owner_lease_count": 0,
    }


def _terminal_lane_cleanup_continuity(
    manifest: dict[str, Any],
    terminal_lane: dict[str, Any],
    checkout_state: dict[str, Any],
    cleanup_intent: dict[str, Any] | None,
) -> dict[str, Any]:
    """Bind terminal lane authority to the checkout that is still being cleaned."""
    if terminal_lane.get("required") is not True or terminal_lane.get("valid") is not True:
        return terminal_lane
    if checkout_state.get("exists") is not True:
        return terminal_lane
    lane_id = terminal_lane.get("lane_id")
    try:
        if not isinstance(lane_id, str) or re.fullmatch(r"[0-9a-f]{32}", lane_id) is None:
            raise AgentWorkspaceError("terminal lane identity is invalid")
        checkout_key = checkout_state.get("checkout_key")
        checkout_head = checkout_state.get("head")
        checkout_branch = checkout_state.get("branch")
        if not all(
            isinstance(value, str) and value
            for value in (checkout_key, checkout_head, checkout_branch)
        ):
            raise AgentWorkspaceError("current checkout identity is incomplete")
        if terminal_lane.get("terminal_head_sha") != checkout_head:
            raise AgentWorkspaceError("current checkout head differs from terminal lane head")
        lifecycle = checkouts._lifecycle_bindings([checkout_key]).get(checkout_key)
        retention = checkouts._retention_records([checkout_key]).get(checkout_key)
        if not isinstance(lifecycle, dict):
            raise AgentWorkspaceError("current checkout lifecycle binding is missing")
        if not isinstance(retention, dict):
            raise AgentWorkspaceError("current checkout retention binding is missing")
        owner_id = f"lane:{lane_id}"
        archived_intent = bool(
            isinstance(cleanup_intent, dict)
            and isinstance(cleanup_intent.get("archive_id"), str)
            and cleanup_intent.get("archive_id")
        )
        expected_phase = "archived" if archived_intent else "completed_retained"
        expected = {
            "owner_id": owner_id,
            "checkout_path": manifest.get("writer_worktree"),
            "repo_path": manifest.get("repository"),
            "expected_head": checkout_head,
            "expected_branch": checkout_branch,
            "phase": expected_phase,
        }
        mismatches = {
            key: {"expected": value, "actual": lifecycle.get(key)}
            for key, value in expected.items()
            if lifecycle.get(key) != value
        }
        lifecycle_source = lifecycle.get("source")
        expected_source = terminal_lane.get("lifecycle_source")
        if (
            not isinstance(expected_source, dict)
            or not isinstance(expected_source.get("kind"), str)
            or not isinstance(expected_source.get("id"), str)
        ):
            raise AgentWorkspaceError("terminal lane lifecycle source identity is unavailable")
        if lifecycle_source != expected_source:
            mismatches["source"] = {
                "expected": expected_source,
                "actual": lifecycle_source,
            }
        if mismatches:
            raise AgentWorkspaceError(
                "current checkout lifecycle no longer matches terminal lane: "
                + json.dumps(mismatches, sort_keys=True)
            )
        retention_expected = {
            "owner_id": owner_id,
            "checkout_path": manifest.get("writer_worktree"),
            "repo_path": manifest.get("repository"),
            "expected_head": checkout_head,
            "expected_branch": checkout_branch,
        }
        retention_mismatches = {
            key: {"expected": value, "actual": retention.get(key)}
            for key, value in retention_expected.items()
            if retention.get(key) != value
        }
        if retention_mismatches:
            raise AgentWorkspaceError(
                "current checkout retention no longer matches terminal lane: "
                + json.dumps(retention_mismatches, sort_keys=True)
            )
        physical_identity = checkout_state.get("physical_identity")
        if (
            not isinstance(physical_identity, dict)
            or not isinstance(physical_identity.get("physical_identity_sha256"), str)
            or SHA256_RE.fullmatch(physical_identity["physical_identity_sha256"]) is None
        ):
            raise AgentWorkspaceError("current checkout physical identity is unavailable")
        terminal_physical = terminal_lane.get("checkout_physical_identity")
        if not isinstance(terminal_physical, dict):
            raise AgentWorkspaceError(
                "terminal work lane lacks original physical checkout identity"
            )
        try:
            terminal_verified = physical_checkout.verify_physical_checkout_identity(
                terminal_physical
            )
        except Exception as exc:
            raise AgentWorkspaceError(
                f"terminal checkout physical identity changed: {_error_summary(exc)}"
            ) from exc
        if (
            terminal_verified.get("physical_identity_sha256")
            != physical_identity.get("physical_identity_sha256")
        ):
            raise AgentWorkspaceError("terminal checkout physical identity changed")
        expected_physical = (
            cleanup_intent.get("checkout_physical_identity")
            if isinstance(cleanup_intent, dict)
            else None
        )
        if archived_intent:
            if not isinstance(expected_physical, dict):
                raise AgentWorkspaceError("archived cleanup intent lacks physical checkout identity")
            if (
                expected_physical.get("physical_identity_sha256")
                != terminal_physical.get("physical_identity_sha256")
            ):
                raise AgentWorkspaceError(
                    "archived cleanup intent physical identity differs from terminal lane"
                )
            verified = physical_checkout.verify_physical_checkout_identity(expected_physical)
            if (
                verified.get("physical_identity_sha256")
                != physical_identity.get("physical_identity_sha256")
            ):
                raise AgentWorkspaceError("physical checkout identity changed after archive")
        return {
            **terminal_lane,
            "checkout_key": checkout_key,
            "checkout_lifecycle_phase": lifecycle.get("phase"),
            "checkout_lifecycle_updated_at_unix": lifecycle.get("updated_at_unix"),
            "retention_until_unix": retention.get("retention_until_unix"),
            "physical_identity_sha256": physical_identity["physical_identity_sha256"],
        }
    except Exception as exc:
        return {
            **terminal_lane,
            "valid": False,
            "lane_id": lane_id,
            "error": _error_summary(exc),
        }


def _verify_cleanup_intent_physical_identity(cleanup_intent: dict[str, Any]) -> dict[str, Any]:
    expected = cleanup_intent.get("checkout_physical_identity")
    if not isinstance(expected, dict):
        raise AgentWorkspaceActionError(
            "workspace cleanup intent lacks physical checkout identity"
        )
    try:
        return physical_checkout.verify_physical_checkout_identity(expected)
    except Exception as exc:
        raise AgentWorkspaceActionError(
            f"workspace checkout physical identity changed: {_error_summary(exc)}"
        ) from exc


def _stale_workspace_reconciliation_plan(
    manifest: dict[str, Any], liveness: dict[str, Any]
) -> dict[str, Any]:
    blockers: list[dict[str, Any]] = []
    terminal_lane = _terminal_lane_reconciliation_binding(manifest)
    if _lane_backed(manifest) and terminal_lane.get("valid") is not True:
        blockers.append(
            {
                "code": "work_lane_owns_terminal_reconciliation",
                "lane_id": terminal_lane.get("lane_id"),
            }
        )
    close_receipt = manifest.get("close_receipt")
    if isinstance(close_receipt, dict):
        blockers.append({"code": "workspace_already_closed"})
    if liveness.get("created_at_unix") is None:
        blockers.append({"code": "workspace_age_unknown"})
    elif liveness.get("stale_threshold_met") is not True:
        blockers.append(
            {
                "code": "workspace_not_stale",
                "stale_after_unix": liveness.get("stale_after_unix"),
                "minimum_age_seconds": STALE_WORKSPACE_MINIMUM_AGE_SECONDS,
            }
        )
    # tmux is not authoritative evidence of operational liveness. However, the
    # stale reconciler is deliberately non-destructive and therefore cannot
    # close a workspace while an idle session would remain behind.
    if liveness.get("session_live"):
        blockers.append(
            {
                "code": (
                    "workspace_tmux_session_live"
                    if liveness.get("operationally_live")
                    else "workspace_idle_tmux_cleanup_required"
                )
            }
        )
    if liveness.get("resource_observation_error"):
        blockers.append(
            {
                "code": "workspace_resource_outcome_unknown",
                "error": liveness["resource_observation_error"],
            }
        )
    if liveness.get("live_resource_keys"):
        blockers.append(
            {
                "code": "workspace_resources_live",
                "resource_keys": liveness["live_resource_keys"],
            }
        )
    if liveness.get("execution_live_roles"):
        blockers.append(
            {
                "code": "workspace_tasks_nonterminal",
                "roles": liveness["execution_live_roles"],
            }
        )
    if liveness.get("recovery_attention_roles"):
        blockers.append(
            {
                "code": "workspace_tasks_require_reconciliation",
                "roles": liveness["recovery_attention_roles"],
            }
        )
    if liveness.get("task_observation_error_roles"):
        blockers.append(
            {
                "code": "workspace_task_observation_error",
                "roles": liveness["task_observation_error_roles"],
            }
        )
    if liveness.get("unresolved_task_start_roles"):
        blockers.append(
            {
                "code": "workspace_task_start_outcome_unknown",
                "roles": liveness["unresolved_task_start_roles"],
            }
        )
    return {
        "eligible": not blockers,
        "blockers": blockers,
        "minimum_age_seconds": STALE_WORKSPACE_MINIMUM_AGE_SECONDS,
        "action": "mark-stale-workspace-abandoned",
        "mutates_tasks": False,
        "mutates_resources": False,
        "removes_tmux": False,
        "removes_worktree": False,
        "deletes_workspace_evidence": False,
        "terminal_lane_reconciliation": terminal_lane,
    }


def _workspace_cleanup_archive_lifecycle(
    manifest: dict[str, Any],
    cleanup_intent: dict[str, Any],
    owner: str,
    *,
    expected_checkout_key: str | None = None,
) -> dict[str, Any]:
    """Return stable, verified lifecycle evidence for an archived cleanup intent."""
    archive_id = cleanup_intent.get("archive_id")
    source_plan_sha256 = cleanup_intent.get("source_plan_sha256")
    unverified = {
        "state": "archive_state_unverified",
        "archive_id": archive_id if isinstance(archive_id, str) else None,
        "archive_verified": False,
        "archive_created_at_unix": None,
        "cleanup_available_at_unix": None,
        "retention_active": None,
        "requires_fresh_cleanup_plan": True,
        "source_plan_sha256": (
            source_plan_sha256
            if isinstance(source_plan_sha256, str)
            else None
        ),
    }
    if (
        cleanup_intent.get("state") not in {"archived_ready", "waiting_grace"}
        or not isinstance(archive_id, str)
        or not isinstance(source_plan_sha256, str)
        or SHA256_RE.fullmatch(source_plan_sha256) is None
    ):
        return {**unverified, "error": "archived cleanup intent identity is incomplete"}
    try:
        archive_post_state = _workspace_archive_post_state(
            manifest,
            archive_id,
            expected_checkout_key=expected_checkout_key,
            expected_head=str(cleanup_intent.get("writer_head", "")),
            expected_branch=str(cleanup_intent.get("writer_branch", "")),
            expected_owner=owner,
        )
        archive = checkouts._load_archive(archive_id)
        if (
            archive.get("cleaned_at_unix") is not None
            or archive.get("cleanup_plan_id") is not None
        ):
            raise AgentWorkspaceActionError(
                "workspace archive already records physical cleanup without a cleanup receipt"
            )
        cleanup_available_at_unix = _workspace_cleanup_available_at(archive)
    except Exception as exc:
        return {**unverified, "error": _error_summary(exc)}
    retention_active = int(time.time()) < cleanup_available_at_unix
    return {
        "state": (
            "archived_waiting_for_cleanup"
            if retention_active
            else "archived_ready_for_cleanup"
        ),
        "archive_id": archive_id,
        "archive_verified": True,
        "archive_created_at_unix": archive["created_at_unix"],
        "cleanup_available_at_unix": cleanup_available_at_unix,
        "retention_active": retention_active,
        "requires_fresh_cleanup_plan": True,
        "source_plan_sha256": source_plan_sha256,
        "archive_post_state_sha256": _sha256_json(archive_post_state),
    }


def _workspace_cleanup_plan_data(
    manifest: dict[str, Any],
    *,
    resource_snapshot: dict[str, Any] | None = None,
    task_reader: Callable[[str | None], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    identifier = str(manifest["workspace_id"])
    repository = str(manifest["repository"])
    writer_worktree = str(manifest["writer_worktree"])
    writer_branch = str(manifest["writer_branch"])
    owner = (
        str(manifest.get("resources", {}).get("owner_id"))
        if _lane_backed(manifest)
        else _workspace_cleanup_owner(identifier)
    )
    close_receipt = manifest.get("close_receipt")
    close_integrity = _close_integrity_status(manifest, close_receipt)
    fully_closed = bool(
        isinstance(close_receipt, dict)
        and close_receipt.get("state") == "complete"
        and close_integrity["valid"]
        and _resource_close_contract_satisfied(manifest, close_receipt)
    )
    liveness = (
        _closed_workspace_liveness(
            manifest,
            resource_snapshot=resource_snapshot,
            task_reader=task_reader,
        )
        if fully_closed
        else _workspace_liveness(
            manifest,
            resource_snapshot=resource_snapshot,
            task_reader=task_reader,
        )
    )
    stale_reconciliation = _stale_workspace_reconciliation_plan(manifest, liveness)
    terminal_lane_cleanup_reconciliation = (
        stale_reconciliation.get("terminal_lane_reconciliation")
        if fully_closed and _lane_backed(manifest)
        else {"required": False, "valid": True}
    )
    blockers: list[dict[str, Any]] = []
    cleanup_receipt = manifest.get("workspace_cleanup_receipt")
    cleanup_intent = manifest.get("workspace_cleanup_intent")
    cleanup_integrity = _workspace_cleanup_integrity_status(
        manifest, cleanup_receipt
    )
    cleanup_receipt_valid = cleanup_integrity["valid"]
    close_receipt_path = _workspace_dir(identifier) / "close-receipt.json"
    if cleanup_integrity["receipt_present"] and cleanup_receipt is None:
        blockers.append({"code": "cleanup_receipt_outcome_unknown"})
    elif cleanup_receipt is not None and not cleanup_receipt_valid:
        blockers.append(
            {"code": "cleanup_receipt_invalid", "integrity": cleanup_integrity}
        )
    if close_receipt is None and close_receipt_path.exists():
        blockers.append({"code": "workspace_close_outcome_unknown"})
    elif not isinstance(close_receipt, dict):
        blockers.append({"code": "workspace_not_closed"})
    elif not close_integrity["valid"]:
        blockers.append(
            {
                "code": "workspace_close_receipt_invalid",
                "integrity": close_integrity,
            }
        )
    elif close_receipt.get("state") != "complete":
        blockers.append({"code": "workspace_not_closed"})
    elif not _resource_close_contract_satisfied(manifest, close_receipt):
        blockers.append({"code": "workspace_resource_close_contract_unsatisfied"})
    if (
        fully_closed
        and _lane_backed(manifest)
        and terminal_lane_cleanup_reconciliation.get("valid") is not True
    ):
        blockers.append(
            {
                "code": "lane_owned_checkout_preserved",
                "lane_id": manifest.get("resources", {})
                .get("lane_binding", {})
                .get("lane_id"),
                "error": terminal_lane_cleanup_reconciliation.get("error"),
            }
        )
    if fully_closed:
        if liveness.get("resource_observation_error"):
            blockers.append(
                {
                    "code": "workspace_resource_outcome_unknown",
                    "error": liveness["resource_observation_error"],
                }
            )
        if liveness.get("live_resource_keys"):
            blockers.append(
                {
                    "code": "workspace_resources_live",
                    "resource_keys": liveness["live_resource_keys"],
                }
            )
        if liveness.get("execution_live_roles"):
            blockers.append(
                {
                    "code": "workspace_tasks_nonterminal",
                    "roles": liveness["execution_live_roles"],
                }
            )
        if liveness.get("recovery_attention_roles"):
            blockers.append(
                {
                    "code": "workspace_tasks_require_reconciliation",
                    "roles": liveness["recovery_attention_roles"],
                }
            )
        if liveness.get("task_observation_error_roles"):
            blockers.append(
                {
                    "code": "workspace_task_observation_error",
                    "roles": liveness["task_observation_error_roles"],
                }
            )
        if liveness.get("unresolved_task_start_roles"):
            blockers.append(
                {
                    "code": "workspace_task_start_outcome_unknown",
                    "roles": liveness["unresolved_task_start_roles"],
                }
            )
        if liveness.get("session_live"):
            blockers.append({"code": "workspace_tmux_session_live"})
    if isinstance(cleanup_intent, dict) and cleanup_intent.get("state") == "started":
        blockers.append(
            {
                "code": "cleanup_outcome_unknown",
                "intent_id": cleanup_intent.get("intent_id"),
                "archive_id": cleanup_intent.get("archive_id"),
            }
        )
    elif (
        isinstance(cleanup_intent, dict)
        and cleanup_intent.get("state") == "recovery_required"
    ):
        blockers.append(
            {
                "code": "cleanup_recovery_required",
                "intent_id": cleanup_intent.get("intent_id"),
                "archive_id": cleanup_intent.get("archive_id"),
                "lifecycle_effects": cleanup_intent.get("lifecycle_effects", {}),
            }
        )
    references, reference_scan_errors = _workspace_cleanup_references(
        writer_worktree, identifier
    )
    if reference_scan_errors:
        blockers.append(
            {
                "code": "workspace_reference_inventory_incomplete",
                "errors": reference_scan_errors,
            }
        )
    open_references = [
        item for item in references if not item["current"] and not item["closed"]
    ]
    if open_references:
        blockers.append(
            {
                "code": "worktree_referenced_by_open_workspace",
                "workspace_ids": sorted(item["workspace_id"] for item in open_references),
            }
        )
    checkout_state: dict[str, Any] = {
        "exists": False,
        "linked": False,
        "clean": False,
        "head": None,
        "branch": None,
        "checkout_key": None,
        "coordination": None,
    }
    checkout_path = Path(writer_worktree).expanduser()
    if checkout_path.is_symlink():
        blockers.append({"code": "writer_worktree_is_symlink"})
    elif not checkout_path.exists():
        if not cleanup_receipt_valid and not fully_closed:
            blockers.append({"code": "writer_worktree_missing_without_valid_cleanup_receipt"})
    elif not checkout_path.is_dir():
        blockers.append({"code": "writer_worktree_not_directory"})
    else:
        checkout_state["exists"] = True
        try:
            top_level, common_dir, record = checkouts._worktree_for_path(
                checkouts._resolve_repo(repository), checkout_path
            )
            status = checkouts._worktree_status(record)
            clean = status.get("dirty") is False
            checkout_state.update(
                {
                    "linked": True,
                    "clean": clean,
                    "head": record.get("head"),
                    "branch": record.get("branch"),
                    "checkout_key": record.get("checkout_key"),
                    "status": status,
                    "repo": str(top_level),
                }
            )
            try:
                checkout_state["physical_identity"] = (
                    physical_checkout.capture_physical_checkout_identity(checkout_path)
                )
            except Exception as exc:
                blockers.append(
                    {
                        "code": "checkout_physical_identity_unverified",
                        "error": _error_summary(exc),
                    }
                )
            if not clean:
                blockers.append(
                    {
                        "code": "checkout_not_clean_linked",
                        "error": "Checkout must be clean before archival or cleanup",
                    }
                )
            if record.get("branch") != writer_branch:
                blockers.append(
                    {
                        "code": "writer_branch_mismatch",
                        "expected": writer_branch,
                        "actual": record.get("branch"),
                    }
                )
            expected_head = (
                close_receipt.get("expected_head")
                if isinstance(close_receipt, dict)
                else None
            )
            if isinstance(expected_head, str) and record.get("head") != expected_head:
                blockers.append(
                    {
                        "code": "writer_head_mismatch",
                        "expected": expected_head,
                        "actual": record.get("head"),
                    }
                )
            coordination = _workspace_cleanup_checkout_coordination(
                checkout_path,
                top_level,
                common_dir,
                branch=writer_branch,
                owner_id=owner,
                resource_snapshot=resource_snapshot,
            )
            checkout_state["coordination"] = coordination
            if coordination.get("blocking"):
                blockers.append(
                    {
                        "code": "active_checkout_coordination",
                        "blocking_counts": coordination.get("blocking_counts", {}),
                    }
                )
            # Remote security is required only for checkout-cleanup apply, not for
            # workspace archival. Surface observation for operators; do not block
            # the archive-eligible plan phase on it.
            remote = checkouts._remote_secured_observation(record)
            checkout_state["remote_secured"] = bool(remote.get("remote_secured"))
            checkout_state["remote_secured_refs"] = list(
                remote.get("remote_secured_refs") or []
            )
            if remote.get("error"):
                checkout_state["remote_secured_error"] = remote.get("error")
        except Exception as exc:
            blockers.append(
                {
                    "code": "checkout_state_unverified",
                    "error": _error_summary(exc),
                }
            )
    if fully_closed and _lane_backed(manifest):
        terminal_lane_cleanup_reconciliation = _terminal_lane_cleanup_continuity(
            manifest,
            terminal_lane_cleanup_reconciliation,
            checkout_state,
            cleanup_intent if isinstance(cleanup_intent, dict) else None,
        )
        stale_reconciliation = {
            **stale_reconciliation,
            "terminal_lane_reconciliation": terminal_lane_cleanup_reconciliation,
        }
        if (
            terminal_lane_cleanup_reconciliation.get("valid") is not True
            and not any(item.get("code") == "lane_owned_checkout_preserved" for item in blockers)
        ):
            blockers.append(
                {
                    "code": "lane_owned_checkout_preserved",
                    "lane_id": terminal_lane_cleanup_reconciliation.get("lane_id"),
                    "error": terminal_lane_cleanup_reconciliation.get("error"),
                }
            )

    archive_lifecycle: dict[str, Any] = {
        "state": "not_archived",
        "archive_id": None,
        "archive_verified": False,
        "archive_created_at_unix": None,
        "cleanup_available_at_unix": None,
        "retention_active": False,
        "requires_fresh_cleanup_plan": False,
        "source_plan_sha256": None,
    }
    if (
        isinstance(cleanup_intent, dict)
        and cleanup_intent.get("state") in {"archived_ready", "waiting_grace"}
    ):
        archive_lifecycle = _workspace_cleanup_archive_lifecycle(
            manifest,
            cleanup_intent,
            owner,
            expected_checkout_key=(
                str(checkout_state["checkout_key"])
                if isinstance(checkout_state.get("checkout_key"), str)
                else None
            ),
        )
        if archive_lifecycle["archive_verified"] is not True:
            blockers.append(
                {
                    "code": "cleanup_archive_state_unverified",
                    "archive_id": archive_lifecycle.get("archive_id"),
                    "error": archive_lifecycle.get("error"),
                }
            )
        elif archive_lifecycle["retention_active"] is True:
            blockers.append(
                {
                    "code": "archive_retention_active",
                    "archive_id": archive_lifecycle["archive_id"],
                    "cleanup_available_at_unix": archive_lifecycle[
                        "cleanup_available_at_unix"
                    ],
                    "requires_fresh_cleanup_plan": True,
                }
            )

    stale_blockers = list(stale_reconciliation["blockers"])
    if close_receipt is None and close_receipt_path.exists():
        stale_blockers.append({"code": "workspace_close_outcome_unknown"})
    if cleanup_receipt is not None or cleanup_integrity["receipt_present"]:
        stale_blockers.append({"code": "workspace_cleanup_state_present"})
    if cleanup_intent is not None:
        stale_blockers.append({"code": "workspace_cleanup_intent_present"})
    if checkout_state["exists"] and not checkout_state["clean"]:
        stale_blockers.append({"code": "stale_workspace_dirty_checkout"})
    if reference_scan_errors:
        stale_blockers.append(
            {
                "code": "workspace_reference_inventory_incomplete",
                "errors": reference_scan_errors,
            }
        )
    if open_references:
        stale_blockers.append(
            {
                "code": "shared_worktree_open_reference",
                "workspace_ids": sorted(item["workspace_id"] for item in open_references),
            }
        )
    coordination = checkout_state.get("coordination")
    if isinstance(coordination, dict) and coordination.get("blocking"):
        stale_blockers.append(
            {
                "code": "stale_workspace_checkout_coordination_active",
                "blocking_counts": coordination.get("blocking_counts", {}),
            }
        )
    legacy_absence_reconciliation = bool(
        not checkout_state["exists"]
        and manifest.get("runtime_identity") is None
        and cleanup_receipt is None
        and cleanup_intent is None
    )
    stale_reconciliation = {
        **stale_reconciliation,
        "eligible": not stale_blockers,
        "blockers": stale_blockers,
        "reconciliation_kind": (
            "legacy_absence" if legacy_absence_reconciliation else "stale_abandonment"
        ),
        "closure_outcome": (
            "abandoned_legacy_workspace"
            if legacy_absence_reconciliation
            else "abandoned_stale_workspace"
        ),
        "legacy_absence_receipt_required": legacy_absence_reconciliation,
    }
    session_name = manifest.get("session_name")
    exact_idle_tmux_session_live = bool(
        liveness.get("session_live") is True
        and isinstance(session_name, str)
        and session_name
        and _tmux_has_exact_session(session_name)
    )
    idle_tmux_transition_eligible = bool(
        exact_idle_tmux_session_live
        and liveness.get("operationally_live") is False
        and liveness.get("session_only_non_authoritative") is True
        and isinstance(session_name, str)
        and session_name
        and stale_reconciliation["reconciliation_kind"] == "stale_abandonment"
        and checkout_state["exists"]
        and checkout_state["linked"]
        and checkout_state["clean"]
        and len(stale_blockers) == 1
        and stale_blockers[0].get("code") == "workspace_idle_tmux_cleanup_required"
    )
    stale_reconciliation["idle_tmux_transition"] = {
        "eligible": idle_tmux_transition_eligible,
        "action": "remove-idle-tmux-and-mark-stale-workspace-abandoned",
        "confirmation_required": "remove-idle-tmux-and-mark-stale-workspace-abandoned",
        "session_name": session_name,
        "exact_session_live": exact_idle_tmux_session_live,
        "removes_tmux": True,
        "mutates_tasks": False,
        "mutates_resources": False,
        "removes_worktree": False,
        "deletes_workspace_evidence": False,
    }
    if cleanup_receipt_valid and checkout_state["exists"]:
        blockers.append({"code": "writer_worktree_reappeared_after_cleanup"})
    already_cleaned = bool(cleanup_receipt_valid and not checkout_state["exists"])
    already_absent = bool(
        fully_closed
        and not checkout_state["exists"]
        and not cleanup_receipt_valid
        and not blockers
    )
    base_eligible = (
        not blockers and checkout_state["exists"] and checkout_state["linked"]
    )
    cleanup_intent_state = (
        cleanup_intent.get("state") if isinstance(cleanup_intent, dict) else None
    )
    if (
        fully_closed
        and _lane_backed(manifest)
        and terminal_lane_cleanup_reconciliation.get("valid") is not True
    ):
        lifecycle_state = "lane_owned_preserved"
    elif cleanup_receipt_valid:
        lifecycle_state = "cleaned"
    elif cleanup_intent_state in {"archived_ready", "waiting_grace"}:
        lifecycle_state = str(archive_lifecycle["state"])
    elif cleanup_intent_state == "started":
        lifecycle_state = "cleanup_outcome_unknown"
    elif cleanup_intent_state == "recovery_required":
        lifecycle_state = "cleanup_recovery_required"
    elif (
        fully_closed
        and _lane_backed(manifest)
        and terminal_lane_cleanup_reconciliation.get("valid") is True
        and not checkout_state["exists"]
    ):
        lifecycle_state = "terminal_lane_historical_absent"
    else:
        lifecycle_state = "archive_eligible"
    archive_eligible = bool(base_eligible and lifecycle_state == "archive_eligible")
    physical_cleanup_eligible = bool(
        base_eligible and lifecycle_state == "archived_ready_for_cleanup"
    )
    eligible = archive_eligible or physical_cleanup_eligible
    cleanup_method = {
        "archive_eligible": "archive-recovery-refs",
        "archived_waiting_for_cleanup": "wait-for-retention",
        "archived_ready_for_cleanup": "remove-archived-linked-checkout",
        "archive_state_unverified": "verify-archive-state",
        "cleaned": "none",
        "lane_owned_preserved": "none",
        "terminal_lane_historical_absent": "none",
    }.get(lifecycle_state, "reconcile-cleanup-state")
    body = {
        "schema_version": 1,
        "operation": "agent-workspace-cleanup",
        "workspace_id": identifier,
        "owner_id": owner,
        "repository": repository,
        "writer_worktree": writer_worktree,
        "writer_branch": writer_branch,
        "closed": fully_closed,
        "closure_outcome": (
            close_receipt.get("closure_outcome")
            if isinstance(close_receipt, dict)
            else None
        ),
        "resources_released": (
            close_receipt.get("resources_released")
            if isinstance(close_receipt, dict)
            else None
        ),
        "close_receipt_integrity": close_integrity,
        "cleanup_receipt_integrity": cleanup_integrity,
        "workspace_references": references,
        "workspace_reference_scan_errors": reference_scan_errors,
        "liveness": liveness,
        "stale_reconciliation": stale_reconciliation,
        "checkout": checkout_state,
        "prior_failed_intent": (
            cleanup_intent
            if isinstance(cleanup_intent, dict) and cleanup_intent.get("state") == "failed"
            else None
        ),
        "already_cleaned": already_cleaned,
        "already_absent": already_absent,
        "lifecycle_state": lifecycle_state,
        "archive_lifecycle": archive_lifecycle,
        "archive_eligible": archive_eligible,
        "physical_cleanup_eligible": physical_cleanup_eligible,
        "eligible": eligible,
        "blockers": blockers,
        "historical_evidence_preserved": True,
        "workspace_state_deleted": False,
        "execution_authorized": False,
        "cleanup_method": cleanup_method,
        "confirmation_required": "archive-and-remove-worktree",
        "does_not_establish": [
            "branch_merge_readiness",
            "pull_request_truth",
            "permission_to_delete_workspace_evidence",
        ],
    }
    return {**body, "plan_sha256": _sha256_json(body)}


def _workspace_cleanup_plan_current(manifest: dict[str, Any]) -> dict[str, Any]:
    """Revalidate one cleanup plan against one fresh read-only lease snapshot."""
    return _workspace_cleanup_plan_data(
        manifest,
        resource_snapshot=_workspace_cleanup_resource_snapshot(),
        task_reader=_workspace_cleanup_task_public,
    )


@mcp.tool(name="grabowski_agent_workspace_cleanup_plan", annotations=READ_ONLY)
def grabowski_agent_workspace_cleanup_plan(
    workspace_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Inventory cleanup eligibility without deleting workspace evidence or a checkout."""
    operator._require_operator_capability("durable_job")
    operator._require_operator_capability("git_cli")
    operator._require_operator_capability("resource_lease")
    operator._require_operator_capability("tmux_interaction")
    selected: list[str]
    if workspace_ids is None:
        if not WORKSPACE_ROOT.exists():
            selected = []
        elif WORKSPACE_ROOT.is_symlink() or not WORKSPACE_ROOT.is_dir():
            raise AgentWorkspaceError("workspace root must be a real directory")
        else:
            selected = sorted(
                directory.name
                for directory in WORKSPACE_ROOT.iterdir()
                if directory.is_dir()
                and not directory.is_symlink()
                and WORKSPACE_ID_RE.fullmatch(directory.name) is not None
            )
    else:
        if not isinstance(workspace_ids, list) or not workspace_ids:
            raise AgentWorkspaceError("workspace_ids must be a non-empty list or null")
        selected = []
        for raw in workspace_ids:
            identifier = _required_string(raw, "workspace_id", max_length=80)
            if WORKSPACE_ID_RE.fullmatch(identifier) is None:
                raise AgentWorkspaceError(f"invalid workspace_id: {identifier}")
            if identifier not in selected:
                selected.append(identifier)
    if len(selected) > MAX_CLEANUP_WORKSPACES:
        raise AgentWorkspaceError(
            f"cleanup inventory exceeds {MAX_CLEANUP_WORKSPACES} workspaces"
        )
    resource_snapshot = _workspace_cleanup_resource_snapshot()
    plans = [
        _workspace_cleanup_plan_data(
            _manifest(identifier),
            resource_snapshot=resource_snapshot,
            task_reader=_workspace_cleanup_task_public,
        )
        for identifier in selected
    ]
    summary = {
        "workspace_count": len(plans),
        "eligible_count": sum(1 for plan in plans if plan["eligible"]),
        "already_cleaned_count": sum(1 for plan in plans if plan["already_cleaned"]),
        "already_absent_count": sum(1 for plan in plans if plan["already_absent"]),
        "stale_reconciliation_eligible_count": sum(
            1 for plan in plans if plan["stale_reconciliation"]["eligible"]
        ),
        "legacy_absence_reconciliation_eligible_count": sum(
            1
            for plan in plans
            if plan["stale_reconciliation"]["eligible"]
            and plan["stale_reconciliation"].get("reconciliation_kind") == "legacy_absence"
        ),
        "operationally_live_count": sum(
            1 for plan in plans if plan["liveness"].get("operationally_live")
        ),
        "session_only_non_authoritative_count": sum(
            1
            for plan in plans
            if plan["liveness"].get("session_only_non_authoritative")
        ),
        "blocked_count": sum(
            1
            for plan in plans
            if not plan["eligible"]
            and not plan["already_cleaned"]
            and not plan["already_absent"]
        ),
    }
    body = {
        "schema_version": 1,
        "report_kind": "agent_workspace_cleanup_inventory",
        "owner_strategy": "derived-per-workspace",
        "plans": plans,
        "summary": summary,
        "execution_authorized": False,
        "historical_evidence_preserved": True,
    }
    return {**body, "inventory_sha256": _sha256_json(body)}



def _load_or_create_legacy_absence_receipt(
    manifest: dict[str, Any], plan: dict[str, Any]
) -> dict[str, Any]:
    path = _workspace_dir(str(manifest["workspace_id"])) / "legacy-absence-receipt.json"
    if path.exists():
        existing = _load_json(path)
        if _legacy_absence_receipt_valid(
            manifest,
            existing,
            expected_plan_sha256=plan.get("plan_sha256"),
        ):
            return existing
        raise AgentWorkspaceError(
            "existing legacy absence receipt is invalid or bound to another lifecycle plan"
        )
    body = {
        "schema_version": 1,
        "workspace_id": manifest["workspace_id"],
        "source_plan_sha256": plan["plan_sha256"],
        "repository": manifest["repository"],
        "writer_worktree": manifest["writer_worktree"],
        "writer_branch": manifest["writer_branch"],
        "workspace_created_at": manifest.get("created_at"),
        "observed_worktree_absent": True,
        "liveness_sha256": _sha256_json(plan["liveness"]),
        "workspace_reference_inventory_sha256": _sha256_json(
            {
                "references": plan["workspace_references"],
                "errors": plan["workspace_reference_scan_errors"],
            }
        ),
        "task_mutation_performed": False,
        "resource_mutation_performed": False,
        "tmux_mutation_performed": False,
        "worktree_mutation_performed": False,
        "historical_evidence_preserved": True,
        "recorded_at": _utc(),
    }
    receipt = {**body, "receipt_sha256": _sha256_json(body)}
    _atomic_json(path, receipt)
    return receipt


@mcp.tool(name="grabowski_agent_workspace_reconcile_stale", annotations=MUTATING)
def grabowski_agent_workspace_reconcile_stale(
    workspace_id: str,
    expected_plan_sha256: str,
    confirmation: str = "",
) -> dict[str, Any]:
    """Mark one provably inactive stale workspace abandoned without stopping or deleting anything."""
    operator._require_operator_mutation("durable_job")
    operator._require_operator_mutation("git_cli")
    operator._require_operator_mutation("resource_lease")
    operator._require_operator_mutation("tmux_interaction")
    identifier = _required_string(workspace_id, "workspace_id", max_length=80)
    if WORKSPACE_ID_RE.fullmatch(identifier) is None:
        raise AgentWorkspaceError(f"invalid workspace_id: {identifier}")
    expected_hash = _required_string(
        expected_plan_sha256, "expected_plan_sha256", max_length=64
    )
    if SHA256_RE.fullmatch(expected_hash) is None:
        raise AgentWorkspaceError("expected_plan_sha256 must be a lowercase SHA-256")
    if confirmation != "mark-stale-workspace-abandoned":
        raise AgentWorkspaceError(
            "confirmation must be exactly 'mark-stale-workspace-abandoned'"
        )
    with _lock(identifier):
        manifest = _manifest(identifier)
        existing = manifest.get("close_receipt")
        if isinstance(existing, dict) and _close_integrity_status(manifest, existing)["valid"]:
            return {
                "workspace_id": identifier,
                "state": "already_closed",
                "idempotent": True,
                "close_receipt": existing,
            }
        plan = _workspace_cleanup_plan_current(manifest)
        if plan["plan_sha256"] != expected_hash:
            raise AgentWorkspaceError("workspace lifecycle plan is stale; rerun cleanup_plan")
        stale = plan["stale_reconciliation"]
        if not stale["eligible"]:
            return {
                "workspace_id": identifier,
                "state": "stale_reconciliation_blocked",
                "idempotent": False,
                "plan": plan,
            }
        task_states = plan["liveness"]["task_states"]
        failed_roles = sorted(
            role_name
            for role_name, task in task_states.items()
            if task.get("task_id") is not None and task.get("state") != "completed"
        )
        closure_outcome = str(stale["closure_outcome"])
        legacy_absence_receipt = (
            _load_or_create_legacy_absence_receipt(manifest, plan)
            if stale.get("reconciliation_kind") == "legacy_absence"
            else None
        )
        lane_mode = _lane_backed(manifest)
        resources_value = manifest.get("resources")
        if lane_mode and (
            not isinstance(resources_value, dict)
            or not isinstance(resources_value.get("lease_keys"), list)
        ):
            raise AgentWorkspaceError("lane-backed workspace resource binding is invalid")
        expected_resource_keys = (
            sorted(resources_value["lease_keys"]) if lane_mode else []
        )
        terminal_lane = (
            stale.get("terminal_lane_reconciliation") if lane_mode else None
        )
        receipt = {
            "schema_version": 1,
            "state": "complete",
            "workspace_id": identifier,
            "source_plan_sha256": expected_hash,
            "expected_head": plan["checkout"]["head"],
            "closed_at": _utc(),
            "task_states": task_states,
            "cancelled_roles": [],
            "writer_worktree": manifest["writer_worktree"],
            "writer_branch": manifest["writer_branch"],
            "worktree_preserved": bool(plan["checkout"]["exists"]),
            "branch_preserved": bool(plan["checkout"]["exists"]),
            "dirty": None if not plan["checkout"]["exists"] else not plan["checkout"]["clean"],
            "tmux_removed": False,
            "resources_released": not lane_mode,
            "released_resource_keys": [],
            "remaining_resource_keys": expected_resource_keys,
            "resource_release_error": None,
            "no_unsecured_changes_discarded": True,
            "failed_roles": failed_roles,
            "abandon_failed_roles": True,
            "closure_outcome": closure_outcome,
            "stale_reconciliation": True,
            "reconciliation_kind": stale["reconciliation_kind"],
            "legacy_absence_reconciliation": legacy_absence_receipt is not None,
            "legacy_absence_receipt_sha256": (
                legacy_absence_receipt["receipt_sha256"]
                if legacy_absence_receipt is not None
                else None
            ),
            "task_mutation_performed": False,
            "resource_mutation_performed": False,
            "worktree_mutation_performed": False,
            "historical_evidence_preserved": True,
        }
        if lane_mode:
            if not isinstance(terminal_lane, dict) or terminal_lane.get("valid") is not True:
                raise AgentWorkspaceError(
                    "terminal Work Lane reconciliation evidence is invalid"
                )
            receipt.update(
                {
                    "lane_resources_preserved": True,
                    "workspace_resources_owned": False,
                    "resource_release_not_applicable": (
                        "Work Lane exclusively owned resource release; terminal "
                        "closeout already settled it"
                    ),
                    "terminal_lane_reconciliation": terminal_lane,
                    "checkout_lifecycle_decision": (
                        _terminal_lane_owned_checkout_decision(
                            manifest, plan["checkout"], terminal_lane
                        )
                    ),
                }
            )
        receipt["receipt_sha256"] = _sha256_json(receipt)
        _atomic_json(_workspace_dir(identifier) / "close-receipt.json", receipt)
        manifest["close_receipt"] = receipt
        _append_workspace_event(
            manifest,
            "workspace_stale_reconciled",
            outcome=closure_outcome,
            evidence={
                "receipt_sha256": receipt["receipt_sha256"],
                "source_plan_sha256": expected_hash,
                "task_mutation_performed": False,
                "resource_mutation_performed": False,
                "worktree_mutation_performed": False,
                "reconciliation_kind": stale["reconciliation_kind"],
                "legacy_absence_receipt_sha256": (
                    legacy_absence_receipt["receipt_sha256"]
                    if legacy_absence_receipt is not None
                    else None
                ),
            },
        )
        _write_manifest(manifest)
    base._append_audit(
        {
            "timestamp_unix": _now(),
            "operation": "agent-workspace-stale-reconcile",
            "workspace_id": identifier,
            "source_plan_sha256": expected_hash,
            "closure_outcome": closure_outcome,
            "reconciliation_kind": stale["reconciliation_kind"],
            "legacy_absence_receipt_sha256": (
                legacy_absence_receipt["receipt_sha256"]
                if legacy_absence_receipt is not None
                else None
            ),
            "task_mutation_performed": False,
            "resource_mutation_performed": False,
            "worktree_mutation_performed": False,
            "historical_evidence_preserved": True,
        }
    )
    return {
        "workspace_id": identifier,
        "state": (
            "legacy_workspace_reconciled"
            if closure_outcome == "abandoned_legacy_workspace"
            else "stale_workspace_reconciled"
        ),
        "idempotent": False,
        "close_receipt": receipt,
        "legacy_absence_receipt": legacy_absence_receipt,
        "worktree_preserved": receipt["worktree_preserved"],
        "historical_evidence_preserved": True,
    }


def _idle_tmux_transition_intent_path(workspace_id: str) -> Path:
    return _workspace_dir(workspace_id) / "idle-tmux-transition-intent.json"


def _idle_tmux_transition_receipt_path(workspace_id: str) -> Path:
    return _workspace_dir(workspace_id) / "idle-tmux-transition-receipt.json"


def _verified_idle_tmux_transition_intent(workspace_id: str) -> dict[str, Any] | None:
    path = _idle_tmux_transition_intent_path(workspace_id)
    try:
        value = _load_json(path)
    except FileNotFoundError:
        return None
    legacy_keys = {
        "schema_version",
        "kind",
        "workspace_id",
        "source_plan_sha256",
        "session_name",
        "prepared_at",
        "mutation_performed",
        "historical_evidence_preserved",
        "intent_sha256",
    }
    schema_version = value.get("schema_version")
    expected_keys = legacy_keys if schema_version == 1 else legacy_keys | {"session_identity"}
    if schema_version not in {1, 2} or set(value) != expected_keys:
        raise AgentWorkspaceActionError("idle tmux transition intent fields are invalid")
    digest = value.get("intent_sha256")
    if not isinstance(digest, str) or SHA256_RE.fullmatch(digest) is None:
        raise AgentWorkspaceActionError("idle tmux transition intent digest is invalid")
    body = dict(value)
    body.pop("intent_sha256")
    if _sha256_json(body) != digest:
        raise AgentWorkspaceActionError("idle tmux transition intent digest mismatch")
    if (
        value.get("kind") != "grabowski_agent_workspace_idle_tmux_transition_intent"
        or value.get("workspace_id") != workspace_id
        or not isinstance(value.get("source_plan_sha256"), str)
        or SHA256_RE.fullmatch(str(value["source_plan_sha256"])) is None
        or not isinstance(value.get("session_name"), str)
        or not value["session_name"]
        or value.get("mutation_performed") is not False
        or value.get("historical_evidence_preserved") is not True
        or (schema_version == 2 and not _valid_tmux_session_identity(value.get("session_identity")))
    ):
        raise AgentWorkspaceActionError("idle tmux transition intent contract is invalid")
    return value


def _prepare_idle_tmux_transition_intent(
    workspace_id: str,
    *,
    source_plan_sha256: str,
    session_name: str,
    session_identity: dict[str, Any],
) -> dict[str, Any]:
    if not _valid_tmux_session_identity(session_identity):
        raise AgentWorkspaceActionError("idle tmux transition session identity is invalid")
    existing = _verified_idle_tmux_transition_intent(workspace_id)
    if existing is not None:
        if (
            existing["source_plan_sha256"] != source_plan_sha256
            or existing["session_name"] != session_name
            or (
                existing.get("session_identity") is not None
                and existing["session_identity"] != session_identity
            )
        ):
            raise AgentWorkspaceActionError(
                "idle tmux transition intent conflicts with the requested plan"
            )
        return existing
    body = {
        "schema_version": 2,
        "kind": "grabowski_agent_workspace_idle_tmux_transition_intent",
        "workspace_id": workspace_id,
        "source_plan_sha256": source_plan_sha256,
        "session_name": session_name,
        "session_identity": dict(session_identity),
        "prepared_at": _utc(),
        "mutation_performed": False,
        "historical_evidence_preserved": True,
    }
    intent = {**body, "intent_sha256": _sha256_json(body)}
    _atomic_json(_idle_tmux_transition_intent_path(workspace_id), intent)
    return intent


def _verified_idle_tmux_transition_receipt(workspace_id: str) -> dict[str, Any] | None:
    path = _idle_tmux_transition_receipt_path(workspace_id)
    try:
        value = _load_json(path)
    except FileNotFoundError:
        return None
    digest = value.get("receipt_sha256")
    if not isinstance(digest, str) or SHA256_RE.fullmatch(digest) is None:
        raise AgentWorkspaceActionError(
            "idle tmux transition receipt digest is invalid"
        )
    body = dict(value)
    body.pop("receipt_sha256")
    if _sha256_json(body) != digest:
        raise AgentWorkspaceActionError("idle tmux transition receipt digest mismatch")
    required = {
        "schema_version",
        "workspace_id",
        "source_plan_sha256",
        "session_name",
        "tmux_removed",
        "tmux_mutation_performed",
        "task_mutation_performed",
        "resource_mutation_performed",
        "worktree_mutation_performed",
        "historical_evidence_preserved",
        "transitioned_at",
        "receipt_sha256",
    }
    if not required.issubset(value):
        raise AgentWorkspaceActionError(
            "idle tmux transition receipt fields are incomplete"
        )
    if (
        value.get("schema_version") not in {1, 2}
        or value.get("workspace_id") != workspace_id
        or not isinstance(value.get("source_plan_sha256"), str)
        or SHA256_RE.fullmatch(str(value["source_plan_sha256"])) is None
        or not isinstance(value.get("session_name"), str)
        or not value["session_name"]
        or value.get("tmux_removed") is not True
        or not isinstance(value.get("tmux_mutation_performed"), bool)
        or value.get("task_mutation_performed") is not False
        or value.get("resource_mutation_performed") is not False
        or value.get("worktree_mutation_performed") is not False
        or value.get("historical_evidence_preserved") is not True
        or (
            value.get("schema_version") == 2
            and not _valid_tmux_session_identity(value.get("session_identity"))
        )
    ):
        raise AgentWorkspaceActionError(
            "idle tmux transition receipt contract is invalid"
        )
    source_intent_sha256 = value.get("source_intent_sha256")
    if source_intent_sha256 is not None and (
        not isinstance(source_intent_sha256, str)
        or SHA256_RE.fullmatch(source_intent_sha256) is None
    ):
        raise AgentWorkspaceActionError(
            "idle tmux transition receipt intent binding is invalid"
        )
    recovered = value.get("recovered_after_ambiguous_effect")
    if recovered is not None and not isinstance(recovered, bool):
        raise AgentWorkspaceActionError(
            "idle tmux transition receipt recovery marker is invalid"
        )
    return value


def _publish_idle_tmux_transition_receipt(
    manifest: dict[str, Any],
    *,
    source_plan_sha256: str,
    session_name: str,
    intent: dict[str, Any],
    tmux_mutation_performed: bool,
    recovered_after_ambiguous_effect: bool,
) -> dict[str, Any]:
    identifier = str(manifest["workspace_id"])
    existing = _verified_idle_tmux_transition_receipt(identifier)
    if existing is not None:
        if (
            existing["source_plan_sha256"] != source_plan_sha256
            or existing["session_name"] != session_name
        ):
            raise AgentWorkspaceActionError(
                "idle tmux transition receipt conflicts with the requested plan"
            )
        return existing
    session_identity = intent.get("session_identity")
    body = {
        "schema_version": 2 if session_identity is not None else 1,
        "workspace_id": identifier,
        "source_plan_sha256": source_plan_sha256,
        "source_intent_sha256": intent["intent_sha256"],
        "session_name": session_name,
        **({"session_identity": dict(session_identity)} if session_identity is not None else {}),
        "tmux_removed": True,
        "tmux_mutation_performed": tmux_mutation_performed,
        "recovered_after_ambiguous_effect": recovered_after_ambiguous_effect,
        "task_mutation_performed": False,
        "resource_mutation_performed": False,
        "worktree_mutation_performed": False,
        "historical_evidence_preserved": True,
        "transitioned_at": _utc(),
    }
    receipt = {**body, "receipt_sha256": _sha256_json(body)}
    _atomic_json(_idle_tmux_transition_receipt_path(identifier), receipt)
    return receipt


def _persist_idle_tmux_transition_manifest(
    manifest: dict[str, Any], transition_receipt: dict[str, Any]
) -> None:
    identifier = str(manifest["workspace_id"])
    existing = manifest.get("idle_tmux_transition_receipt")
    if isinstance(existing, dict):
        if existing != transition_receipt:
            raise AgentWorkspaceActionError(
                "workspace manifest has conflicting idle tmux transition evidence"
            )
        return
    manifest["idle_tmux_transition_receipt"] = transition_receipt
    base._append_audit(
        {
            "timestamp_unix": _now(),
            "operation": "agent-workspace-idle-tmux-remove",
            "workspace_id": identifier,
            "source_plan_sha256": transition_receipt["source_plan_sha256"],
            "session_name": transition_receipt["session_name"],
            "receipt_sha256": transition_receipt["receipt_sha256"],
            "source_intent_sha256": transition_receipt.get("source_intent_sha256"),
            "tmux_removed": True,
            "tmux_mutation_performed": transition_receipt["tmux_mutation_performed"],
            "recovered_after_ambiguous_effect": transition_receipt.get(
                "recovered_after_ambiguous_effect", False
            ),
            "historical_evidence_preserved": True,
        }
    )
    _append_workspace_event(
        manifest,
        "workspace_idle_tmux_removed",
        outcome="verified",
        evidence={
            "source_plan_sha256": transition_receipt["source_plan_sha256"],
            "session_name": transition_receipt["session_name"],
            "receipt_sha256": transition_receipt["receipt_sha256"],
            "source_intent_sha256": transition_receipt.get("source_intent_sha256"),
            "tmux_mutation_performed": transition_receipt["tmux_mutation_performed"],
            "recovered_after_ambiguous_effect": transition_receipt.get(
                "recovered_after_ambiguous_effect", False
            ),
        },
    )
    _write_manifest(manifest)


@mcp.tool(name="grabowski_agent_workspace_reconcile_idle_tmux", annotations=MUTATING)
def grabowski_agent_workspace_reconcile_idle_tmux(
    workspace_id: str,
    expected_plan_sha256: str,
    confirmation: str = "",
) -> dict[str, Any]:
    """Remove one exact non-authoritative idle tmux session, then stale-reconcile the workspace."""
    operator._require_operator_mutation("durable_job")
    operator._require_operator_mutation("git_cli")
    operator._require_operator_mutation("resource_lease")
    operator._require_operator_mutation("tmux_interaction")
    identifier = _required_string(workspace_id, "workspace_id", max_length=80)
    if WORKSPACE_ID_RE.fullmatch(identifier) is None:
        raise AgentWorkspaceError(f"invalid workspace_id: {identifier}")
    expected_hash = _required_string(
        expected_plan_sha256, "expected_plan_sha256", max_length=64
    )
    if SHA256_RE.fullmatch(expected_hash) is None:
        raise AgentWorkspaceError("expected_plan_sha256 must be a lowercase SHA-256")
    required_confirmation = "remove-idle-tmux-and-mark-stale-workspace-abandoned"
    if confirmation != required_confirmation:
        raise AgentWorkspaceError(
            f"confirmation must be exactly '{required_confirmation}'"
        )
    tmux_mutation_performed_this_call = False
    with _lock(identifier):
        manifest = _manifest(identifier)
        existing = manifest.get("close_receipt")
        if (
            isinstance(existing, dict)
            and _close_integrity_status(manifest, existing)["valid"]
        ):
            return {
                "workspace_id": identifier,
                "state": "already_closed",
                "idempotent": True,
                "close_receipt": existing,
                "tmux_removed": False,
                "tmux_mutation_performed": False,
                "tmux_mutation_performed_this_call": False,
            }
        transition_receipt = _verified_idle_tmux_transition_receipt(identifier)
        intent = _verified_idle_tmux_transition_intent(identifier)
        recovery_source_plan_sha256 = (
            str(transition_receipt["source_plan_sha256"])
            if transition_receipt is not None
            else str(intent["source_plan_sha256"])
            if intent is not None
            else None
        )
        recovery_expected_matches = recovery_source_plan_sha256 == expected_hash
        recovery_current_plan: dict[str, Any] | None = None
        if recovery_source_plan_sha256 is not None and not recovery_expected_matches:
            recovery_current_plan = _workspace_cleanup_plan_current(manifest)
            recovery_expected_matches = (
                recovery_current_plan["plan_sha256"] == expected_hash
            )
        if transition_receipt is not None and recovery_expected_matches:
            session_name = str(transition_receipt["session_name"])
            if _tmux_has_exact_session(session_name):
                raise AgentWorkspaceActionError(
                    "idle tmux transition receipt conflicts with a live exact session"
                )
            _persist_idle_tmux_transition_manifest(manifest, transition_receipt)
        elif intent is not None and recovery_expected_matches:
            session_name = str(intent["session_name"])
            live_identity = _tmux_exact_session_identity(session_name)
            intended_identity = intent.get("session_identity")
            if live_identity is None:
                transition_receipt = _publish_idle_tmux_transition_receipt(
                    manifest,
                    source_plan_sha256=str(intent["source_plan_sha256"]),
                    session_name=session_name,
                    intent=intent,
                    tmux_mutation_performed=False,
                    recovered_after_ambiguous_effect=True,
                )
                _persist_idle_tmux_transition_manifest(manifest, transition_receipt)
            else:
                if intended_identity is None:
                    raise AgentWorkspaceActionError(
                        "legacy idle tmux transition intent cannot authorize removal of a live exact session"
                    )
                if live_identity != intended_identity:
                    raise AgentWorkspaceActionError(
                        "idle tmux transition intent conflicts with a recreated same-name session"
                    )
                recovery_live_plan = _workspace_cleanup_plan_current(manifest)
                recovery_transition = recovery_live_plan["stale_reconciliation"].get(
                    "idle_tmux_transition"
                )
                if (
                    not isinstance(recovery_transition, dict)
                    or recovery_transition.get("eligible") is not True
                    or recovery_transition.get("session_name") != session_name
                ):
                    raise AgentWorkspaceActionError(
                        "idle tmux transition intent is no longer eligible under current workspace liveness"
                    )
                if _tmux_exact_session_identity(session_name) != intended_identity:
                    raise AgentWorkspaceActionError(
                        "idle tmux session lifetime changed before retry removal"
                    )
                killed = _tmux_result(
                    ["kill-session", "-t", str(intended_identity["session_id"])]
                )
                tmux_mutation_performed_this_call = killed.get("returncode") == 0
                remaining_identity = _tmux_exact_session_identity(session_name)
                if remaining_identity == intended_identity:
                    raise AgentWorkspaceActionError(
                        str(killed.get("stderr") or "idle tmux session removal failed")
                    )
                transition_receipt = _publish_idle_tmux_transition_receipt(
                    manifest,
                    source_plan_sha256=str(intent["source_plan_sha256"]),
                    session_name=session_name,
                    intent=intent,
                    tmux_mutation_performed=tmux_mutation_performed_this_call,
                    recovered_after_ambiguous_effect=True,
                )
                _persist_idle_tmux_transition_manifest(manifest, transition_receipt)
        else:
            plan = recovery_current_plan or _workspace_cleanup_plan_current(manifest)
            if plan["plan_sha256"] != expected_hash:
                raise AgentWorkspaceError(
                    "workspace lifecycle plan is stale; rerun cleanup_plan"
                )
            transition = plan["stale_reconciliation"].get("idle_tmux_transition")
            if (
                not isinstance(transition, dict)
                or transition.get("eligible") is not True
            ):
                return {
                    "workspace_id": identifier,
                    "state": "idle_tmux_transition_blocked",
                    "idempotent": False,
                    "plan": plan,
                }
            session_name = transition.get("session_name")
            if not isinstance(session_name, str) or not session_name:
                raise AgentWorkspaceError(
                    "idle tmux transition has no exact session binding"
                )
            pre_mutation_plan = _workspace_cleanup_plan_current(manifest)
            if pre_mutation_plan["plan_sha256"] != expected_hash:
                raise AgentWorkspaceError(
                    "workspace lifecycle plan changed before idle tmux removal; rerun cleanup_plan"
                )
            pre_mutation_transition = pre_mutation_plan["stale_reconciliation"].get(
                "idle_tmux_transition"
            )
            if (
                not isinstance(pre_mutation_transition, dict)
                or pre_mutation_transition.get("eligible") is not True
                or pre_mutation_transition.get("session_name") != session_name
            ):
                raise AgentWorkspaceError("idle tmux transition changed before removal")
            session_identity = _tmux_exact_session_identity(session_name)
            if session_identity is None:
                raise AgentWorkspaceActionError(
                    "idle tmux transition exact session identity is unavailable"
                )
            intent = _prepare_idle_tmux_transition_intent(
                identifier,
                source_plan_sha256=expected_hash,
                session_name=session_name,
                session_identity=session_identity,
            )
            base._append_audit(
                {
                    "timestamp_unix": _now(),
                    "operation": "agent-workspace-idle-tmux-transition-start",
                    "workspace_id": identifier,
                    "source_plan_sha256": expected_hash,
                    "source_intent_sha256": intent["intent_sha256"],
                    "session_name": session_name,
                    "session_identity": session_identity,
                    "confirmation": required_confirmation,
                    "mutation_performed": False,
                }
            )
            current_identity = _tmux_exact_session_identity(session_name)
            if current_identity != session_identity:
                raise AgentWorkspaceActionError(
                    "idle tmux session lifetime changed before removal"
                )
            killed = _tmux_result(
                ["kill-session", "-t", str(session_identity["session_id"])]
            )
            tmux_mutation_performed_this_call = killed.get("returncode") == 0
            remaining_identity = _tmux_exact_session_identity(session_name)
            if remaining_identity == session_identity:
                raise AgentWorkspaceActionError(
                    str(killed.get("stderr") or "idle tmux session removal failed")
                )
            transition_receipt = _publish_idle_tmux_transition_receipt(
                manifest,
                source_plan_sha256=expected_hash,
                session_name=session_name,
                intent=intent,
                tmux_mutation_performed=tmux_mutation_performed_this_call,
                recovered_after_ambiguous_effect=False,
            )
            _persist_idle_tmux_transition_manifest(manifest, transition_receipt)
        post_tmux_plan = _workspace_cleanup_plan_current(manifest)
        post_tmux_plan_sha256 = str(post_tmux_plan["plan_sha256"])
        source_plan_sha256 = str(transition_receipt["source_plan_sha256"])
        tmux_mutation_performed = bool(transition_receipt["tmux_mutation_performed"])
        recovered_after_ambiguous_effect = bool(
            transition_receipt.get("recovered_after_ambiguous_effect", False)
        )
        if not post_tmux_plan["stale_reconciliation"]["eligible"]:
            return {
                "workspace_id": identifier,
                "state": "idle_tmux_removed_stale_reconciliation_blocked",
                "idempotent": False,
                "source_plan_sha256": source_plan_sha256,
                "post_tmux_plan_sha256": post_tmux_plan_sha256,
                "tmux_removed": True,
                "tmux_mutation_performed": tmux_mutation_performed,
                "tmux_mutation_performed_this_call": tmux_mutation_performed_this_call,
                "recovered_after_ambiguous_effect": recovered_after_ambiguous_effect,
                "idle_tmux_transition_receipt": transition_receipt,
                "plan": post_tmux_plan,
            }
    try:
        close_result = grabowski_agent_workspace_reconcile_stale(
            identifier,
            post_tmux_plan_sha256,
            "mark-stale-workspace-abandoned",
        )
    except AgentWorkspaceError as exc:
        if "workspace lifecycle plan is stale" not in str(exc):
            raise
        with _lock(identifier):
            current_plan = _workspace_cleanup_plan_current(_manifest(identifier))
        return {
            "workspace_id": identifier,
            "state": "idle_tmux_removed_stale_reconciliation_blocked",
            "idempotent": False,
            "source_plan_sha256": source_plan_sha256,
            "post_tmux_plan_sha256": post_tmux_plan_sha256,
            "tmux_removed": True,
            "tmux_mutation_performed": tmux_mutation_performed,
            "tmux_mutation_performed_this_call": tmux_mutation_performed_this_call,
            "recovered_after_ambiguous_effect": recovered_after_ambiguous_effect,
            "idle_tmux_transition_receipt": transition_receipt,
            "reconciliation_error": str(exc),
            "plan": current_plan,
        }
    return {
        **close_result,
        "source_plan_sha256": source_plan_sha256,
        "post_tmux_plan_sha256": post_tmux_plan_sha256,
        "tmux_removed": True,
        "tmux_mutation_performed": tmux_mutation_performed,
        "tmux_mutation_performed_this_call": tmux_mutation_performed_this_call,
        "recovered_after_ambiguous_effect": recovered_after_ambiguous_effect,
        "idle_tmux_transition_receipt": transition_receipt,
    }


def _workspace_lifecycle_gate_resource(workspace_id: str) -> str:
    return resources.normalize_resource_key(
        f"gate:workspace-lifecycle:{workspace_id}"
    )


def _workspace_lifecycle_lease_owner(workspace_id: str) -> str:
    return f"workspace-lifecycle:{workspace_id}"


def _workspace_lifecycle_effect_roots(
    manifest: dict[str, Any], effect_kind: str
) -> dict[str, Path]:
    if effect_kind not in {"workspace_archive", "retention_converge"}:
        raise AgentWorkspaceError(f"unsupported workspace lifecycle effect: {effect_kind}")
    root = (
        _workspace_dir(str(manifest["workspace_id"]))
        / "lifecycle-effects"
        / effect_kind
    )
    return {
        "root": root,
        "plans": root / "plans",
        "revalidations": root / "revalidations",
        "receipts": root / "receipts",
    }


def _workspace_lifecycle_cleanup_plan(
    manifest: dict[str, Any],
) -> dict[str, Any]:
    projected_manifest = dict(manifest)
    projected_manifest.pop("workspace_cleanup_intent", None)
    return _workspace_cleanup_plan_current(projected_manifest)


def _workspace_lifecycle_classification(
    manifest: dict[str, Any],
    cleanup_plan: dict[str, Any],
    *,
    observed_at_unix: int,
) -> dict[str, Any]:
    identifier = str(manifest["workspace_id"])
    close_receipt = manifest.get("close_receipt")
    close_integrity = _close_integrity_status(manifest, close_receipt)
    cleanup_liveness = (
        cleanup_plan.get("liveness")
        if isinstance(cleanup_plan.get("liveness"), dict)
        else {}
    )
    live_task_states = (
        dict(cleanup_liveness.get("task_states", {}))
        if isinstance(cleanup_liveness.get("task_states"), dict)
        else {}
    )
    status_payload = {
        "workspace_id": identifier,
        "closed": bool(
            isinstance(close_receipt, dict)
            and close_receipt.get("state") == "complete"
            and close_integrity["valid"]
            and _resource_close_contract_satisfied(manifest, close_receipt)
        ),
        "tasks": live_task_states,
        "close_integrity": close_integrity,
    }
    # Workspace cleanup is already mutation-gated.  Use the internal
    # WAL-aware inventory here; the published READ_ONLY tool must keep its
    # strict filesystem-write boundary even when a writer has live sidecars.
    operator._require_operator_mutation("resource_lease")
    operator._require_operator_capability("git_cli")
    checkout_inventory = checkouts.checkout_inventory(
        repo=str(manifest["repository"]),
        include_processes=True,
        include_tasks=True,
        include_resources=True,
    )
    cleanup_checkout = (
        cleanup_plan.get("checkout")
        if isinstance(cleanup_plan.get("checkout"), dict)
        else {}
    )
    cleanup_coordination = (
        cleanup_checkout.get("coordination")
        if isinstance(cleanup_checkout.get("coordination"), dict)
        else {}
    )
    processes = cleanup_coordination.get("processes", [])
    if not isinstance(processes, list):
        processes = []
    session_name = manifest.get("session_name")
    tmux_live = bool(
        isinstance(session_name, str)
        and session_name
        and _tmux_has_exact_session(session_name)
    )
    resource_values = manifest.get("resources")
    raw_resource_keys = (
        resource_values.get("lease_keys")
        if isinstance(resource_values, dict)
        else None
    )
    lease_read_error: str | None = None
    exact_resource_keys: tuple[str, ...] = ()
    lease_inspections: list[dict[str, Any]] = []
    if not isinstance(raw_resource_keys, list) or any(
        not isinstance(item, str) or not item for item in raw_resource_keys
    ):
        lease_read_error = "workspace resource lease keys are invalid"
    else:
        try:
            exact_resource_keys = tuple(resources.normalize_resource_keys(raw_resource_keys))
            lease_inspections = [
                {"resource_key": key, "lease": resources.inspect_resource(key)}
                for key in exact_resource_keys
            ]
        except Exception as exc:
            lease_read_error = _error_summary(exc)
    lifecycle_expected_owner_id = _workspace_cleanup_owner(identifier)
    if _lane_backed(manifest):
        terminal_lane = _terminal_lane_reconciliation_binding(manifest)
        if terminal_lane.get("valid") is True:
            expected_lane_owner_id = f"lane:{terminal_lane['lane_id']}"
            manifest_owner_id = (
                resource_values.get("owner_id")
                if isinstance(resource_values, dict)
                else None
            )
            if manifest_owner_id != expected_lane_owner_id:
                raise AgentWorkspaceError(
                    "terminal lane workspace owner does not match exact lane identity"
                )
            lifecycle_expected_owner_id = expected_lane_owner_id
    sources = {
        "task": lifecycle_collectors.SourceReadback(
            observed=True,
            payload={"tasks": live_task_states},
        ),
        "workspace": lifecycle_collectors.SourceReadback(
            observed=True,
            payload={"status": status_payload, "cleanup_plan": cleanup_plan},
        ),
        "lease": lifecycle_collectors.SourceReadback(
            observed=True,
            payload={"inspections": lease_inspections},
            error=lease_read_error,
        ),
        "checkout": lifecycle_collectors.SourceReadback(
            observed=True,
            payload=checkout_inventory,
        ),
        "process": lifecycle_collectors.SourceReadback(
            observed=True,
            payload={"processes": processes, "scope": manifest["writer_worktree"]},
        ),
        "tmux": lifecycle_collectors.SourceReadback(
            observed=True,
            payload={
                "session_name": session_name,
                "live": tmux_live,
                "role_bound": False,
                "error": None,
            },
        ),
        "receipt": lifecycle_collectors.SourceReadback(
            observed=True,
            payload={"close_integrity": close_integrity},
        ),
    }
    return lifecycle_collectors.collect_lifecycle_classification(
        lifecycle_collectors.LifecycleCollectorRequest(
            identity=identifier,
            kind="workspace",
            observed_at_unix=observed_at_unix,
            sources=sources,
            exact_resource_keys=exact_resource_keys,
            expected_owner_id=lifecycle_expected_owner_id,
            checkout_path=str(manifest["writer_worktree"]),
            process_scope=str(manifest["writer_worktree"]),
        )
    )


def _workspace_lifecycle_effect_begin(
    manifest: dict[str, Any],
    _cleanup_plan: dict[str, Any],
    *,
    effect_kind: str,
    intent_id: str,
    execution_suffix: str = "",
) -> dict[str, Any]:
    identifier = str(manifest["workspace_id"])
    observation_time = _now()
    classification = _workspace_lifecycle_classification(
        manifest,
        _workspace_lifecycle_cleanup_plan(manifest),
        observed_at_unix=observation_time,
    )
    gate_resource = _workspace_lifecycle_gate_resource(identifier)
    lease_owner = _workspace_lifecycle_lease_owner(identifier)
    plan = lifecycle_effect_plan.build_effect_plan(
        [classification],
        effect_kind=effect_kind,
        lease_owner_id=lease_owner,
        required_resource_keys=[gate_resource],
        created_at_unix=observation_time,
    )
    roots = _workspace_lifecycle_effect_roots(manifest, effect_kind)
    gate_lease = resources.acquire_resources(
        lease_owner,
        [gate_resource],
        purpose=f"workspace lifecycle effect {effect_kind}: {identifier}",
        ttl_seconds=WORKSPACE_LIFECYCLE_EFFECT_LEASE_TTL_SECONDS,
        metadata={
            "workspace_id": identifier,
            "effect_kind": effect_kind,
            "intent_id": intent_id,
            "plan_sha256": plan["plan_sha256"],
        },
    )
    try:
        persisted_plan = lifecycle_effect_plan.write_effect_plan(
            plan,
            plan_root=roots["plans"],
        )
        current_manifest = _manifest(identifier)
        current = _workspace_lifecycle_classification(
            current_manifest,
            _workspace_lifecycle_cleanup_plan(current_manifest),
            observed_at_unix=observation_time,
        )
        lease_observations = [
            lifecycle_effect_plan.LeaseObservation(
                resource_key=str(item["resource_key"]),
                owner_id=str(item["owner_id"]),
                expires_at_unix=int(item["expires_at_unix"]),
                metadata_sha256=str(item["metadata_sha256"]),
            )
            for item in gate_lease["leases"]
        ]
        revalidation = lifecycle_effect_plan.revalidate_effect_plan(
            plan,
            {identifier: current},
            lease_observations,
            now_unix=_now(),
        )
        if revalidation["ready_for_effect"] is not True:
            raise AgentWorkspaceActionError(
                "workspace lifecycle effect revalidation is not ready: "
                + ", ".join(revalidation["errors"])
            )
        persisted_revalidation = lifecycle_effect_plan.write_effect_revalidation(
            revalidation,
            revalidation_root=roots["revalidations"],
            plan=plan,
        )
        started_at_unix = _now()
        if started_at_unix >= min(
            int(item["expires_at_unix"]) for item in gate_lease["leases"]
        ):
            raise AgentWorkspaceActionError(
                "workspace lifecycle effect lease expired before execution start"
            )
    except Exception:
        resources.release_resources(
            lease_owner,
            [gate_resource],
        )
        raise
    return {
        "workspace_id": identifier,
        "intent_id": intent_id,
        "effect_kind": effect_kind,
        "execution_id": (
            f"{identifier}:{effect_kind}:{intent_id}"
            + (f":{execution_suffix}" if execution_suffix else "")
        ),
        "plan": plan,
        "plan_path": persisted_plan["plan_path"],
        "revalidation": revalidation,
        "revalidation_path": persisted_revalidation["revalidation_path"],
        "receipt_root": roots["receipts"],
        "gate_lease": gate_lease,
        "gate_resource": gate_resource,
        "lease_owner": lease_owner,
        "started_at_unix": started_at_unix,
    }


def _workspace_lifecycle_effect_reference(
    context: dict[str, Any],
    receipt_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    reference = {
        "effect_kind": context["effect_kind"],
        "execution_id": context["execution_id"],
        "plan_path": context["plan_path"],
        "plan_sha256": context["plan"]["plan_sha256"],
        "revalidation_path": context["revalidation_path"],
        "revalidation_sha256": context["revalidation"]["revalidation_sha256"],
    }
    if receipt_result is not None:
        reference.update(
            {
                "receipt_path": receipt_result["receipt_path"],
                "receipt_sha256": receipt_result["receipt"]["receipt_sha256"],
                "status": receipt_result["receipt"]["status"],
                "blind_retry_allowed": receipt_result["receipt"][
                    "blind_retry_allowed"
                ],
            }
        )
    else:
        reference["status"] = "ready"
    return reference


def _workspace_lifecycle_effect_finish(
    context: dict[str, Any],
    *,
    transport_outcome: str,
    mutation_state: str,
    post_state_status: str,
    post_state_sha256s: dict[str, str] | None = None,
    recovery_refs: Iterable[str] = (),
) -> dict[str, Any]:
    receipt = lifecycle_effect_plan.build_effect_execution_receipt(
        context["plan"],
        context["revalidation"],
        execution_id=context["execution_id"],
        started_at_unix=int(context["started_at_unix"]),
        completed_at_unix=_now(),
        transport_outcome=transport_outcome,
        mutation_state=mutation_state,
        post_state_status=post_state_status,
        post_state_sha256s=post_state_sha256s,
        recovery_refs=recovery_refs,
    )
    return lifecycle_effect_plan.write_effect_execution_receipt(
        receipt,
        receipt_root=context["receipt_root"],
        plan=context["plan"],
        revalidation=context["revalidation"],
    )


def _workspace_lifecycle_effect_durable_reference(
    context: dict[str, Any],
) -> dict[str, Any]:
    """Prove one lifecycle effect is terminal in the on-disk workspace manifest."""
    identifier = context.get("workspace_id")
    intent_id = context.get("intent_id")
    effect_kind = context.get("effect_kind")
    execution_id = context.get("execution_id")
    plan = context.get("plan")
    revalidation = context.get("revalidation")
    if (
        not isinstance(identifier, str)
        or not isinstance(intent_id, str)
        or not isinstance(effect_kind, str)
        or not isinstance(execution_id, str)
        or not isinstance(plan, dict)
        or not isinstance(revalidation, dict)
    ):
        raise AgentWorkspaceActionError(
            "workspace lifecycle effect release lacks exact durable identity"
        )
    expected_plan_sha256 = plan.get("plan_sha256")
    expected_revalidation_sha256 = revalidation.get("revalidation_sha256")
    if (
        not isinstance(expected_plan_sha256, str)
        or SHA256_RE.fullmatch(expected_plan_sha256) is None
        or not isinstance(expected_revalidation_sha256, str)
        or SHA256_RE.fullmatch(expected_revalidation_sha256) is None
    ):
        raise AgentWorkspaceActionError(
            "workspace lifecycle effect release lacks bound plan evidence"
        )
    persisted = _manifest(identifier)
    candidates: list[dict[str, Any]] = []
    persisted_intent = persisted.get("workspace_cleanup_intent")
    if (
        isinstance(persisted_intent, dict)
        and persisted_intent.get("intent_id") == intent_id
        and isinstance(persisted_intent.get("lifecycle_effects"), dict)
    ):
        candidate = persisted_intent["lifecycle_effects"].get(effect_kind)
        if isinstance(candidate, dict):
            candidates.append(candidate)
    cleanup_receipt = persisted.get("workspace_cleanup_receipt")
    if (
        isinstance(cleanup_receipt, dict)
        and isinstance(cleanup_receipt.get("lifecycle_effects"), dict)
    ):
        candidate = cleanup_receipt["lifecycle_effects"].get(effect_kind)
        if isinstance(candidate, dict):
            candidates.append(candidate)
    for reference in candidates:
        receipt_sha256 = reference.get("receipt_sha256")
        if (
            reference.get("effect_kind") == effect_kind
            and reference.get("execution_id") == execution_id
            and reference.get("plan_sha256") == expected_plan_sha256
            and reference.get("revalidation_sha256")
            == expected_revalidation_sha256
            and reference.get("status")
            in lifecycle_effect_plan.EFFECT_RECEIPT_STATUSES
            and isinstance(receipt_sha256, str)
            and SHA256_RE.fullmatch(receipt_sha256) is not None
        ):
            return dict(reference)
    raise AgentWorkspaceActionError(
        "workspace lifecycle effect gate cannot be released before exact "
        "terminal evidence is durable in the workspace manifest"
    )


def _workspace_lifecycle_effect_release(context: dict[str, Any]) -> None:
    _workspace_lifecycle_effect_durable_reference(context)
    resources.release_resources(
        str(context["lease_owner"]),
        [str(context["gate_resource"])],
    )


def _record_workspace_lifecycle_effect(
    manifest: dict[str, Any],
    *,
    intent_id: str,
    effect_kind: str,
    reference: dict[str, Any],
) -> dict[str, Any]:
    intent = manifest.get("workspace_cleanup_intent")
    if not isinstance(intent, dict) or intent.get("intent_id") != intent_id:
        raise AgentWorkspaceActionError(
            "workspace cleanup intent changed during lifecycle effect"
        )
    effects = dict(intent.get("lifecycle_effects", {}))
    current = effects.get(effect_kind)
    stored_reference = dict(reference)
    if isinstance(current, dict):
        if current == stored_reference:
            return dict(current)
        if current.get("receipt_sha256") is not None:
            if (
                current.get("status") != "recovery_required"
                or current.get("execution_id") == stored_reference.get("execution_id")
            ):
                raise AgentWorkspaceActionError(
                    f"workspace lifecycle effect {effect_kind} already has different evidence"
                )
            stored_reference["supersedes"] = current
        elif "supersedes" in current and "supersedes" not in stored_reference:
            stored_reference["supersedes"] = current["supersedes"]
    effects[effect_kind] = stored_reference
    intent["lifecycle_effects"] = effects
    manifest["workspace_cleanup_intent"] = intent
    _write_manifest(manifest)
    persisted_manifest = _manifest(str(manifest["workspace_id"]))
    persisted_intent = persisted_manifest.get("workspace_cleanup_intent")
    persisted_effects = (
        persisted_intent.get("lifecycle_effects")
        if isinstance(persisted_intent, dict)
        else None
    )
    persisted_reference = (
        persisted_effects.get(effect_kind)
        if isinstance(persisted_effects, dict)
        else None
    )
    if persisted_reference != stored_reference:
        raise AgentWorkspaceActionError(
            f"workspace lifecycle effect {effect_kind} was not durably persisted"
        )
    return dict(persisted_reference)


def _workspace_archive_post_state(
    manifest: dict[str, Any],
    archive_id: str,
    *,
    expected_checkout_key: str | None = None,
    expected_head: str | None = None,
    expected_branch: str | None = None,
    expected_owner: str | None = None,
) -> dict[str, str]:
    archive = checkouts._load_archive(archive_id)
    identifier = str(manifest["workspace_id"])
    intent = manifest.get("workspace_cleanup_intent")
    owner = expected_owner or _workspace_cleanup_owner(identifier)
    head = expected_head
    if head is None and isinstance(intent, dict):
        head = intent.get("writer_head")
    branch = expected_branch or str(manifest["writer_branch"])
    checkout_path = _path_identity(str(manifest["writer_worktree"]))
    repo = checkouts._resolve_repo(str(manifest["repository"]))
    if (
        _path_identity(str(archive.get("repo_path", ""))) != _path_identity(str(repo))
        or _path_identity(str(archive.get("checkout_path", ""))) != checkout_path
        or archive.get("head") != head
        or archive.get("branch") != branch
        or archive.get("owner_id") != owner
        or (
            expected_checkout_key is not None
            and archive.get("checkout_key") != expected_checkout_key
        )
    ):
        raise AgentWorkspaceActionError(
            "workspace archive post-state identity does not match the cleanup effect"
        )
    archive_root = checkouts.ARCHIVE_ROOT
    if archive_root.is_symlink() or not archive_root.is_dir():
        raise AgentWorkspaceActionError(
            "workspace archive root is not a regular directory"
        )
    expected_manifest_path = (
        archive_root.resolve(strict=True) / archive_id / "manifest.json"
    )
    manifest_path = Path(str(archive.get("manifest_path", "")))
    if (
        manifest_path.is_symlink()
        or not manifest_path.is_file()
        or manifest_path.resolve(strict=True) != expected_manifest_path
    ):
        raise AgentWorkspaceActionError(
            "workspace archive manifest path is invalid"
        )
    archive_manifest = _load_json(manifest_path)
    recovery_refs = archive.get("recovery_refs")
    if (
        archive_manifest.get("schema_version") != 1
        or archive_manifest.get("archive_id") != archive_id
        or archive_manifest.get("checkout_key") != archive.get("checkout_key")
        or _path_identity(str(archive_manifest.get("repo", "")))
        != _path_identity(str(archive.get("repo_path", "")))
        or _path_identity(str(archive_manifest.get("git_common_dir", "")))
        != _path_identity(str(archive.get("repo_common_dir", "")))
        or _path_identity(str(archive_manifest.get("checkout_path", "")))
        != checkout_path
        or archive_manifest.get("head") != head
        or archive_manifest.get("branch") != branch
        or archive_manifest.get("owner_id") != owner
        or archive_manifest.get("recovery_refs") != recovery_refs
        or not isinstance(recovery_refs, list)
        or not recovery_refs
    ):
        raise AgentWorkspaceActionError(
            "workspace archive manifest does not match the archive record"
        )
    verified_refs = checkouts._verify_recovery_refs(repo, recovery_refs)
    if not verified_refs or not all(item["present"] for item in verified_refs):
        raise AgentWorkspaceActionError(
            "workspace archive post-state recovery refs are not fully verified"
        )
    return {
        "checkout_archive": _sha256_json(archive),
        "checkout_archive_manifest": _sha256_json(archive_manifest),
        "checkout_recovery_refs": _sha256_json(verified_refs),
    }


def _workspace_archive_recovery_readback(
    manifest: dict[str, Any],
    cleanup_plan: dict[str, Any],
    *,
    previous_archive_id: str | None,
    owner: str,
) -> dict[str, Any] | None:
    checkout = cleanup_plan.get("checkout")
    if not isinstance(checkout, dict):
        return None
    checkout_key = checkout.get("checkout_key")
    expected_head = checkout.get("head")
    expected_branch = checkout.get("branch")
    if (
        not isinstance(checkout_key, str)
        or not isinstance(expected_head, str)
        or not isinstance(expected_branch, str)
    ):
        return None
    candidate = checkouts._latest_archive_for_key(checkout_key)
    if (
        not isinstance(candidate, dict)
        or not isinstance(candidate.get("archive_id"), str)
        or candidate.get("archive_id") == previous_archive_id
        or candidate.get("cleaned_at_unix") is not None
        or candidate.get("cleanup_plan_id") is not None
    ):
        return None
    try:
        _workspace_archive_post_state(
            manifest,
            str(candidate["archive_id"]),
            expected_checkout_key=checkout_key,
            expected_head=expected_head,
            expected_branch=expected_branch,
            expected_owner=owner,
        )
    except Exception:
        return None
    return candidate


def _workspace_retention_post_state(
    manifest: dict[str, Any], archive_id: str, *, expected_owner: str
) -> dict[str, str]:
    archive = checkouts._load_archive(archive_id)
    archive_post_state = _workspace_archive_post_state(
        manifest, archive_id, expected_owner=expected_owner
    )
    if archive.get("cleaned_at_unix") is None or archive.get("cleanup_plan_id") is None:
        raise AgentWorkspaceActionError(
            "retention convergence archive is not marked cleaned"
        )
    writer_worktree = Path(str(manifest["writer_worktree"])).expanduser()
    if writer_worktree.exists():
        raise AgentWorkspaceActionError(
            "retention convergence writer worktree still exists"
        )
    repo = checkouts._resolve_repo(str(manifest["repository"]))
    verified_refs = checkouts._verify_recovery_refs(
        repo,
        archive["recovery_refs"],
    )
    if not verified_refs or not all(item["present"] for item in verified_refs):
        raise AgentWorkspaceActionError(
            "retention convergence recovery refs are not fully verified"
        )
    return {
        **archive_post_state,
        "checkout_archive": _sha256_json(archive),
        "checkout_recovery_refs": _sha256_json(verified_refs),
        "writer_worktree_absence": _sha256_json(
            {
                "path": _path_identity(str(writer_worktree)),
                "exists": False,
            }
        ),
    }


def _verified_workspace_cleanup_archive(
    manifest: dict[str, Any],
    intent: dict[str, Any],
    owner: str,
) -> dict[str, Any] | None:
    archive_id = intent.get("archive_id")
    if not isinstance(archive_id, str):
        return None
    expected = {
        "checkout_path": _path_identity(str(manifest["writer_worktree"])),
        "head": intent.get("writer_head"),
        "branch": intent.get("writer_branch"),
        "owner_id": owner,
    }
    if (
        intent.get("owner_id") != owner
        or _path_identity(str(intent.get("writer_worktree", "")))
        != expected["checkout_path"]
        or intent.get("writer_branch") != manifest.get("writer_branch")
        or not isinstance(intent.get("writer_head"), str)
    ):
        return None
    try:
        archive = checkouts._load_archive(archive_id)
    except Exception:
        return None
    if (
        archive.get("cleaned_at_unix") is None
        or archive.get("cleanup_plan_id") is None
        or _path_identity(str(archive.get("checkout_path", "")))
        != expected["checkout_path"]
        or archive.get("head") != expected["head"]
        or archive.get("branch") != expected["branch"]
        or archive.get("owner_id") != owner
    ):
        return None
    try:
        repo = checkouts._resolve_repo(str(manifest["repository"]))
        if _path_identity(str(archive.get("repo_path", ""))) != _path_identity(str(repo)):
            return None
        archive_root = checkouts.ARCHIVE_ROOT
        if archive_root.is_symlink() or not archive_root.is_dir():
            return None
        expected_manifest = archive_root.resolve(strict=True) / archive_id / "manifest.json"
        manifest_path = Path(str(archive.get("manifest_path", "")))
        if manifest_path.is_symlink() or manifest_path.resolve(strict=True) != expected_manifest:
            return None
        archive_manifest = _load_json(manifest_path)
    except Exception:
        return None
    recovery_refs = archive.get("recovery_refs")
    if (
        archive_manifest.get("schema_version") != 1
        or archive_manifest.get("archive_id") != archive_id
        or _path_identity(str(archive_manifest.get("checkout_path", "")))
        != expected["checkout_path"]
        or archive_manifest.get("head") != expected["head"]
        or archive_manifest.get("branch") != expected["branch"]
        or archive_manifest.get("owner_id") != owner
        or archive_manifest.get("recovery_refs") != recovery_refs
        or not isinstance(recovery_refs, list)
        or not recovery_refs
    ):
        return None
    head_ref_valid = False
    for item in recovery_refs:
        if not isinstance(item, dict):
            return None
        ref = item.get("ref")
        target = item.get("target")
        role = item.get("role")
        if not isinstance(ref, str) or not isinstance(target, str):
            return None
        try:
            observed = checkouts._git_read(
                repo, ["rev-parse", "--verify", f"{ref}^{{commit}}"]
            ).stdout.strip()
        except Exception:
            return None
        if observed != target:
            return None
        if role == "head" and target == expected["head"]:
            head_ref_valid = True
    return archive if head_ref_valid else None


def _workspace_persisted_archive_uncertainty_fence(
    cleanup_plan: dict[str, Any],
    *,
    owner: str,
) -> dict[str, Any] | None:
    "Return the one exact durable archive fence eligible for recovery readback."
    checkout = cleanup_plan.get("checkout")
    if not isinstance(checkout, dict):
        raise AgentWorkspaceActionError(
            "workspace archive recovery lacks checkout identity"
        )
    checkout_key = checkout.get("checkout_key")
    expected_head = checkout.get("head")
    expected_branch = checkout.get("branch")
    expected_physical_identity = checkout.get("physical_identity")
    repo = cleanup_plan.get("repository")
    checkout_path = cleanup_plan.get("writer_worktree")
    if not all(
        isinstance(value, str)
        for value in (
            checkout_key,
            expected_head,
            expected_branch,
            repo,
            checkout_path,
        )
    ) or not isinstance(expected_physical_identity, dict):
        raise AgentWorkspaceActionError(
            "workspace archive recovery lacks exact checkout identity"
        )
    active = [
        fence
        for fence in checkouts._active_checkout_operation_uncertainties()
        if fence.get("checkout_key") == checkout_key
    ]
    if not active:
        return None
    matching: list[dict[str, Any]] = []
    for fence in active:
        evidence = fence.get("evidence")
        operation_id = fence.get("operation_id")
        if (
            fence.get("operation") == "archive"
            and fence.get("owner_id") == owner
            and isinstance(operation_id, str)
            and isinstance(evidence, dict)
            and evidence.get("archive_id") == operation_id
            and evidence.get("checkout_key") == checkout_key
            and evidence.get("owner_id") == owner
            and evidence.get("repo") == repo
            and evidence.get("checkout_path") == checkout_path
            and evidence.get("expected_head") == expected_head
            and evidence.get("expected_branch") == expected_branch
            and evidence.get("expected_physical_identity")
            == expected_physical_identity
        ):
            matching.append(fence)
    if len(active) != 1 or len(matching) != 1:
        raise AgentWorkspaceActionError(
            "workspace archive recovery found conflicting checkout uncertainty fence"
        )
    return matching[0]


def _workspace_recovery_coordination_matches_fence(
    cleanup_plan: dict[str, Any], fence: dict[str, Any]
) -> bool:
    "Allow only coordination owned exactly by the durable recovery fence."
    checkout = cleanup_plan.get("checkout")
    coordination = checkout.get("coordination") if isinstance(checkout, dict) else None
    if not isinstance(coordination, dict):
        return False
    leases = coordination.get("resource_leases")
    tasks_value = coordination.get("tasks")
    processes_value = coordination.get("processes")
    expected_owner = fence.get("lease_owner_id")
    expected_keys = fence.get("resource_keys")
    if (
        not isinstance(leases, list)
        or not isinstance(tasks_value, list)
        or not isinstance(processes_value, list)
        or tasks_value
        or processes_value
        or not isinstance(expected_owner, str)
        or not isinstance(expected_keys, list)
        or not expected_keys
        or any(not isinstance(item, str) or not item for item in expected_keys)
    ):
        return False
    observed_keys: set[str] = set()
    for lease in leases:
        if (
            not isinstance(lease, dict)
            or lease.get("owner_id") != expected_owner
            or not isinstance(lease.get("resource_key"), str)
        ):
            return False
        observed_keys.add(str(lease["resource_key"]))
    return bool(observed_keys) and observed_keys.issubset(set(expected_keys))


def _workspace_archive_from_recovery_intent(
    manifest: dict[str, Any],
    cleanup_plan: dict[str, Any],
    intent: dict[str, Any],
    *,
    owner: str,
) -> dict[str, Any] | None:
    """Verify one archive id that was durably persisted by recovery."""
    archive_id = intent.get("archive_id")
    if not isinstance(archive_id, str):
        return None
    checkout = cleanup_plan.get("checkout")
    if not isinstance(checkout, dict):
        raise AgentWorkspaceActionError(
            "workspace archive recovery lacks checkout identity"
        )
    checkout_key = checkout.get("checkout_key")
    expected_head = checkout.get("head")
    expected_branch = checkout.get("branch")
    expected_physical_identity = checkout.get("physical_identity")
    if (
        not isinstance(checkout_key, str)
        or not isinstance(expected_head, str)
        or not isinstance(expected_branch, str)
        or not isinstance(expected_physical_identity, dict)
        or intent.get("owner_id") != owner
        or intent.get("writer_worktree") != cleanup_plan.get("writer_worktree")
        or intent.get("writer_branch") != expected_branch
        or intent.get("writer_head") != expected_head
        or intent.get("checkout_physical_identity") != expected_physical_identity
    ):
        raise AgentWorkspaceActionError(
            "workspace persisted recovery archive identity does not match current checkout"
        )
    try:
        archive = checkouts._load_archive(archive_id)
    except ValueError as exc:
        raise AgentWorkspaceActionError(
            "workspace persisted recovery archive is missing"
        ) from exc
    _workspace_archive_post_state(
        manifest,
        archive_id,
        expected_checkout_key=checkout_key,
        expected_head=expected_head,
        expected_branch=expected_branch,
        expected_owner=owner,
    )
    return archive


def _workspace_recover_persisted_archive_uncertainty(
    manifest: dict[str, Any],
    cleanup_plan: dict[str, Any],
    *,
    owner: str,
) -> dict[str, Any]:
    """Read back one exact prior archive outcome without clearing success early."""
    fence = _workspace_persisted_archive_uncertainty_fence(
        cleanup_plan, owner=owner
    )
    if fence is None:
        return {"state": "no_fence", "archive": None, "fence": None}
    checkout = cleanup_plan["checkout"]
    checkout_key = str(checkout["checkout_key"])
    expected_head = str(checkout["head"])
    expected_branch = str(checkout["branch"])
    archive_id = str(fence["operation_id"])
    expected_evidence = dict(fence["evidence"])
    try:
        archive = checkouts._load_archive(archive_id)
    except ValueError:
        reconciliation = _workspace_reconcile_checkout_uncertainty(
            checkout_key=checkout_key,
            owner=owner,
            operation="archive",
            operation_id=archive_id,
            expected_evidence=expected_evidence,
            release_operation_lease=False,
        )
        if (
            isinstance(reconciliation, dict)
            and reconciliation.get("outcome") == "confirmed_no_effect"
        ):
            return {
                "state": "confirmed_no_effect",
                "archive": None,
                "fence": fence,
                "reconciliation": reconciliation,
            }
        raise AgentWorkspaceActionError(
            "workspace archive uncertainty did not prove a reusable archive "
            "or confirmed no-effect"
        )
    _workspace_archive_post_state(
        manifest,
        archive_id,
        expected_checkout_key=checkout_key,
        expected_head=expected_head,
        expected_branch=expected_branch,
        expected_owner=owner,
    )
    return {
        "state": "archive_verified",
        "archive": archive,
        "fence": fence,
    }


def _workspace_reconcile_checkout_uncertainty(
    *,
    checkout_key: str,
    owner: str,
    operation: str,
    operation_id: str,
    expected_evidence: dict[str, Any],
    release_operation_lease: bool = False,
) -> dict[str, Any] | None:
    active_fences = [
        fence
        for fence in checkouts._active_checkout_operation_uncertainties()
        if fence.get("checkout_key") == checkout_key
    ]
    if not active_fences:
        return None
    matching_fences = [
        fence
        for fence in active_fences
        if fence.get("operation") == operation
        and fence.get("operation_id") == operation_id
        and fence.get("owner_id") == owner
        and isinstance(fence.get("evidence"), dict)
        and all(fence["evidence"].get(key) == value for key, value in expected_evidence.items())
    ]
    if len(active_fences) != 1 or len(matching_fences) != 1:
        raise AgentWorkspaceActionError(
            f"workspace {operation} reconciliation found conflicting checkout uncertainty fence"
        )
    fence = matching_fences[0]
    if release_operation_lease:
        # Primary post-state was already verified. The durable fence remains active
        # while the short-lived operation lease is released, so no authority gap opens.
        checkouts._release_uncertainty_fence_resources(fence)
    reconciliation = checkouts.grabowski_checkout_uncertainty_reconcile(
        fence["fence_id"],
        "reconcile-checkout-operation-outcome",
    )
    if reconciliation.get("state") not in {"reconciled", "already_reconciled"}:
        readback = reconciliation.get("readback")
        reason = (
            readback.get("reason")
            if isinstance(readback, dict)
            else reconciliation.get("reason")
        ) or "outcome-not-proven"
        raise AgentWorkspaceActionError(
            f"workspace {operation} uncertainty remains fenced: {reason}"
        )
    return reconciliation


def _workspace_cleanup_finalize_missing(
    manifest: dict[str, Any], expected_plan_sha256: str, owner: str
) -> dict[str, Any] | None:
    intent = manifest.get("workspace_cleanup_intent")
    if not isinstance(intent, dict):
        return None
    if intent.get("source_plan_sha256") != expected_plan_sha256:
        return None
    archive = _verified_workspace_cleanup_archive(manifest, intent, owner)
    if archive is None:
        return None
    checkout_key = archive.get("checkout_key")
    cleanup_plan_id = archive.get("cleanup_plan_id")
    if not isinstance(checkout_key, str) or not isinstance(cleanup_plan_id, str):
        raise AgentWorkspaceActionError(
            "workspace cleanup reconciliation lacks exact checkout cleanup identity"
        )
    uncertainty_reconciliation = _workspace_reconcile_checkout_uncertainty(
        checkout_key=checkout_key,
        owner=owner,
        operation="cleanup",
        operation_id=cleanup_plan_id,
        expected_evidence={
            "archive_id": archive.get("archive_id"),
            "plan_id": cleanup_plan_id,
            "checkout_key": checkout_key,
            "owner_id": owner,
        },
        release_operation_lease=True,
    )
    return {
        "archive_id": archive["archive_id"],
        "checkout_cleanup_plan_id": cleanup_plan_id,
        "applied_at_unix": archive["cleaned_at_unix"],
        "reconciled_after_missing_worktree": True,
        "checkout_uncertainty_reconciliation": uncertainty_reconciliation,
    }


def _publish_workspace_cleanup_receipt(
    manifest: dict[str, Any],
    *,
    source_plan_sha256: str,
    archive_id: str,
    checkout_cleanup_plan_id: str,
    checkout_cleanup_plan_sha256: str | None,
    applied_at_unix: int,
    reconciled_after_missing_worktree: bool,
) -> dict[str, Any]:
    cleanup_intent = manifest.get("workspace_cleanup_intent")
    lifecycle_effects = (
        dict(cleanup_intent.get("lifecycle_effects", {}))
        if isinstance(cleanup_intent, dict)
        and isinstance(cleanup_intent.get("lifecycle_effects"), dict)
        else {}
    )
    receipt = {
        "schema_version": 1,
        "workspace_id": manifest["workspace_id"],
        "source_plan_sha256": source_plan_sha256,
        "writer_worktree": manifest["writer_worktree"],
        "writer_branch": manifest["writer_branch"],
        "archive_id": archive_id,
        "checkout_cleanup_plan_id": checkout_cleanup_plan_id,
        "checkout_cleanup_plan_sha256": checkout_cleanup_plan_sha256,
        "applied_at_unix": applied_at_unix,
        "historical_evidence_preserved": True,
        "workspace_state_deleted": False,
        "reconciled_after_missing_worktree": reconciled_after_missing_worktree,
        "lifecycle_effects": lifecycle_effects,
    }
    receipt["receipt_sha256"] = _sha256_json(receipt)
    _atomic_json(
        _workspace_dir(str(manifest["workspace_id"])) / "cleanup-receipt.json",
        receipt,
    )
    manifest["workspace_cleanup_receipt"] = receipt
    manifest.pop("workspace_cleanup_intent", None)
    _append_workspace_event(
        manifest,
        "workspace_cleanup_completed",
        outcome="reconciled" if reconciled_after_missing_worktree else "complete",
        evidence={
            "receipt_sha256": receipt["receipt_sha256"],
            "archive_id": archive_id,
            "checkout_cleanup_plan_id": checkout_cleanup_plan_id,
            "historical_evidence_preserved": True,
        },
    )
    _write_manifest(manifest)
    return receipt


def _workspace_cleanup_available_at(archive: dict[str, Any]) -> int:
    created_at = archive.get("created_at_unix")
    retention_until = archive.get("retention_until_unix")
    if not isinstance(created_at, int) or not isinstance(retention_until, int):
        raise AgentWorkspaceActionError(
            "workspace archive lacks bounded cleanup timing evidence"
        )
    return max(
        created_at + checkouts.CHECKOUT_CLEANUP_GRACE_SECONDS,
        retention_until,
    )


@mcp.tool(name="grabowski_agent_workspace_cleanup", annotations=MUTATING)
def grabowski_agent_workspace_cleanup(
    workspace_id: str,
    expected_plan_sha256: str,
    confirmation: str = "",
) -> dict[str, Any]:
    """Archive and remove one eligible closed writer checkout while preserving all workspace evidence."""
    operator._require_operator_mutation("git_cli")
    operator._require_operator_mutation("resource_lease")
    identifier = _required_string(workspace_id, "workspace_id", max_length=80)
    if WORKSPACE_ID_RE.fullmatch(identifier) is None:
        raise AgentWorkspaceError(f"invalid workspace_id: {identifier}")
    expected_hash = _required_string(
        expected_plan_sha256, "expected_plan_sha256", max_length=64
    )
    if SHA256_RE.fullmatch(expected_hash) is None:
        raise AgentWorkspaceError("expected_plan_sha256 must be a lowercase SHA-256")
    if confirmation != "archive-and-remove-worktree":
        raise AgentWorkspaceError(
            "confirmation must be exactly 'archive-and-remove-worktree'"
        )
    owner = _workspace_cleanup_owner(identifier)
    reconciliation: dict[str, Any] | None = None
    reconciliation_plan: dict[str, Any] | None = None
    reconciliation_intent_id: str | None = None
    with _lock(identifier):
        manifest = _manifest(identifier)
        if _lane_backed(manifest):
            terminal_lane = _terminal_lane_reconciliation_binding(manifest)
            if terminal_lane.get("valid") is not True:
                raise AgentWorkspaceError(
                    "lane-backed workspace cleanup requires a valid terminal Work Lane closeout"
                )
            resources_value = manifest.get("resources")
            lane_owner = (
                resources_value.get("owner_id")
                if isinstance(resources_value, dict)
                else None
            )
            expected_lane_owner = f"lane:{terminal_lane['lane_id']}"
            if lane_owner != expected_lane_owner:
                raise AgentWorkspaceError(
                    "lane-backed workspace cleanup owner does not match exact lane identity"
                )
            owner = lane_owner
        existing_receipt = manifest.get("workspace_cleanup_receipt")
        cleanup_integrity = _workspace_cleanup_integrity_status(
            manifest, existing_receipt
        )
        if cleanup_integrity["valid"]:
            if existing_receipt.get("source_plan_sha256") != expected_hash:
                raise AgentWorkspaceError("workspace was cleaned under a different plan")
            if Path(str(manifest["writer_worktree"])).expanduser().exists():
                return {
                    "workspace_id": identifier,
                    "state": "cleanup_receipt_drift",
                    "idempotent": False,
                    "cleanup_receipt": existing_receipt,
                    "blocker": "writer_worktree_reappeared_after_cleanup",
                }
            return {
                "workspace_id": identifier,
                "state": "already_cleaned",
                "idempotent": True,
                "cleanup_receipt": existing_receipt,
            }
        if existing_receipt is not None or cleanup_integrity["receipt_present"]:
            return {
                "workspace_id": identifier,
                "state": "cleanup_receipt_invalid",
                "idempotent": False,
                "integrity": cleanup_integrity,
            }
        reconciliation = _workspace_cleanup_finalize_missing(
            manifest, expected_hash, owner
        )
        if reconciliation is not None:
            reconciliation_plan = _workspace_cleanup_plan_current(manifest)
            intent = manifest.get("workspace_cleanup_intent")
            if not isinstance(intent, dict) or not isinstance(
                intent.get("intent_id"), str
            ):
                raise AgentWorkspaceActionError(
                    "workspace cleanup reconciliation lacks an intent identity"
                )
            reconciliation_intent_id = str(intent["intent_id"])
        else:
            prior_intent = manifest.get("workspace_cleanup_intent")
            if (
                isinstance(prior_intent, dict)
                and prior_intent.get("state") in {"archived_ready", "waiting_grace"}
                and prior_intent.get("source_plan_sha256") == expected_hash
            ):
                archive_lifecycle = _workspace_cleanup_archive_lifecycle(
                    manifest, prior_intent, owner
                )
                if (
                    archive_lifecycle["archive_verified"] is True
                    and archive_lifecycle["retention_active"] is True
                ):
                    cleanup_available_at_unix = int(
                        archive_lifecycle["cleanup_available_at_unix"]
                    )
                    if (
                        prior_intent.get("state") != "waiting_grace"
                        or prior_intent.get("cleanup_available_at_unix")
                        != cleanup_available_at_unix
                    ):
                        prior_intent.update(
                            {
                                "state": "waiting_grace",
                                "cleanup_available_at_unix": cleanup_available_at_unix,
                                "updated_at": _utc(),
                            }
                        )
                        manifest["workspace_cleanup_intent"] = prior_intent
                        _write_manifest(manifest)
                    return {
                        "workspace_id": identifier,
                        "state": "archived_waiting_for_cleanup",
                        "idempotent": True,
                        "archive_id": archive_lifecycle["archive_id"],
                        "archive_created_at_unix": archive_lifecycle[
                            "archive_created_at_unix"
                        ],
                        "cleanup_available_at_unix": archive_lifecycle[
                            "cleanup_available_at_unix"
                        ],
                        "seconds_until_cleanup": max(
                            0,
                            int(archive_lifecycle["cleanup_available_at_unix"])
                            - int(time.time()),
                        ),
                        "requires_fresh_cleanup_plan": True,
                        "worktree_preserved": True,
                    }
            plan = _workspace_cleanup_plan_current(manifest)
            if plan["plan_sha256"] != expected_hash:
                raise AgentWorkspaceError(
                    "workspace cleanup plan is stale; rerun cleanup_plan"
                )
            recovery_blocker_codes = {
                item.get("code")
                for item in plan.get("blockers", [])
                if isinstance(item, dict)
            }
            prior_archive_effect = (
                prior_intent.get("lifecycle_effects", {}).get("workspace_archive")
                if isinstance(prior_intent, dict)
                and isinstance(prior_intent.get("lifecycle_effects"), dict)
                else None
            )
            durable_recovery_archive = (
                _workspace_archive_from_recovery_intent(
                    manifest, plan, prior_intent, owner=owner
                )
                if isinstance(prior_intent, dict)
                and prior_intent.get("state") in {"started", "recovery_required"}
                else None
            )
            recovery_fence = (
                _workspace_persisted_archive_uncertainty_fence(plan, owner=owner)
                if recovery_blocker_codes
                in (
                    {"cleanup_outcome_unknown"},
                    {"cleanup_outcome_unknown", "active_checkout_coordination"},
                    {"cleanup_recovery_required"},
                    {"cleanup_recovery_required", "active_checkout_coordination"},
                )
                else None
            )
            recovery_coordination_safe = bool(
                "active_checkout_coordination" not in recovery_blocker_codes
                or (
                    isinstance(recovery_fence, dict)
                    and _workspace_recovery_coordination_matches_fence(
                        plan, recovery_fence
                    )
                )
            )
            expected_archive_execution = (
                f"{identifier}:workspace_archive:{prior_intent.get('intent_id')}"
                if isinstance(prior_intent, dict)
                else None
            )
            archive_recovery_only = bool(
                not plan["eligible"]
                and plan.get("lifecycle_state")
                in {"cleanup_outcome_unknown", "cleanup_recovery_required"}
                and recovery_blocker_codes
                in (
                    {"cleanup_outcome_unknown"},
                    {"cleanup_outcome_unknown", "active_checkout_coordination"},
                    {"cleanup_recovery_required"},
                    {"cleanup_recovery_required", "active_checkout_coordination"},
                )
                and recovery_coordination_safe
                and (
                    isinstance(recovery_fence, dict)
                    or isinstance(durable_recovery_archive, dict)
                )
                and isinstance(prior_intent, dict)
                and prior_intent.get("state") in {"started", "recovery_required"}
                and isinstance(prior_intent.get("source_plan_sha256"), str)
                and SHA256_RE.fullmatch(str(prior_intent["source_plan_sha256"])) is not None
                and prior_intent.get("owner_id") == owner
                and prior_intent.get("writer_worktree") == plan["writer_worktree"]
                and prior_intent.get("writer_branch") == plan["checkout"]["branch"]
                and prior_intent.get("writer_head") == plan["checkout"]["head"]
                and prior_intent.get("checkout_physical_identity")
                == plan["checkout"].get("physical_identity")
                and isinstance(prior_archive_effect, dict)
                and prior_archive_effect.get("status") == "recovery_required"
                and prior_archive_effect.get("execution_id")
                in {expected_archive_execution, f"{expected_archive_execution}:reconcile"}
            )
            if not plan["eligible"] and not archive_recovery_only:
                return {
                    "workspace_id": identifier,
                    "state": "cleanup_blocked",
                    "plan": plan,
                    "idempotent": False,
                }
            prior_intent = manifest.get("workspace_cleanup_intent")
            reusable_archive_id = None
            if (
                isinstance(prior_intent, dict)
                and prior_intent.get("state") in {
                    "failed",
                    "waiting_grace",
                    "archived_ready",
                }
                and prior_intent.get("writer_worktree") == plan["writer_worktree"]
                and prior_intent.get("writer_branch") == plan["checkout"]["branch"]
                and prior_intent.get("writer_head") == plan["checkout"]["head"]
                and isinstance(prior_intent.get("archive_id"), str)
            ):
                reusable_archive_id = prior_intent["archive_id"]
            if reusable_archive_id is not None:
                reusable_archive = checkouts._load_archive(reusable_archive_id)
                cleanup_available_at_unix = _workspace_cleanup_available_at(
                    reusable_archive
                )
                now_unix = int(time.time())
                if now_unix < cleanup_available_at_unix:
                    assert isinstance(prior_intent, dict)
                    prior_intent.update(
                        {
                            "state": "waiting_grace",
                            "cleanup_available_at_unix": cleanup_available_at_unix,
                            "updated_at": _utc(),
                        }
                    )
                    manifest["workspace_cleanup_intent"] = prior_intent
                    _write_manifest(manifest)
                    return {
                        "workspace_id": identifier,
                        "state": "archived_waiting_for_cleanup",
                        "idempotent": True,
                        "archive_id": reusable_archive_id,
                        "archive_created_at_unix": reusable_archive[
                            "created_at_unix"
                        ],
                        "cleanup_available_at_unix": cleanup_available_at_unix,
                        "seconds_until_cleanup": (
                            cleanup_available_at_unix - now_unix
                        ),
                        "requires_fresh_cleanup_plan": True,
                        "worktree_preserved": True,
                    }
            if archive_recovery_only:
                assert isinstance(prior_intent, dict)
                intent = dict(prior_intent)
                intent.update(
                    {
                        "state": "recovery_required",
                        "source_plan_sha256": expected_hash,
                        "updated_at": _utc(),
                    }
                )
                manifest["workspace_cleanup_intent"] = intent
                _append_workspace_event(
                    manifest,
                    "workspace_cleanup_recovery_requested",
                    outcome="recovery_required",
                    evidence={
                        "intent_id": intent["intent_id"],
                        "source_plan_sha256": expected_hash,
                        "historical_evidence_preserved": True,
                    },
                )
                _write_manifest(manifest)
            else:
                intent = {
                    "schema_version": 1,
                    "intent_id": hashlib.sha256(
                        f"{identifier}:{expected_hash}:{time.time_ns()}".encode("utf-8")
                    ).hexdigest()[:24],
                    "state": "started",
                    "source_plan_sha256": expected_hash,
                    "owner_id": owner,
                    "writer_worktree": plan["writer_worktree"],
                    "writer_branch": plan["checkout"]["branch"],
                    "writer_head": plan["checkout"]["head"],
                    "checkout_physical_identity": plan["checkout"].get("physical_identity"),
                    "archive_id": reusable_archive_id,
                    "lifecycle_effects": (
                        dict(prior_intent.get("lifecycle_effects", {}))
                        if isinstance(prior_intent, dict)
                        else {}
                    ),
                    "started_at": _utc(),
                }
                manifest["workspace_cleanup_intent"] = intent
                _append_workspace_event(
                    manifest,
                    "workspace_cleanup_requested",
                    outcome="started",
                    evidence={
                        "intent_id": intent["intent_id"],
                        "source_plan_sha256": expected_hash,
                        "historical_evidence_preserved": True,
                    },
                )
                _write_manifest(manifest)

    if reconciliation is not None:
        assert reconciliation_plan is not None
        assert reconciliation_intent_id is not None
        effect = _workspace_lifecycle_effect_begin(
            manifest,
            reconciliation_plan,
            effect_kind="retention_converge",
            intent_id=reconciliation_intent_id,
            execution_suffix="reconcile",
        )
        try:
            with _lock(identifier):
                current_manifest = _manifest(identifier)
                _record_workspace_lifecycle_effect(
                    current_manifest,
                    intent_id=reconciliation_intent_id,
                    effect_kind="retention_converge",
                    reference=_workspace_lifecycle_effect_reference(effect),
                )
            post_state = _workspace_retention_post_state(
                manifest,
                str(reconciliation["archive_id"]),
                expected_owner=owner,
            )
            effect_receipt = _workspace_lifecycle_effect_finish(
                effect,
                transport_outcome="confirmed_success",
                mutation_state="not_performed",
                post_state_status="verified",
                post_state_sha256s=post_state,
            )
            effect_reference = _workspace_lifecycle_effect_reference(
                effect, effect_receipt
            )
            with _lock(identifier):
                current_manifest = _manifest(identifier)
                _record_workspace_lifecycle_effect(
                    current_manifest,
                    intent_id=reconciliation_intent_id,
                    effect_kind="retention_converge",
                    reference=effect_reference,
                )
                receipt = _publish_workspace_cleanup_receipt(
                    current_manifest,
                    source_plan_sha256=expected_hash,
                    archive_id=str(reconciliation["archive_id"]),
                    checkout_cleanup_plan_id=str(
                        reconciliation["checkout_cleanup_plan_id"]
                    ),
                    checkout_cleanup_plan_sha256=None,
                    applied_at_unix=int(reconciliation["applied_at_unix"]),
                    reconciled_after_missing_worktree=True,
                )
        finally:
            _workspace_lifecycle_effect_release(effect)
        return {
            "workspace_id": identifier,
            "state": "cleanup_reconciled",
            "idempotent": False,
            "cleanup_receipt": receipt,
            "lifecycle_effect": effect_reference,
        }

    recovery_archive_id = (
        str(durable_recovery_archive["archive_id"])
        if isinstance(durable_recovery_archive, dict)
        and isinstance(durable_recovery_archive.get("archive_id"), str)
        else None
    )
    archive_id = recovery_archive_id or reusable_archive_id
    archive_attempted_this_invocation = archive_id is None
    effect_mutation_ambiguous = False
    try:
        with _lock(identifier):
            current_manifest = _manifest(identifier)
            current_intent = current_manifest.get("workspace_cleanup_intent")
            existing_effects = (
                current_intent.get("lifecycle_effects", {})
                if isinstance(current_intent, dict)
                and isinstance(current_intent.get("lifecycle_effects"), dict)
                else {}
            )
        archive_effect_reference = existing_effects.get("workspace_archive")
        checkout_key = plan["checkout"].get("checkout_key")
        if not isinstance(checkout_key, str):
            raise AgentWorkspaceActionError(
                "workspace cleanup plan lacks a checkout identity"
            )
        if archive_id is None:
            effect_mutation_ambiguous = True
            recovery_result = _workspace_recover_persisted_archive_uncertainty(
                current_manifest,
                plan,
                owner=owner,
            )
            effect_mutation_ambiguous = False
            recovery_state = recovery_result.get("state")
            recovered_archive = recovery_result.get("archive")
            if recovery_state == "archive_verified":
                if not isinstance(recovered_archive, dict) or not isinstance(
                    recovered_archive.get("archive_id"), str
                ):
                    raise AgentWorkspaceActionError(
                        "workspace archive recovery returned invalid verified archive"
                    )
                archive_id = str(recovered_archive["archive_id"])
            elif recovery_state == "confirmed_no_effect":
                if archive_recovery_only:
                    with _lock(identifier):
                        current_manifest = _manifest(identifier)
                        current_intent = current_manifest.get(
                            "workspace_cleanup_intent"
                        )
                        if (
                            not isinstance(current_intent, dict)
                            or current_intent.get("intent_id") != intent["intent_id"]
                        ):
                            raise AgentWorkspaceActionError(
                                "workspace cleanup intent changed during no-effect recovery"
                            )
                        current_intent.update(
                            {
                                "state": "failed",
                                "archive_id": None,
                                "recovery_outcome": "confirmed_no_effect",
                                "updated_at": _utc(),
                            }
                        )
                        current_manifest["workspace_cleanup_intent"] = current_intent
                        _write_manifest(current_manifest)
                    return {
                        "workspace_id": identifier,
                        "state": "archive_recovery_confirmed_no_effect",
                        "idempotent": False,
                        "requires_fresh_cleanup_plan": True,
                        "worktree_preserved": True,
                    }
            elif recovery_state == "no_fence" and archive_recovery_only:
                raise AgentWorkspaceActionError(
                    "workspace archive recovery lost its durable fence before archive persistence"
                )
            elif recovery_state not in {"no_fence", "confirmed_no_effect"}:
                raise AgentWorkspaceActionError(
                    "workspace archive recovery returned an invalid outcome"
                )
        if archive_recovery_only and archive_id is not None:
            with _lock(identifier):
                current_manifest = _manifest(identifier)
                current_intent = current_manifest.get("workspace_cleanup_intent")
                if (
                    not isinstance(current_intent, dict)
                    or current_intent.get("intent_id") != intent["intent_id"]
                    or current_intent.get("state") != "recovery_required"
                ):
                    raise AgentWorkspaceActionError(
                        "workspace cleanup intent changed during archive recovery persistence"
                    )
                if current_intent.get("archive_id") != archive_id:
                    current_intent["archive_id"] = archive_id
                    current_intent["updated_at"] = _utc()
                    current_manifest["workspace_cleanup_intent"] = current_intent
                    _write_manifest(current_manifest)
                persisted_manifest = _manifest(identifier)
                persisted_intent = persisted_manifest.get("workspace_cleanup_intent")
                if (
                    not isinstance(persisted_intent, dict)
                    or persisted_intent.get("intent_id") != intent["intent_id"]
                    or persisted_intent.get("state") != "recovery_required"
                    or persisted_intent.get("archive_id") != archive_id
                ):
                    raise AgentWorkspaceActionError(
                        "workspace recovered archive was not durably persisted before fence release"
                    )
                _workspace_archive_post_state(
                    persisted_manifest,
                    archive_id,
                    expected_checkout_key=checkout_key,
                    expected_head=str(plan["checkout"]["head"]),
                    expected_branch=str(plan["checkout"]["branch"]),
                    expected_owner=owner,
                )
                current_manifest = persisted_manifest
            persisted_fence = _workspace_persisted_archive_uncertainty_fence(
                plan, owner=owner
            )
            if isinstance(persisted_fence, dict):
                effect_mutation_ambiguous = True
                _workspace_reconcile_checkout_uncertainty(
                    checkout_key=checkout_key,
                    owner=owner,
                    operation="archive",
                    operation_id=archive_id,
                    expected_evidence=dict(persisted_fence["evidence"]),
                    release_operation_lease=True,
                )
                effect_mutation_ambiguous = False
        if archive_id is None:
            previous_archive = checkouts._latest_archive_for_key(checkout_key)
            previous_archive_id = (
                str(previous_archive["archive_id"])
                if isinstance(previous_archive, dict)
                and isinstance(previous_archive.get("archive_id"), str)
                else None
            )
            archive_effect = _workspace_lifecycle_effect_begin(
                current_manifest,
                plan,
                effect_kind="workspace_archive",
                intent_id=intent["intent_id"],
            )
            try:
                with _lock(identifier):
                    current_manifest = _manifest(identifier)
                    _record_workspace_lifecycle_effect(
                        current_manifest,
                        intent_id=intent["intent_id"],
                        effect_kind="workspace_archive",
                        reference=_workspace_lifecycle_effect_reference(archive_effect),
                    )
                effect_mutation_ambiguous = True
                try:
                    _verify_cleanup_intent_physical_identity(intent)
                    archive_result = checkouts.grabowski_checkout_archive(
                        repo=plan["repository"],
                        checkout_path=plan["writer_worktree"],
                        owner_id=owner,
                        purpose=f"agent workspace cleanup {identifier}",
                        retention_until_unix=(
                            _now() + WORKSPACE_CLEANUP_RETENTION_SECONDS
                        ),
                        expected_head=str(plan["checkout"]["head"]),
                        expected_branch=str(plan["checkout"]["branch"]),
                        expected_physical_identity=intent["checkout_physical_identity"],
                    )
                    archive_id = str(archive_result["archive"]["archive_id"])
                    with _lock(identifier):
                        current_manifest = _manifest(identifier)
                        current_intent = current_manifest.get(
                            "workspace_cleanup_intent"
                        )
                        if (
                            not isinstance(current_intent, dict)
                            or current_intent.get("intent_id")
                            != intent["intent_id"]
                        ):
                            raise AgentWorkspaceActionError(
                                "workspace cleanup intent changed after archive"
                            )
                        current_intent["archive_id"] = archive_id
                        current_manifest["workspace_cleanup_intent"] = (
                            current_intent
                        )
                        _write_manifest(current_manifest)
                    post_state = _workspace_archive_post_state(
                        current_manifest,
                        archive_id,
                        expected_checkout_key=checkout_key,
                        expected_head=str(plan["checkout"]["head"]),
                        expected_branch=str(plan["checkout"]["branch"]),
                        expected_owner=owner,
                    )
                    archive_effect_receipt = _workspace_lifecycle_effect_finish(
                        archive_effect,
                        transport_outcome="confirmed_success",
                        mutation_state="performed",
                        post_state_status="verified",
                        post_state_sha256s=post_state,
                    )
                    archive_effect_reference = (
                        _workspace_lifecycle_effect_reference(
                            archive_effect, archive_effect_receipt
                        )
                    )
                    with _lock(identifier):
                        current_manifest = _manifest(identifier)
                        _record_workspace_lifecycle_effect(
                            current_manifest,
                            intent_id=intent["intent_id"],
                            effect_kind="workspace_archive",
                            reference=archive_effect_reference,
                        )
                    effect_mutation_ambiguous = False
                except Exception:
                    recovery_refs = [
                        f"workspace-cleanup-intent:{identifier}:{intent['intent_id']}"
                    ]
                    if isinstance(archive_id, str):
                        recovery_refs.append(f"checkout-archive:{archive_id}")
                    recovery_receipt = _workspace_lifecycle_effect_finish(
                        archive_effect,
                        transport_outcome="unknown",
                        mutation_state="unknown",
                        post_state_status="unavailable",
                        recovery_refs=recovery_refs,
                    )
                    archive_effect_reference = (
                        _workspace_lifecycle_effect_reference(
                            archive_effect, recovery_receipt
                        )
                    )
                    with _lock(identifier):
                        current_manifest = _manifest(identifier)
                        _record_workspace_lifecycle_effect(
                            current_manifest,
                            intent_id=intent["intent_id"],
                            effect_kind="workspace_archive",
                            reference=archive_effect_reference,
                        )
                    recovered_archive = _workspace_archive_recovery_readback(
                        current_manifest,
                        plan,
                        previous_archive_id=previous_archive_id,
                        owner=owner,
                    )
                    if recovered_archive is None:
                        raise
                    archive_id = str(recovered_archive["archive_id"])
                    with _lock(identifier):
                        current_manifest = _manifest(identifier)
                        current_intent = current_manifest.get(
                            "workspace_cleanup_intent"
                        )
                        if (
                            not isinstance(current_intent, dict)
                            or current_intent.get("intent_id")
                            != intent["intent_id"]
                        ):
                            raise AgentWorkspaceActionError(
                                "workspace cleanup intent changed during archive recovery"
                            )
                        current_intent["archive_id"] = archive_id
                        current_manifest["workspace_cleanup_intent"] = current_intent
                        _write_manifest(current_manifest)
                        persisted_manifest = _manifest(identifier)
                        persisted_intent = persisted_manifest.get(
                            "workspace_cleanup_intent"
                        )
                        if (
                            not isinstance(persisted_intent, dict)
                            or persisted_intent.get("intent_id")
                            != intent["intent_id"]
                            or persisted_intent.get("archive_id") != archive_id
                        ):
                            raise AgentWorkspaceActionError(
                                "workspace recovered archive was not durably persisted before fence release"
                            )
                        _workspace_archive_post_state(
                            persisted_manifest,
                            archive_id,
                            expected_checkout_key=checkout_key,
                            expected_head=str(plan["checkout"]["head"]),
                            expected_branch=str(plan["checkout"]["branch"]),
                            expected_owner=owner,
                        )
                        current_manifest = persisted_manifest
                    persisted_fence = _workspace_persisted_archive_uncertainty_fence(
                        plan, owner=owner
                    )
                    if isinstance(persisted_fence, dict):
                        _workspace_reconcile_checkout_uncertainty(
                            checkout_key=checkout_key,
                            owner=owner,
                            operation="archive",
                            operation_id=archive_id,
                            expected_evidence=dict(persisted_fence["evidence"]),
                            release_operation_lease=True,
                        )
                    effect_mutation_ambiguous = False
            finally:
                _workspace_lifecycle_effect_release(archive_effect)
        if (
            isinstance(archive_effect_reference, dict)
            and archive_effect_reference.get("status") == "recovery_required"
            and archive_id is not None
        ):
            archive_reconcile_effect = _workspace_lifecycle_effect_begin(
                current_manifest,
                plan,
                effect_kind="workspace_archive",
                intent_id=intent["intent_id"],
                execution_suffix="reconcile",
            )
            try:
                with _lock(identifier):
                    current_manifest = _manifest(identifier)
                    _record_workspace_lifecycle_effect(
                        current_manifest,
                        intent_id=intent["intent_id"],
                        effect_kind="workspace_archive",
                        reference=_workspace_lifecycle_effect_reference(
                            archive_reconcile_effect
                        ),
                    )
                post_state = _workspace_archive_post_state(
                    current_manifest,
                    str(archive_id),
                    expected_checkout_key=checkout_key,
                    expected_head=str(plan["checkout"]["head"]),
                    expected_branch=str(plan["checkout"]["branch"]),
                    expected_owner=owner,
                )
                archive_reconcile_receipt = _workspace_lifecycle_effect_finish(
                    archive_reconcile_effect,
                    transport_outcome="confirmed_success",
                    mutation_state="not_performed",
                    post_state_status="verified",
                    post_state_sha256s=post_state,
                )
                archive_effect_reference = _workspace_lifecycle_effect_reference(
                    archive_reconcile_effect, archive_reconcile_receipt
                )
                with _lock(identifier):
                    current_manifest = _manifest(identifier)
                    archive_effect_reference = _record_workspace_lifecycle_effect(
                        current_manifest,
                        intent_id=intent["intent_id"],
                        effect_kind="workspace_archive",
                        reference=archive_effect_reference,
                    )
            finally:
                _workspace_lifecycle_effect_release(archive_reconcile_effect)
        if not isinstance(archive_effect_reference, dict) or (
            archive_effect_reference.get("status") != "succeeded"
        ):
            archive_effect = _workspace_lifecycle_effect_begin(
                current_manifest,
                plan,
                effect_kind="workspace_archive",
                intent_id=intent["intent_id"],
            )
            try:
                with _lock(identifier):
                    current_manifest = _manifest(identifier)
                    _record_workspace_lifecycle_effect(
                        current_manifest,
                        intent_id=intent["intent_id"],
                        effect_kind="workspace_archive",
                        reference=_workspace_lifecycle_effect_reference(archive_effect),
                    )
                post_state = _workspace_archive_post_state(
                    current_manifest,
                    str(archive_id),
                    expected_checkout_key=checkout_key,
                    expected_head=str(plan["checkout"]["head"]),
                    expected_branch=str(plan["checkout"]["branch"]),
                    expected_owner=owner,
                )
                archive_effect_receipt = _workspace_lifecycle_effect_finish(
                    archive_effect,
                    transport_outcome="confirmed_success",
                    mutation_state="not_performed",
                    post_state_status="verified",
                    post_state_sha256s=post_state,
                )
                archive_effect_reference = _workspace_lifecycle_effect_reference(
                    archive_effect, archive_effect_receipt
                )
                with _lock(identifier):
                    current_manifest = _manifest(identifier)
                    _record_workspace_lifecycle_effect(
                        current_manifest,
                        intent_id=intent["intent_id"],
                        effect_kind="workspace_archive",
                        reference=archive_effect_reference,
                    )
            finally:
                _workspace_lifecycle_effect_release(archive_effect)

        archive_record = checkouts._load_archive(str(archive_id))
        cleanup_available_at_unix = _workspace_cleanup_available_at(archive_record)
        cleanup_waiting = int(time.time()) < cleanup_available_at_unix
        if archive_attempted_this_invocation or archive_recovery_only:
            with _lock(identifier):
                current_manifest = _manifest(identifier)
                current_intent = current_manifest.get("workspace_cleanup_intent")
                if (
                    not isinstance(current_intent, dict)
                    or current_intent.get("intent_id") != intent["intent_id"]
                ):
                    raise AgentWorkspaceActionError(
                        "workspace cleanup intent changed after archive completion"
                    )
                current_intent.update(
                    {
                        "state": "archived_ready",
                        "archive_id": archive_id,
                        "archive_created_at_unix": archive_record["created_at_unix"],
                        "cleanup_available_at_unix": cleanup_available_at_unix,
                        "updated_at": _utc(),
                    }
                )
                current_manifest["workspace_cleanup_intent"] = current_intent
                _append_workspace_event(
                    current_manifest,
                    "workspace_cleanup_archive_ready",
                    outcome="ready",
                    evidence={
                        "intent_id": intent["intent_id"],
                        "archive_id": archive_id,
                        "archive_created_at_unix": archive_record["created_at_unix"],
                        "cleanup_available_at_unix": cleanup_available_at_unix,
                        "requires_fresh_cleanup_plan": True,
                        "workspace_archive_effect_receipt_sha256": (
                            archive_effect_reference.get("receipt_sha256")
                            if isinstance(archive_effect_reference, dict)
                            else None
                        ),
                    },
                )
                _write_manifest(current_manifest)
            return {
                "workspace_id": identifier,
                "state": (
                    "archived_waiting_for_cleanup"
                    if cleanup_waiting
                    else "archived_ready_for_cleanup"
                ),
                "idempotent": False,
                "archive_id": archive_id,
                "archive_created_at_unix": archive_record["created_at_unix"],
                "cleanup_available_at_unix": cleanup_available_at_unix,
                "seconds_until_cleanup": max(
                    0, cleanup_available_at_unix - int(time.time())
                ),
                "requires_fresh_cleanup_plan": True,
                "worktree_preserved": True,
                "lifecycle_effect": archive_effect_reference,
            }

        if cleanup_waiting:
            return {
                "workspace_id": identifier,
                "state": "archived_waiting_for_cleanup",
                "idempotent": True,
                "archive_id": archive_id,
                "archive_created_at_unix": archive_record["created_at_unix"],
                "cleanup_available_at_unix": cleanup_available_at_unix,
                "seconds_until_cleanup": max(
                    0, cleanup_available_at_unix - int(time.time())
                ),
                "requires_fresh_cleanup_plan": True,
                "worktree_preserved": True,
            }

        _verify_cleanup_intent_physical_identity(intent)
        dry_run = checkouts.grabowski_checkout_cleanup(
            repo=plan["repository"],
            checkout_path=plan["writer_worktree"],
            owner_id=owner,
            dry_run=True,
            archive_id=str(archive_id),
            expected_head=str(plan["checkout"]["head"]),
            expected_branch=str(plan["checkout"]["branch"]),
            expected_physical_identity=intent["checkout_physical_identity"],
        )
        cleanup_plan = dry_run["plan"]
        if not cleanup_plan.get("safe_to_apply"):
            blockers = cleanup_plan.get("cleanup_blockers") or []
            raise AgentWorkspaceActionError(
                "checkout cleanup dry run acquired new blockers: "
                f"{blockers}"
            )
        dry_run_record = dry_run["dry_run_record"]
        with _lock(identifier):
            current_manifest = _manifest(identifier)
        retention_effect = _workspace_lifecycle_effect_begin(
            current_manifest,
            plan,
            effect_kind="retention_converge",
            intent_id=intent["intent_id"],
        )
        try:
            with _lock(identifier):
                current_manifest = _manifest(identifier)
                _record_workspace_lifecycle_effect(
                    current_manifest,
                    intent_id=intent["intent_id"],
                    effect_kind="retention_converge",
                    reference=_workspace_lifecycle_effect_reference(retention_effect),
                )
            effect_mutation_ambiguous = True
            try:
                _verify_cleanup_intent_physical_identity(intent)
                applied = checkouts.grabowski_checkout_cleanup(
                    repo=plan["repository"],
                    checkout_path=plan["writer_worktree"],
                    owner_id=owner,
                    dry_run=False,
                    archive_id=str(archive_id),
                    plan_id=str(dry_run_record["plan_id"]),
                    expected_plan_sha256=str(cleanup_plan["plan_sha256"]),
                    expected_physical_identity=intent["checkout_physical_identity"],
                    confirmation="remove-linked-checkout",
                )
                post_state = _workspace_retention_post_state(
                    current_manifest,
                    str(archive_id),
                    expected_owner=owner,
                )
                retention_effect_receipt = _workspace_lifecycle_effect_finish(
                    retention_effect,
                    transport_outcome="confirmed_success",
                    mutation_state="performed",
                    post_state_status="verified",
                    post_state_sha256s=post_state,
                )
                retention_effect_reference = (
                    _workspace_lifecycle_effect_reference(
                        retention_effect, retention_effect_receipt
                    )
                )
                with _lock(identifier):
                    current_manifest = _manifest(identifier)
                    _record_workspace_lifecycle_effect(
                        current_manifest,
                        intent_id=intent["intent_id"],
                        effect_kind="retention_converge",
                        reference=retention_effect_reference,
                    )
                effect_mutation_ambiguous = False
            except Exception:
                recovery_receipt = _workspace_lifecycle_effect_finish(
                    retention_effect,
                    transport_outcome="unknown",
                    mutation_state="unknown",
                    post_state_status="unavailable",
                    recovery_refs=[
                        f"checkout-archive:{archive_id}",
                        f"workspace-cleanup-intent:{identifier}:{intent['intent_id']}",
                    ],
                )
                retention_effect_reference = (
                    _workspace_lifecycle_effect_reference(
                        retention_effect, recovery_receipt
                    )
                )
                with _lock(identifier):
                    current_manifest = _manifest(identifier)
                    _record_workspace_lifecycle_effect(
                        current_manifest,
                        intent_id=intent["intent_id"],
                        effect_kind="retention_converge",
                        reference=retention_effect_reference,
                    )
                raise
        finally:
            _workspace_lifecycle_effect_release(retention_effect)
    except Exception as exc:
        with _lock(identifier):
            current_manifest = _manifest(identifier)
            current_intent = current_manifest.get("workspace_cleanup_intent")
            if (
                isinstance(current_intent, dict)
                and current_intent.get("intent_id") == intent["intent_id"]
            ):
                effects = current_intent.get("lifecycle_effects", {})
                recovery_required = bool(
                    effect_mutation_ambiguous
                    or (
                        isinstance(effects, dict)
                        and any(
                            isinstance(item, dict)
                            and item.get("status") == "recovery_required"
                            for item in effects.values()
                        )
                    )
                )
                current_intent.update(
                    {
                        "state": (
                            "recovery_required" if recovery_required else "failed"
                        ),
                        "archive_id": archive_id,
                        "failed_at": _utc(),
                        "error": _error_summary(exc),
                    }
                )
                current_manifest["workspace_cleanup_intent"] = current_intent
                _append_workspace_event(
                    current_manifest,
                    "workspace_cleanup_failed",
                    outcome=(
                        "recovery_required" if recovery_required else "failed"
                    ),
                    evidence={
                        "intent_id": intent["intent_id"],
                        "archive_id": archive_id,
                        "error": _error_summary(exc),
                        "blind_retry_allowed": False,
                        "retry_requires_fresh_cleanup_plan": (
                            not recovery_required
                        ),
                        "lifecycle_effects": effects,
                    },
                )
                _write_manifest(current_manifest)
        raise

    with _lock(identifier):
        current_manifest = _manifest(identifier)
        current_intent = current_manifest.get("workspace_cleanup_intent")
        if (
            not isinstance(current_intent, dict)
            or current_intent.get("intent_id") != intent["intent_id"]
        ):
            raise AgentWorkspaceActionError(
                "workspace cleanup intent changed before finalization"
            )
        receipt = _publish_workspace_cleanup_receipt(
            current_manifest,
            source_plan_sha256=expected_hash,
            archive_id=str(archive_id),
            checkout_cleanup_plan_id=str(dry_run_record["plan_id"]),
            checkout_cleanup_plan_sha256=str(cleanup_plan["plan_sha256"]),
            applied_at_unix=int(applied["applied_at_unix"]),
            reconciled_after_missing_worktree=False,
        )
    base._append_audit(
        {
            "timestamp_unix": _now(),
            "operation": "agent-workspace-cleanup",
            "workspace_id": identifier,
            "source_plan_sha256": expected_hash,
            "archive_id": archive_id,
            "checkout_cleanup_plan_id": dry_run_record["plan_id"],
            "lifecycle_effects": receipt["lifecycle_effects"],
            "historical_evidence_preserved": True,
            "workspace_state_deleted": False,
        }
    )
    return {
        "workspace_id": identifier,
        "state": "cleaned",
        "idempotent": False,
        "cleanup_receipt": receipt,
        "archive": archive_record,
        "checkout_cleanup": applied,
        "lifecycle_effects": receipt["lifecycle_effects"],
    }


def _pane_snapshot(workspace_id: str, role: str) -> str:
    try:
        manifest = _manifest(workspace_id)
    except Exception as exc:
        return f"Agent Workspace {workspace_id}\nRole: {role}\nManifest unavailable: {exc}\n"
    task_id = manifest.get("tasks", {}).get(role) if role != "captain" else None
    lines = [
        "!!! TMUX IS UI ONLY — TRUST GIT, TASKS AND RECEIPTS !!!",
        "Pane exit or visible output never establishes success.",
        "",
        f"Agent Workspace: {workspace_id}",
        f"Role: {role.capitalize()}",
        f"Binding: {manifest['binding']['kind']}:{manifest['binding']['id']}",
        f"Repository: {manifest['repository']}",
        f"Writer worktree: {manifest['writer_worktree']}",
        f"Expected base: {manifest['expected_base_head']}",
    ]
    if task_id is None:
        lines.append("Task: not started" if role != "captain" else "Captain: integration/control view")
    else:
        lines.append(f"Task: {task_id}")
    if role in {"writer", "tests", "review"}:
        try:
            receipt = _role_receipt(manifest, role)
        except Exception as exc:
            lines.append(f"Receipt: unreadable ({type(exc).__name__}: {exc})")
        else:
            if isinstance(receipt, dict):
                lines.append(
                    f"Receipt: integrity={'PASS' if _receipt_integrity(receipt) else 'BLOCK'} "
                    f"rc={receipt.get('returncode')} verdict={receipt.get('verdict', '-')} "
                    f"error={receipt.get('error', '-')}"
                )
            else:
                lines.append("Receipt: pending")
    collection = manifest.get("collection")
    if isinstance(collection, dict):
        lines.append(f"Collection: {collection.get('state')} {collection.get('result_sha256', '')}")
    else:
        lines.append("Collection: pending")
    if manifest.get("close_receipt") is not None:
        lines.append("Closed: yes (worktree preserved)")
    return "\n".join(lines) + "\n"


def _pane_loop(workspace_id: str, role: str) -> int:
    if WORKSPACE_ID_RE.fullmatch(workspace_id) is None or role not in ALL_ROLES:
        return 2
    while True:
        sys.stdout.write("\x1b[2J\x1b[H" + _pane_snapshot(workspace_id, role))
        sys.stdout.flush()
        try:
            time.sleep(2)
        except KeyboardInterrupt:
            return 130


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if len(arguments) == 3 and arguments[0] == "pane":
        return _pane_loop(arguments[1], arguments[2])
    print("usage: python -m grabowski_agent_workspace pane WORKSPACE_ID ROLE", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
