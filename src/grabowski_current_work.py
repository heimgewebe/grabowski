from __future__ import annotations

import hashlib
import json
import re
from typing import Any

SCHEMA_VERSION = 1
MAX_REPOSITORIES = 8
MAX_TASKS = 500
MAX_LEASES = 1000
MAX_WORKTREES_PER_REPOSITORY = 1000
MAX_WORKTREES = 3 * MAX_WORKTREES_PER_REPOSITORY
MAX_WORKERS = 500
MAX_TMUX_SESSIONS = 500
MAX_PROCESSES = 1000
# At most one new group per input row. Tasks and attention, checkout
# inventory and reconciliation, and browser and GUI are separate feeds.
# Keep the entire bounded snapshot for cross-source joins and cursor checks.
MAX_GROUPS = (
    2 * MAX_TASKS + MAX_LEASES + 2 * MAX_WORKTREES
    + 2 * MAX_WORKERS + MAX_TMUX_SESSIONS + MAX_PROCESSES
)
MAX_EVIDENCE = 100
MAX_UNBOUND_SAMPLE = 50
MAX_TEXT = 512
MAX_CURSOR = 128
PAGE_LIMIT_MAX = 50
MIXED_SOURCE_SCOPE = "mixed_global_and_repository_filtered_bounded_source_snapshot"
GLOBAL_SOURCE_NAMES = (
    "tasks",
    "attention",
    "resources",
    "browser_workers",
    "gui_workers",
    "tmux",
    "processes",
)
REPOSITORY_FILTERED_SOURCE_NAMES = (
    "checkouts",
    "checkout_binding_reconciliation",
)

ACTIVE_TASK_STATES = {"launching", "running"}
TERMINAL_TASK_STATES = {
    "cancelled",
    "completed",
    "failed",
    "interrupted",
    "signalled",
    "timed_out",
}
ACTIVE_WORKER_STATES = {"launching", "running"}
CHECKOUT_LIFECYCLE_PHASES = {
    "active",
    "completed_retained",
    "archived",
    "externally_terminal_missing",
}
CURRENT_WORK_VIEWS = {"current", "history"}
PROJECTION_STATES = {"active", "blocking", "resumable", "hygiene", "terminal_archived", "unknown"}
ATTENTION_BLOCKING_CLASSIFICATIONS = {"outcome_unknown", "invalid_evidence"}
ATTENTION_RESUMABLE_CLASSIFICATIONS = {"decision_deferred"}
ATTENTION_ARCHIVED_CLASSIFICATIONS = {
    "decision_closed",
    "decision_superseded",
    "already_decided",
    "already_satisfied",
    "superseded",
    "retry_succeeded",
    "superseded_by_verified_retry",
    "expected_red",
    "expected_red_phase",
    "historical_environment_failure",
}
WORKSPACE_PROCESS_RE = re.compile(
    r"(?:^|\s)-m\s+grabowski_agent_workspace\s+pane\s+(?P<workspace>[^\s]+)(?:\s|$)"
)
CURSOR_RE = re.compile(r"cw1\.([0-9a-f]{32})\.([0-9]{1,6})\Z")
SAFE_ID_RE = re.compile(r"[A-Za-z0-9_.:@/+\-=]{1,256}\Z")


class CurrentWorkProjectionError(ValueError):
    pass


def _scope_contract(repositories: list[str]) -> dict[str, Any]:
    return {
        "kind": "mixed_global_and_repository_filtered",
        "repository_filters": list(repositories),
        "repository_filtered_sources": list(REPOSITORY_FILTERED_SOURCE_NAMES),
        "global_sources": list(GLOBAL_SOURCE_NAMES),
        "aggregate_scope": MIXED_SOURCE_SCOPE,
        "repository_scoped_aggregates": False,
        "aggregates_depend_on_repository_filters": True,
        "filter_propagation": (
            "repository-filtered checkout evidence may attach to global work groups, "
            "change their projected state or action reasons, and change whether global "
            "physical observations are classified as unbound"
        ),
        "does_not_establish": [
            "repository-scoped total_projected",
            "repository-scoped state_counts",
            "repository-scoped convergence_summary",
            "repository-filter-invariant aggregate values",
        ],
    }


def _text(value: Any, field: str, *, empty: bool = False) -> str:
    if value is None and empty:
        return ""
    if not isinstance(value, str):
        raise CurrentWorkProjectionError(f"{field} must be text")
    value = value.strip()
    if not value and not empty:
        raise CurrentWorkProjectionError(f"{field} must not be empty")
    if len(value) > MAX_TEXT:
        raise CurrentWorkProjectionError(f"{field} exceeds {MAX_TEXT} characters")
    return value


def _identifier(value: Any, field: str) -> str:
    value = _text(value, field)
    if SAFE_ID_RE.fullmatch(value) is None:
        raise CurrentWorkProjectionError(f"{field} contains unsupported characters")
    return value


def _integer(value: Any, field: str, *, default: int = 0) -> int:
    if value is None:
        value = default
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise CurrentWorkProjectionError(f"{field} must be a non-negative integer")
    return value


def _boolean(value: Any, field: str, *, default: bool = False) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise CurrentWorkProjectionError(f"{field} must be boolean")
    return value


def _records(
    payload: dict[str, Any] | None,
    key: str,
    maximum: int,
    source: str,
) -> list[dict[str, Any]]:
    if payload is None:
        return []
    if not isinstance(payload, dict):
        raise CurrentWorkProjectionError(f"{source} payload must be an object")
    rows = payload.get(key, [])
    if not isinstance(rows, list):
        raise CurrentWorkProjectionError(f"{source}.{key} must be a list")
    if len(rows) > maximum:
        raise CurrentWorkProjectionError(
            f"{source}.{key} exceeds the bounded maximum of {maximum}"
        )
    if not all(isinstance(row, dict) for row in rows):
        raise CurrentWorkProjectionError(f"{source}.{key} must contain objects")
    return list(rows)


def _append(items: list[Any], value: Any) -> None:
    if len(items) < MAX_EVIDENCE:
        items.append(value)


def _digest(value: Any) -> str:
    encoded = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _snapshot_process(process: dict[str, Any]) -> dict[str, Any]:
    snapshot_process = dict(process)
    snapshot_process.pop("elapsed_seconds", None)
    snapshot_process.pop("state", None)
    return snapshot_process


def _snapshot_group(group: dict[str, Any]) -> dict[str, Any]:
    snapshot_group = dict(group)
    observation = snapshot_group.get("observation")
    if isinstance(observation, dict):
        snapshot_observation = dict(observation)
        snapshot_observation.pop("observed_at_unix", None)
        snapshot_group["observation"] = snapshot_observation
    physical_refs = snapshot_group.get("physical_refs")
    if isinstance(physical_refs, dict):
        snapshot_physical_refs = dict(physical_refs)
        processes = snapshot_physical_refs.get("processes")
        if isinstance(processes, list):
            snapshot_physical_refs["processes"] = [
                _snapshot_process(process)
                for process in processes
                if isinstance(process, dict)
            ]
        snapshot_group["physical_refs"] = snapshot_physical_refs
    return snapshot_group


def _group(work_id: str, kind: str, binding_id: str) -> dict[str, Any]:
    return {
        "work_id": work_id,
        "binding": {"kind": kind, "id": binding_id},
        "binding_status": "unbound",
        "work_class": "operational",
        "projection_state": "unknown",
        "action_required": False,
        "action_reasons": [],
        "authority_refs": [],
        "heuristic_refs": [],
        "explicit_bindings": [],
        "lease_refs": [],
        "lease_summary": {"count": 0, "resource_classes": {}, "sample_truncated": False},
        "checkout_refs": [],
        "worker_refs": [],
        "physical_refs": {"tmux_sessions": [], "processes": []},
        "related_work_ids": [],
        "latest_activity_unix": 0,
        "source_states": [],
    }


def _ensure(
    groups: dict[str, dict[str, Any]], work_id: str, kind: str, binding_id: str
) -> dict[str, Any]:
    if work_id not in groups:
        if len(groups) >= MAX_GROUPS:
            raise CurrentWorkProjectionError(
                f"projected work groups exceed the bounded maximum of {MAX_GROUPS}"
            )
        groups[work_id] = _group(work_id, kind, binding_id)
    return groups[work_id]


def _set_projection_state(group: dict[str, Any], state: str) -> None:
    if state not in PROJECTION_STATES:
        raise CurrentWorkProjectionError(f"unsupported projection state: {state}")
    priority = {
        "unknown": 0,
        "terminal_archived": 1,
        "hygiene": 2,
        "resumable": 3,
        "active": 4,
        "blocking": 5,
    }
    if priority[state] >= priority[group["projection_state"]]:
        group["projection_state"] = state
        if state == "hygiene":
            group["work_class"] = "hygiene"
        elif state in {"resumable", "active", "blocking"}:
            group["work_class"] = "operational"


def _blocking(group: dict[str, Any], reason: str) -> None:
    group["action_required"] = True
    _set_projection_state(group, "blocking")
    if reason and reason not in group["action_reasons"]:
        group["action_reasons"].append(reason)


def _hygiene(group: dict[str, Any], reason: str) -> None:
    group["action_required"] = True
    _set_projection_state(group, "hygiene")
    if reason and reason not in group["action_reasons"]:
        group["action_reasons"].append(reason)


def _has_positive_binding(group: dict[str, Any]) -> bool:
    """True when current authority or physical surface evidence is present."""
    return bool(
        group.get("authority_refs")
        or group.get("lease_summary", {}).get("count")
        or group.get("checkout_refs")
        or group.get("worker_refs")
        or group.get("physical_refs", {}).get("tmux_sessions")
        or group.get("physical_refs", {}).get("processes")
    )


def _is_heuristic_only_group(group: dict[str, Any]) -> bool:
    """Historical/missing bindings with only non-authoritative heuristic evidence."""
    if _has_positive_binding(group):
        return False
    heuristic_refs = group.get("heuristic_refs") or []
    if not heuristic_refs:
        return False
    sources = {
        str(item.get("source") or item.get("kind") or "")
        for item in heuristic_refs
        if isinstance(item, dict)
    }
    return bool(sources) and all(
        source.startswith("checkout-binding-reconciliation")
        or source in {
            "task-cwd-overlap",
            "task-cwd",
            "checkout-inventory-task-proximity",
            "task-resource-repository-overlap",
            "checkout-resource-overlap",
            "tmux-session-name-workspace-candidate",
            "process-argv-workspace-candidate",
            "unbound-tmux-rescue-candidate",
            "unbound-process-rescue-candidate",
        }
        or source.startswith("checkout-lifecycle-binding")
        for source in sources
    )


def _dirty_has_resource_overlap(item: dict[str, Any]) -> bool:
    """Real resource overlap: identifying leases, coordination, or live processes."""
    identifying_live_lease = any(
        _resource_identifies_checkout(lease["resource_key"], item)
        for lease in item["resource_leases"]
    )
    return bool(
        item["coordination_blocking"]
        or identifying_live_lease
        or item["processes"]
    )


def _historical_binding_drift_is_hygiene(item: dict[str, Any]) -> bool:
    """Keep coordination-free historical identity drift out of operative work.

    Completed/archived drift is historical hygiene as before.  An active-phase
    binding is also hygiene once retention has expired, or when a dirty linked
    checkout has no lease, process or coordination overlap.  This changes only
    the current-work projection: lifecycle repair and cleanup authority stay
    fail-closed. Dirty state remains visible/actionable; prunable/missing,
    unobservable and clean retained surfaces remain blocking.
    """
    historical_phase = item["binding_phase"] in {"completed_retained", "archived"}
    expired_active_phase = (
        item["binding_phase"] == "active"
        and item["retention_expiration_proven"]
    )
    return bool(
        item["lifecycle_state"] in {"managed_lifecycle_drift", "dirty"}
        and item["binding_present"]
        and not item["binding_consistent"]
        and (historical_phase or expired_active_phase or item["dirty"])
        and not item["is_main"]
        and not _dirty_has_resource_overlap(item)
    )


def _resumable(group: dict[str, Any], reason: str = "") -> None:
    _set_projection_state(group, "resumable")
    if reason and reason not in group["action_reasons"]:
        group["action_reasons"].append(reason)


def _unknown(group: dict[str, Any], reason: str) -> None:
    group["action_required"] = True
    if group["projection_state"] not in {"active", "blocking", "resumable"}:
        group["projection_state"] = "unknown"
    if reason and reason not in group["action_reasons"]:
        group["action_reasons"].append(reason)


def _resource_binding(resource_key: str) -> dict[str, str]:
    if resource_key.startswith("path:"):
        return {"kind": "path", "id": resource_key.removeprefix("path:")}
    if resource_key.startswith("workspace:"):
        return {"kind": "workspace", "id": resource_key.removeprefix("workspace:")}
    if resource_key.startswith("component:"):
        return {"kind": "component", "id": resource_key.removeprefix("component:")}
    if resource_key.startswith("repo:"):
        value = resource_key.removeprefix("repo:")
        for marker, kind in ((":branch:", "branch"), (":operation:", "operation")):
            if marker in value:
                repository, binding_id = value.rsplit(marker, 1)
                return {"kind": kind, "id": binding_id, "repository": repository}
        return {"kind": "repository", "id": value}
    return {"kind": resource_key.split(":", 1)[0], "id": resource_key}


def _resource_class(resource_key: str) -> str:
    return resource_key.split(":", 1)[0] if ":" in resource_key else "unknown"


def parse_tmux_sessions(payload: dict[str, Any] | None) -> dict[str, Any]:
    if payload is None:
        payload = {"returncode": None, "stdout": ""}
    if not isinstance(payload, dict) or not isinstance(payload.get("stdout", ""), str):
        raise CurrentWorkProjectionError("tmux payload and stdout must be typed")
    lines = [line for line in payload.get("stdout", "").splitlines() if line.strip()]
    truncated = len(lines) > MAX_TMUX_SESSIONS
    sessions: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    for index, line in enumerate(lines[:MAX_TMUX_SESSIONS], 1):
        parts = line.split("\t")
        if len(parts) != 4:
            errors.append({"line": index, "code": "invalid-field-count"})
            continue
        try:
            name = _identifier(parts[0], "tmux.session_name")
            windows, attached, activity = (int(item) for item in parts[1:])
            if min(windows, attached, activity) < 0:
                raise ValueError
        except (CurrentWorkProjectionError, ValueError):
            errors.append({"line": index, "code": "invalid-session-record"})
            continue
        sessions.append(
            {
                "session_name": name,
                "windows": windows,
                "attached": attached,
                "activity_unix": activity,
            }
        )
    return {
        "sessions": sessions,
        "errors": errors,
        "truncated": truncated,
        "returncode": payload.get("returncode"),
    }


CODING_AGENT_EXECUTABLES = frozenset(
    {"agy", "claude", "codex", "opencode", "openhands"}
)
PHYSICAL_CODING_AGENT_PROVIDER_POOLS = frozenset(
    {
        "antigravity-account",
        "antigravity-claude",
        "antigravity-gemini",
        "antigravity-gptoss",
        "claude-pro",
        "openai-agentic",
        "openai-codex-spark",
        "opencode-free",
        "openhands-account",
    }
)


def _argv_option_value(argv: list[str], option: str) -> str:
    lowered_option = option.lower()
    prefix = lowered_option + "="
    lowered_argv = [item.lower() for item in argv]
    for index, item in enumerate(lowered_argv):
        if item == lowered_option and index + 1 < len(lowered_argv):
            return lowered_argv[index + 1]
        if item.startswith(prefix):
            return item[len(prefix):]
    return ""


def _coding_agent_provider_pools(executable: str, argv: list[str]) -> list[str]:
    executable = executable.lower()
    lowered_argv = [item.lower() for item in argv]
    if executable == "claude":
        return ["claude-pro"]
    if executable == "codex":
        if len(lowered_argv) > 1 and lowered_argv[1] == "app-server":
            return []
        if _argv_option_value(argv, "--model") == "gpt-5.3-codex-spark":
            return ["openai-codex-spark"]
        return ["openai-agentic"]
    if executable == "agy":
        selected_model = _argv_option_value(argv, "--model")
        if "claude" in selected_model:
            return ["antigravity-claude", "antigravity-account"]
        if "gpt-oss" in selected_model:
            return ["antigravity-gptoss", "antigravity-account"]
        return ["antigravity-gemini", "antigravity-account"]
    if executable == "opencode":
        return ["opencode-free"]
    if executable == "openhands":
        return ["openhands-account"]
    return []


def _process_ancestor_context(
    process: dict[str, Any],
    by_pid: dict[int, dict[str, Any]],
) -> tuple[str | None, str | None]:
    """Return inherited workspace and conservative protection reason."""
    workspace_id: str | None = None
    protection_reason: str | None = None
    seen: set[int] = set()
    parent_pid = int(process.get("ppid") or 0)
    for _depth in range(64):
        if parent_pid <= 0 or parent_pid in seen:
            break
        seen.add(parent_pid)
        parent = by_pid.get(parent_pid)
        if parent is None:
            break
        if workspace_id is None and parent.get("workspace_id"):
            workspace_id = str(parent["workspace_id"])
        executable = str(parent.get("executable", "")).lower()
        arguments = str(parent.get("_arguments", "")).lower()
        if protection_reason is None:
            if executable.startswith("tmux") or "cockpit-work-" in arguments:
                protection_reason = "ancestor-tmux-or-cockpit"
            elif executable == "tunnel-client" or "tunnel-client run" in arguments:
                protection_reason = "ancestor-tunnel-client"
            elif "grabowski_operator" in arguments:
                protection_reason = "ancestor-grabowski-runtime"
        parent_pid = int(parent.get("ppid") or 0)
    return workspace_id, protection_reason


def parse_processes(payload: dict[str, Any] | None) -> dict[str, Any]:
    if payload is None:
        payload = {"returncode": None, "lines": []}
    if not isinstance(payload, dict) or not isinstance(payload.get("lines", []), list):
        raise CurrentWorkProjectionError("process payload and lines must be typed")
    identity_rows = payload.get("identities", [])
    if not isinstance(identity_rows, list):
        raise CurrentWorkProjectionError("process identities must be a list")
    argv_by_pid = payload.get("argv_by_pid", {})
    if not isinstance(argv_by_pid, dict):
        raise CurrentWorkProjectionError("process argv_by_pid must be an object")
    source_truncated = payload.get("truncated", False)
    if not isinstance(source_truncated, bool):
        raise CurrentWorkProjectionError("process truncated flag must be a boolean")
    identities_by_pid = {
        item.get("pid"): item
        for item in identity_rows
        if isinstance(item, dict) and isinstance(item.get("pid"), int)
    }
    lines = payload.get("lines", [])
    truncated = source_truncated or len(lines) > MAX_PROCESSES
    working: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    for index, line in enumerate(lines[:MAX_PROCESSES], 1):
        if not isinstance(line, str):
            errors.append({"line": index, "code": "non-text-process-line"})
            continue
        parts = line.split(None, 5)
        if len(parts) != 6:
            errors.append({"line": index, "code": "invalid-field-count"})
            continue
        pid_raw, ppid_raw, state, elapsed_raw, executable, arguments = parts
        try:
            pid, ppid, elapsed = int(pid_raw), int(ppid_raw), int(elapsed_raw)
            if pid <= 0 or ppid < 0 or elapsed < 0:
                raise ValueError
        except ValueError:
            errors.append({"line": index, "code": "invalid-process-value"})
            continue
        match = WORKSPACE_PROCESS_RE.search(arguments)
        workspace_id = (
            _identifier(match.group("workspace"), "process.workspace_id")
            if match
            else None
        )
        command_class = "other"
        if workspace_id:
            command_class = "agent-workspace-pane"
        # Zombies remain observable, but cannot execute provider work. Excluding
        # them from coding-agent classification prevents unreadable zombie argv
        # from making otherwise complete physical occupancy globally unavailable.
        elif (
            not state.startswith("Z")
            and executable.lower() in CODING_AGENT_EXECUTABLES
        ):
            command_class = "coding-agent"
        elif "grabowski_operator" in arguments:
            command_class = "operator-runtime"
        raw_argv = argv_by_pid.get(pid, [])
        argv = [item for item in raw_argv if isinstance(item, str)] if isinstance(raw_argv, list) else []
        process = {
            "pid": pid,
            "ppid": ppid,
            "state": state[:32],
            "elapsed_seconds": elapsed,
            "executable": executable[:128],
            "command_class": command_class,
            "workspace_id": workspace_id,
            "_arguments": arguments,
            "_argv": argv,
            "identity_status": "partial",
        }
        identity = identities_by_pid.get(pid)
        if isinstance(identity, dict):
            material = {
                "boot_id": identity.get("boot_id"),
                "executable": executable,
                "pid": pid,
                "ppid": ppid,
                "start_ticks": identity.get("start_ticks"),
            }
            if (
                identity.get("ppid") == ppid
                and identity.get("executable") == executable
                and isinstance(identity.get("boot_id"), str)
                and bool(identity.get("boot_id"))
                and isinstance(identity.get("start_ticks"), int)
                and not isinstance(identity.get("start_ticks"), bool)
                and identity.get("start_ticks") >= 0
                and identity.get("identity_sha256") == _digest(material)
            ):
                process.update(
                    {
                        "boot_id": identity["boot_id"],
                        "start_ticks": identity["start_ticks"],
                        "process_identity_sha256": identity["identity_sha256"],
                        "identity_status": "strong",
                    }
                )
        working.append(process)

    by_pid = {int(item["pid"]): item for item in working}
    lifecycle_counts = {
        "active": 0,
        "protected": 0,
        "unbound": 0,
        "infrastructure": 0,
    }
    provider_pool_sessions: dict[str, int] = {}
    provider_pool_lifecycle_sessions: dict[str, dict[str, int]] = {}
    strong_identity_count = 0
    identity_partial_count = 0
    coding_agent_argv_partial_count = 0
    for process in working:
        if process.get("identity_status") == "strong":
            strong_identity_count += 1
        else:
            identity_partial_count += 1
        if process["command_class"] != "coding-agent":
            continue
        inherited_workspace, protection_reason = _process_ancestor_context(
            process, by_pid
        )
        if process.get("workspace_id") is None and inherited_workspace is not None:
            process["workspace_id"] = inherited_workspace
        arguments = str(process.get("_arguments", ""))
        argv = process.get("_argv", [])
        if not isinstance(argv, list):
            argv = []
        if (
            str(process.get("executable", "")).lower() in {"codex", "agy"}
            and not argv
        ):
            coding_agent_argv_partial_count += 1
        pools = _coding_agent_provider_pools(process["executable"], argv)
        is_codex_app_server = (
            str(process.get("executable", "")).lower() == "codex"
            and len(argv) > 1
            and str(argv[1]).lower() == "app-server"
        )
        if is_codex_app_server and protection_reason == "ancestor-tunnel-client":
            lifecycle_state = "infrastructure"
            pools = []
        elif process.get("workspace_id"):
            lifecycle_state = "active"
        elif protection_reason is not None:
            lifecycle_state = "protected"
        else:
            lifecycle_state = "unbound"
        process["lifecycle_state"] = lifecycle_state
        process["provider_pools"] = pools
        if protection_reason is not None:
            process["protection_reason"] = protection_reason
        lifecycle_counts[lifecycle_state] += 1
        if lifecycle_state != "infrastructure":
            for pool_id in pools:
                provider_pool_sessions[pool_id] = provider_pool_sessions.get(pool_id, 0) + 1
                lifecycle = provider_pool_lifecycle_sessions.setdefault(
                    pool_id, {"active": 0, "protected": 0, "unbound": 0}
                )
                lifecycle[lifecycle_state] = lifecycle.get(lifecycle_state, 0) + 1

    processes = [
        {
            key: value
            for key, value in process.items()
            if key not in {"_arguments", "_argv"}
        }
        for process in working
    ]
    return {
        "processes": processes,
        "errors": errors,
        "truncated": truncated,
        "count": len(processes),
        "lifecycle_counts": lifecycle_counts,
        "provider_pool_sessions": dict(sorted(provider_pool_sessions.items())),
        "provider_pool_lifecycle_sessions": {
            pool_id: dict(sorted(counts.items()))
            for pool_id, counts in sorted(provider_pool_lifecycle_sessions.items())
        },
        "strong_identity_count": strong_identity_count,
        "identity_partial_count": identity_partial_count,
        "coding_agent_argv_partial_count": coding_agent_argv_partial_count,
    }


def _task(raw: dict[str, Any]) -> dict[str, Any]:
    action_required = _boolean(raw.get("action_required"), "task.action_required")
    resource_keys = raw.get("resource_keys", [])
    if not isinstance(resource_keys, list):
        raise CurrentWorkProjectionError("task.resource_keys must be a list")
    return {
        "task_id": _identifier(raw.get("task_id"), "task.task_id"),
        "state": _text(raw.get("state"), "task.state"),
        "attempt": _integer(raw.get("attempt", 1), "task.attempt"),
        "action_required": action_required,
        "action_reason": str(raw.get("action_reason", ""))[:128],
        "host": str(raw.get("host", ""))[:128],
        "unit": str(raw.get("unit", ""))[:256],
        "cwd": str(raw.get("cwd", ""))[:MAX_TEXT],
        "lease_owner_id": str(raw.get("lease_owner_id", ""))[:256],
        "resource_keys": [str(item)[:MAX_TEXT] for item in resource_keys if isinstance(item, str)][:MAX_EVIDENCE],
        "created_at_unix": _integer(raw.get("created_at_unix"), "task.created_at_unix"),
        "updated_at_unix": _integer(raw.get("updated_at_unix", raw.get("created_at_unix")), "task.updated_at_unix"),
        "recommended_next_action": str(raw.get("recommended_next_action", ""))[:MAX_TEXT],
    }


def _lease(raw: dict[str, Any]) -> dict[str, Any]:
    resource_key = _text(raw.get("resource_key"), "lease.resource_key")
    return {
        "resource_key": resource_key,
        "resource_binding": _resource_binding(resource_key),
        "resource_class": _resource_class(resource_key),
        "owner_id": _identifier(raw.get("owner_id"), "lease.owner_id"),
        "purpose": str(raw.get("purpose", ""))[:MAX_TEXT],
        "expires_at_unix": _integer(raw.get("expires_at_unix"), "lease.expires_at_unix"),
        "updated_at_unix": _integer(raw.get("updated_at_unix", raw.get("acquired_at_unix")), "lease.updated_at_unix"),
    }


def _worker(raw: dict[str, Any], kind: str) -> dict[str, Any]:
    projection = raw.get("projection", {})
    if not isinstance(projection, dict):
        projection = {}
    return {
        "worker_id": _identifier(raw.get("worker_id"), f"{kind}.worker_id"),
        "kind": kind,
        "state": _text(raw.get("state"), f"{kind}.state"),
        "unit": str(raw.get("unit", ""))[:256],
        "created_at_unix": _integer(
            raw.get("created_at_unix"), f"{kind}.created_at_unix"
        ),
        "updated_at_unix": _integer(
            raw.get("updated_at_unix", raw.get("created_at_unix")),
            f"{kind}.updated_at_unix",
        ),
        "fresh": bool(projection.get("fresh", False)),
        "action_required": bool(projection.get("action_required", False)),
        "reason": str(projection.get("reason", ""))[:128],
    }


def _checkout(raw: dict[str, Any], repository: str) -> dict[str, Any]:
    status = raw.get("status", {})
    coordination = raw.get("coordination", {})
    lifecycle = raw.get("lifecycle", {})
    decision = raw.get("lifecycle_decision", {})
    if not all(
        isinstance(item, dict)
        for item in (status, coordination, lifecycle, decision)
    ):
        raise CurrentWorkProjectionError(
            "checkout status, coordination, lifecycle and decision must be objects"
        )
    task_rows = coordination.get("tasks", [])
    lease_rows = coordination.get("resource_leases", [])
    process_rows = coordination.get("processes", [])
    if not all(isinstance(item, list) for item in (task_rows, lease_rows, process_rows)):
        raise CurrentWorkProjectionError("checkout coordination lists are invalid")
    retention = lifecycle.get("retention")
    binding = lifecycle.get("binding")
    binding_present = _boolean(
        decision.get("binding_present"),
        "checkout.lifecycle_decision.binding_present",
        default=isinstance(binding, dict),
    )
    binding_consistent = _boolean(
        decision.get("binding_consistent"),
        "checkout.lifecycle_decision.binding_consistent",
        default=not binding_present,
    )
    binding_phase = decision.get("binding_phase")
    if binding_phase is None and isinstance(binding, dict):
        binding_phase = binding.get("phase")
    if binding_phase is not None and not isinstance(binding_phase, str):
        raise CurrentWorkProjectionError("checkout binding phase must be text or null")
    raw_drift_reasons = decision.get("binding_drift_reasons", [])
    if not isinstance(raw_drift_reasons, list) or len(raw_drift_reasons) > MAX_EVIDENCE:
        raise CurrentWorkProjectionError("checkout binding drift reasons are invalid")
    drift_reasons = [
        _text(item, "checkout.lifecycle_decision.binding_drift_reason")
        for item in raw_drift_reasons
    ]
    binding_object_present = isinstance(binding, dict)
    if binding_present != binding_object_present:
        raise CurrentWorkProjectionError(
            "checkout binding presence disagrees with lifecycle binding"
        )
    if binding_present:
        binding_owner_id = _identifier(
            binding.get("owner_id"), "checkout.lifecycle.binding.owner_id"
        )
        stored_phase = _text(
            binding.get("phase"), "checkout.lifecycle.binding.phase"
        )
        if binding_phase != stored_phase:
            raise CurrentWorkProjectionError(
                "checkout binding phase disagrees with lifecycle binding"
            )
        if binding_consistent and stored_phase not in CHECKOUT_LIFECYCLE_PHASES:
            raise CurrentWorkProjectionError(
                "consistent checkout binding phase is unsupported"
            )
        if binding_consistent and drift_reasons:
            raise CurrentWorkProjectionError(
                "consistent checkout binding must not contain drift reasons"
            )
        if not binding_consistent and not drift_reasons:
            raise CurrentWorkProjectionError(
                "inconsistent checkout binding requires drift reasons"
            )
    else:
        binding_owner_id = ""
        if binding_phase is not None:
            raise CurrentWorkProjectionError(
                "checkout binding phase requires a lifecycle binding"
            )
        if not binding_consistent or drift_reasons:
            raise CurrentWorkProjectionError(
                "absent checkout binding must be consistent and drift-free"
            )
    retention_active = _boolean(
        decision.get("retention_active"),
        "checkout.lifecycle_decision.retention_active",
    )
    retention_until_unix = (
        retention.get("retention_until_unix") if isinstance(retention, dict) else None
    )
    retention_expiration_proven = bool(
        isinstance(retention_until_unix, int)
        and not isinstance(retention_until_unix, bool)
        and retention_until_unix > 0
        and not retention_active
    )
    return {
        "checkout_key": _identifier(raw.get("checkout_key"), "checkout.checkout_key"),
        "repository": repository,
        "path": _text(raw.get("path"), "checkout.path"),
        "head": str(raw.get("head", ""))[:64],
        "branch": str(raw.get("branch") or "")[:256],
        "is_main": _boolean(raw.get("is_main"), "checkout.is_main"),
        "dirty": _boolean(status.get("dirty"), "checkout.status.dirty"),
        "entry_count": _integer(status.get("entry_count"), "checkout.status.entry_count"),
        "lifecycle_state": str(raw.get("lifecycle_state", ""))[:128],
        "cleanup_candidate": _boolean(raw.get("cleanup_candidate"), "checkout.cleanup_candidate"),
        "remote_secured": (
            None
            if raw.get("remote_secured") is None
            and decision.get("remote_secured") is None
            else _boolean(
                raw.get("remote_secured", decision.get("remote_secured")),
                "checkout.remote_secured",
            )
        ),
        "coordination_blocking": _boolean(coordination.get("blocking"), "checkout.coordination.blocking"),
        "heuristic_task_ids": [str(item.get("task_id")) for item in task_rows if isinstance(item, dict) and item.get("task_id")][:MAX_EVIDENCE],
        "resource_leases": [
            {"resource_key": str(item.get("resource_key", ""))[:MAX_TEXT], "owner_id": str(item.get("owner_id", ""))[:256]}
            for item in lease_rows
            if isinstance(item, dict) and item.get("owner_id") and item.get("resource_key")
        ][:MAX_EVIDENCE],
        "processes": [
            {"pid": int(item.get("pid", 0) or 0), "command": str(item.get("command", ""))[:128]}
            for item in process_rows if isinstance(item, dict)
        ][:MAX_EVIDENCE],
        "retention_owner_id": str(retention.get("owner_id")) if isinstance(retention, dict) and retention.get("owner_id") else "",
        "retention_active": retention_active,
        "retention_expiration_proven": retention_expiration_proven,
        "binding_owner_id": binding_owner_id,
        "binding_source": dict(binding.get("source")) if isinstance(binding, dict) and isinstance(binding.get("source"), dict) else None,
        "binding_present": binding_present,
        "binding_phase": str(binding_phase or "")[:64],
        "binding_consistent": binding_consistent,
        "binding_drift_reasons": sorted(set(drift_reasons)),
    }


def _owner_binding(owner_id: str, known_task_ids: set[str]) -> tuple[str, str, str]:
    prefixes = {"task:": "task", "agent-workspace:": "agent-workspace", "worker:": "worker"}
    for prefix, kind in prefixes.items():
        if owner_id.startswith(prefix):
            binding_id = owner_id.removeprefix(prefix)
            work_kind = "workspace" if kind == "agent-workspace" else kind
            return f"{work_kind}:{binding_id}", kind, binding_id
    if owner_id.startswith("operator:"):
        return f"operation:{owner_id}", "operation-owner", owner_id
    return f"owner:{owner_id}", "lease-owner", owner_id


def _path_in_checkout(path: str, checkout_path: str) -> bool:
    path, checkout_path = path.rstrip("/"), checkout_path.rstrip("/")
    return bool(path and checkout_path) and (
        path == checkout_path or path.startswith(checkout_path + "/")
    )


def _cursor_offset(cursor: str | None, snapshot_sha256: str) -> int:
    if cursor in {None, ""}:
        return 0
    if not isinstance(cursor, str) or len(cursor) > MAX_CURSOR:
        raise CurrentWorkProjectionError("cursor is invalid")
    match = CURSOR_RE.fullmatch(cursor)
    if not match:
        raise CurrentWorkProjectionError("cursor is invalid")
    if match.group(1) != snapshot_sha256[:32]:
        raise CurrentWorkProjectionError("cursor is bound to another live snapshot")
    return int(match.group(2))


def _has_more(payload: dict[str, Any] | None, source: str) -> bool:
    if payload is None:
        return False
    value = payload.get("has_more", False)
    if not isinstance(value, bool):
        raise CurrentWorkProjectionError(f"{source}.has_more must be boolean")
    return value


def _reconciliation_has_more(payload: dict[str, Any] | None) -> bool:
    if payload is None:
        return False
    pagination = payload.get("pagination", {})
    if not isinstance(pagination, dict):
        raise CurrentWorkProjectionError(
            "checkout_binding_reconciliation.pagination must be an object"
        )
    return _has_more(
        pagination,
        "checkout_binding_reconciliation.pagination",
    )


def _task_checkout_presence(
    payload: dict[str, Any] | None,
) -> tuple[dict[str, list[str]], bool]:
    if payload is None:
        return {}, False
    complete = payload.get("task_checkout_presence_complete", False)
    if not isinstance(complete, bool):
        raise CurrentWorkProjectionError(
            "checkout_binding_reconciliation.task_checkout_presence_complete must be boolean"
        )
    raw = payload.get("task_checkout_presence", {})
    if not isinstance(raw, dict) or len(raw) > MAX_TASKS:
        raise CurrentWorkProjectionError(
            "checkout_binding_reconciliation.task_checkout_presence must be a bounded object"
        )
    result: dict[str, list[str]] = {}
    for raw_task_id, raw_checkout_keys in raw.items():
        task_id = _identifier(
            raw_task_id,
            "checkout_binding_reconciliation.task_checkout_presence.task_id",
        )
        if (
            not isinstance(raw_checkout_keys, list)
            or len(raw_checkout_keys) > MAX_EVIDENCE
            or not raw_checkout_keys
        ):
            raise CurrentWorkProjectionError(
                "checkout_binding_reconciliation.task_checkout_presence checkout keys are invalid"
            )
        checkout_keys = [
            _identifier(
                item,
                "checkout_binding_reconciliation.task_checkout_presence.checkout_key",
            )
            for item in raw_checkout_keys
        ]
        if len(checkout_keys) != len(set(checkout_keys)):
            raise CurrentWorkProjectionError(
                "checkout_binding_reconciliation.task_checkout_presence checkout keys are duplicated"
            )
        result[task_id] = sorted(checkout_keys)
    return result, complete


def _task_has_more(payload: dict[str, Any] | None) -> bool:
    if payload is None:
        return False
    pagination = payload.get("pagination", {})
    if not isinstance(pagination, dict):
        raise CurrentWorkProjectionError("tasks.pagination must be an object")
    return _has_more(pagination, "tasks.pagination")


def _sort_key(group: dict[str, Any]) -> tuple[int, int, int, str]:
    # Positive authority/physical surfaces always outrank pure hygiene inventory.
    positive_rank = 0 if _has_positive_binding(group) else 1
    state_rank = {
        "blocking": 0,
        "active": 1,
        "resumable": 2,
        "unknown": 3,
        "hygiene": 4,
        "terminal_archived": 5,
    }.get(group["projection_state"], 6)
    # Heuristic-only hygiene never displaces positively bound operative work.
    if group["projection_state"] == "hygiene" and not _has_positive_binding(group):
        state_rank = 4
    return (
        positive_rank,
        state_rank,
        -int(group["latest_activity_unix"]),
        group["work_id"],
    )


def _add_tasks(
    groups: dict[str, dict[str, Any]], task_rows: list[dict[str, Any]]
) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    tasks: dict[str, dict[str, Any]] = {}
    task_paths: dict[str, str] = {}
    for raw in task_rows:
        item = _task(raw)
        tasks[item["task_id"]] = item
        task_paths[item["task_id"]] = item["cwd"]
        group = _ensure(groups, f"task:{item['task_id']}", "task", item["task_id"])
        group["binding_status"] = "authority-bound"
        _append(group["explicit_bindings"], {"kind": "task", "id": item["task_id"]})
        for resource_key in item["resource_keys"]:
            _append(group["explicit_bindings"], _resource_binding(resource_key))
        if item["cwd"]:
            _append(group["heuristic_refs"], {"kind": "task-cwd", "path": item["cwd"], "authority": False})
        _append(
            group["authority_refs"],
            {
                "source": "task-ledger",
                "task_id": item["task_id"],
                "attempt": item["attempt"],
                "state": item["state"],
                "host": item["host"],
                "unit": item["unit"],
                "cwd": item["cwd"],
                "lease_owner_id": item["lease_owner_id"],
                "resource_keys": item["resource_keys"],
                "recommended_next_action": item["recommended_next_action"],
            },
        )
        group["latest_activity_unix"] = item["updated_at_unix"]
        group["source_states"].append(f"task:{item['state']}")
        if item["state"] in ACTIVE_TASK_STATES:
            _set_projection_state(group, "active")
        elif item["state"] == "interrupted":
            _resumable(group, "task-interrupted")
        elif item["state"] == "outcome_unknown":
            _blocking(group, "task-outcome_unknown")
        elif item["state"] in TERMINAL_TASK_STATES:
            _set_projection_state(group, "terminal_archived")
        elif item["action_required"]:
            _blocking(group, item["action_reason"] or f"task-{item['state']}")
        else:
            _unknown(group, "unknown-task-state")
    return tasks, task_paths


def _attention_records(payload: dict[str, Any] | None) -> list[dict[str, Any]]:
    rows = _records(payload, "records", MAX_TASKS, "attention")
    normalized: list[dict[str, Any]] = []
    for raw in rows:
        classification = _text(raw.get("classification"), "attention.classification")
        normalized.append(
            {
                "task_id": _identifier(raw.get("task_id"), "attention.task_id"),
                "attempt": _integer(raw.get("attempt", 1), "attention.attempt"),
                "state": _text(raw.get("state"), "attention.state"),
                "classification": classification,
                "decision": raw.get("decision") if isinstance(raw.get("decision"), str) else None,
                "authority": raw.get("authority") if isinstance(raw.get("authority"), str) else None,
                "evidence_ref": raw.get("evidence_ref") if isinstance(raw.get("evidence_ref"), str) else None,
                "outcome_receipt_sha256": raw.get("outcome_receipt_sha256") if isinstance(raw.get("outcome_receipt_sha256"), str) else None,
                "evidence_error": raw.get("evidence_error") if isinstance(raw.get("evidence_error"), str) else None,
            }
        )
    return normalized


def _apply_attention(
    groups: dict[str, dict[str, Any]],
    tasks: dict[str, dict[str, Any]],
    attention_rows: list[dict[str, Any]],
) -> None:
    for item in attention_rows:
        task_id = item["task_id"]
        group = _ensure(groups, f"task:{task_id}", "task", task_id)
        group["binding_status"] = "authority-bound"
        _append(group["explicit_bindings"], {"kind": "task", "id": task_id})
        _append(
            group["authority_refs"],
            {
                "source": "task-attention-decision-evidence",
                "task_id": task_id,
                "attempt": item["attempt"],
                "state": item["state"],
                "classification": item["classification"],
                "decision": item["decision"],
                "authority": item["authority"],
                "evidence_ref": item["evidence_ref"],
                "outcome_receipt_sha256": item["outcome_receipt_sha256"],
                "evidence_error": item["evidence_error"],
            },
        )
        group["source_states"].append(f"attention:{item['classification']}")
        classification = item["classification"]
        if classification in ATTENTION_BLOCKING_CLASSIFICATIONS:
            _blocking(group, f"attention-{classification}")
        elif classification == "actionable":
            group["action_required"] = True
            reason = "attention-actionable"
            if reason not in group["action_reasons"]:
                group["action_reasons"].append(reason)
            state = item["state"]
            if state in ACTIVE_TASK_STATES:
                _set_projection_state(group, "active")
            elif state == "interrupted":
                _resumable(group, "task-interrupted")
            elif state == "outcome_unknown":
                _blocking(group, "task-outcome_unknown")
            elif state in TERMINAL_TASK_STATES:
                _hygiene(group, reason)
            else:
                _unknown(group, f"unknown-attention-state:{state}")
        elif classification in ATTENTION_RESUMABLE_CLASSIFICATIONS:
            _resumable(group, f"attention-{classification}")
        elif classification in ATTENTION_ARCHIVED_CLASSIFICATIONS:
            _set_projection_state(group, "terminal_archived")
        else:
            _unknown(group, f"unknown-attention-classification:{classification}")
        task = tasks.get(task_id)
        if task is not None:
            group["latest_activity_unix"] = max(group["latest_activity_unix"], task["updated_at_unix"])


def _add_leases(
    groups: dict[str, dict[str, Any]],
    lease_rows: list[dict[str, Any]],
    known_task_ids: set[str],
) -> None:
    for raw in lease_rows:
        item = _lease(raw)
        work_id, kind, binding_id = _owner_binding(item["owner_id"], known_task_ids)
        group = _ensure(groups, work_id, kind, binding_id)
        summary = group["lease_summary"]
        summary["count"] += 1
        resource_class = item["resource_class"]
        summary["resource_classes"][resource_class] = summary["resource_classes"].get(resource_class, 0) + 1
        before = len(group["lease_refs"])
        _append(group["lease_refs"], item)
        if len(group["lease_refs"]) == before:
            summary["sample_truncated"] = True
        _append(group["explicit_bindings"], item["resource_binding"])
        group["latest_activity_unix"] = max(group["latest_activity_unix"], item["updated_at_unix"])
        group["source_states"].append("lease:active")
        if group["binding_status"] == "unbound":
            group["binding_status"] = "lease-bound"
        _set_projection_state(group, "active")


def _add_workers(
    groups: dict[str, dict[str, Any]],
    browser_rows: list[dict[str, Any]],
    gui_rows: list[dict[str, Any]],
) -> None:
    rows = [(item, "browser") for item in browser_rows]
    rows.extend((item, "gui") for item in gui_rows)
    for raw, kind in rows:
        item = _worker(raw, kind)
        group = _ensure(groups, f"worker:{item['worker_id']}", "worker", item["worker_id"])
        group["binding_status"] = "authority-bound"
        _append(group["explicit_bindings"], {"kind": "worker", "id": item["worker_id"]})
        _append(group["worker_refs"], item)
        _append(
            group["authority_refs"],
            {"source": "worker-registry", "worker_id": item["worker_id"], "kind": kind, "state": item["state"], "fresh": item["fresh"]},
        )
        group["latest_activity_unix"] = max(group["latest_activity_unix"], item["updated_at_unix"])
        group["source_states"].append(f"worker:{item['state']}")
        if item["action_required"]:
            _blocking(group, item["reason"] or "worker-attention")
        elif item["state"] in ACTIVE_WORKER_STATES:
            _set_projection_state(group, "active")
        elif item["state"] == "interrupted":
            _resumable(group, "worker-interrupted")
        else:
            _set_projection_state(group, "terminal_archived")


def _resource_identifies_checkout(resource_key: str, item: dict[str, Any]) -> bool:
    binding = _resource_binding(resource_key)
    kind = binding["kind"]
    if kind == "path":
        path = binding["id"]
        if item["is_main"]:
            # Main child-path leases coordinate work without owning the checkout.
            return path.rstrip("/") == item["path"].rstrip("/")
        return _path_in_checkout(path, item["path"])
    if kind == "branch":
        return (
            binding.get("repository", "").rstrip("/") == item["repository"].rstrip("/")
            and bool(item["branch"])
            and binding["id"] == item["branch"]
        )
    return False


def _resource_relates_to_checkout(resource_key: str, item: dict[str, Any]) -> bool:
    binding = _resource_binding(resource_key)
    kind = binding["kind"]
    if _resource_identifies_checkout(resource_key, item):
        return True
    if kind == "repository":
        return binding["id"].rstrip("/") == item["repository"].rstrip("/")
    if kind == "component":
        return binding["id"].startswith(item["repository"].rstrip("/") + ":")
    if kind == "operation":
        return binding.get("repository", "").rstrip("/") == item["repository"].rstrip("/")
    return False


def _checkout_candidates(
    item: dict[str, Any],
    tasks: dict[str, dict[str, Any]],
    task_paths: dict[str, str],
) -> tuple[list[tuple[int, str, str, str]], list[dict[str, Any]]]:
    exact: dict[str, tuple[int, str, str, str]] = {}
    heuristic: list[dict[str, Any]] = []
    known_task_ids = set(tasks)

    # Only a consistent lifecycle binding may establish exact checkout ownership.
    # A drifted binding remains non-authoritative evidence. Terminal, clean and
    # coordination-free drift may be projected as hygiene, but it never assigns
    # the checkout to the binding's claimed owner.
    if (
        item["binding_present"]
        and item["binding_consistent"]
        and item["binding_owner_id"]
    ):
        owner_id = _identifier(item["binding_owner_id"], "checkout.binding_owner_id")
        work_id, kind, binding_id = _owner_binding(owner_id, known_task_ids)
        exact[work_id] = (0, work_id, kind, binding_id)
    elif not item["binding_present"] and item["retention_owner_id"]:
        owner_id = _identifier(item["retention_owner_id"], "checkout.retention_owner_id")
        work_id, kind, binding_id = _owner_binding(owner_id, known_task_ids)
        exact[work_id] = (1, work_id, kind, binding_id)
    else:
        # Only path/branch resources identify one concrete checkout. Repo-wide
        # resources relate to the repository but cannot establish checkout ownership.
        for lease in item["resource_leases"]:
            if not _resource_identifies_checkout(lease["resource_key"], item):
                heuristic.append(
                    {
                        "kind": "checkout-resource-overlap",
                        "owner_id": lease["owner_id"],
                        "resource_key": lease["resource_key"],
                        "authority": False,
                    }
                )
                continue
            owner_id = _identifier(lease["owner_id"], "checkout.lease_owner_id")
            work_id, kind, binding_id = _owner_binding(owner_id, known_task_ids)
            exact.setdefault(work_id, (2, work_id, kind, binding_id))

        for task_id, task_item in tasks.items():
            identifying = [
                key for key in task_item["resource_keys"]
                if _resource_identifies_checkout(key, item)
            ]
            if identifying:
                exact.setdefault(f"task:{task_id}", (2, f"task:{task_id}", "task", task_id))
            else:
                related = [
                    key for key in task_item["resource_keys"]
                    if _resource_relates_to_checkout(key, item)
                ]
                for resource_key in related[:MAX_EVIDENCE]:
                    heuristic.append(
                        {
                            "kind": "task-resource-repository-overlap",
                            "candidate_work_id": f"task:{task_id}",
                            "task_id": task_id,
                            "resource_key": resource_key,
                            "authority": False,
                        }
                    )

    for task_id, cwd in task_paths.items():
        if cwd and _path_in_checkout(cwd, item["path"]):
            heuristic.append(
                {
                    "kind": "task-cwd-overlap",
                    "candidate_work_id": f"task:{task_id}",
                    "task_id": task_id,
                    "path": cwd,
                    "authority": False,
                }
            )

    for task_id in item["heuristic_task_ids"]:
        if task_id in tasks:
            heuristic.append(
                {
                    "kind": "checkout-inventory-task-proximity",
                    "candidate_work_id": f"task:{task_id}",
                    "task_id": task_id,
                    "authority": False,
                }
            )

    deduped_heuristic = {_digest(ref): ref for ref in heuristic}
    return sorted(exact.values()), [deduped_heuristic[key] for key in sorted(deduped_heuristic)]


def _add_checkouts(
    groups: dict[str, dict[str, Any]],
    checkouts: list[dict[str, Any]],
    tasks: dict[str, dict[str, Any]],
    task_paths: dict[str, str],
    *,
    view: str,
) -> None:
    for item in checkouts:
        exact, heuristic = _checkout_candidates(item, tasks, task_paths)
        current_surface = bool(
            exact
            or item["dirty"]
            or item["cleanup_candidate"]
            or item["coordination_blocking"]
            or item["processes"]
            or item["binding_present"]
        )
        if view == "current" and not current_surface:
            continue

        if len(exact) == 1:
            _, work_id, kind, binding_id = exact[0]
            group = _ensure(groups, work_id, kind, binding_id)
            if group["binding_status"] == "unbound":
                group["binding_status"] = "checkout-bound"
        elif len(exact) > 1:
            work_id = f"checkout:{item['checkout_key']}"
            group = _ensure(groups, work_id, "ambiguous-checkout", item["checkout_key"])
            group["binding_status"] = "ambiguous"
            group["related_work_ids"].extend(candidate[1] for candidate in exact)
            _unknown(group, "ambiguous-exact-checkout-bindings")
        else:
            work_id = f"checkout:{item['checkout_key']}"
            group = _ensure(groups, work_id, "checkout", item["checkout_key"])
            if group["binding_status"] == "unbound":
                group["binding_status"] = "checkout-bound"

        _append(group["explicit_bindings"], {"kind": "path", "id": item["path"]})
        if item["branch"]:
            _append(group["explicit_bindings"], {"kind": "branch", "id": item["branch"], "repository": item["repository"]})
        for ref in heuristic:
            _append(group["heuristic_refs"], ref)
            candidate = ref.get("candidate_work_id")
            if isinstance(candidate, str) and candidate != group["work_id"]:
                group["related_work_ids"].append(candidate)

        if item["binding_owner_id"]:
            binding_ref = {
                "source": "checkout-lifecycle-binding",
                "checkout_key": item["checkout_key"],
                "owner_id": item["binding_owner_id"],
                "binding_source": item["binding_source"],
                "phase": item["binding_phase"],
                "consistent": item["binding_consistent"],
                "drift_reasons": item["binding_drift_reasons"],
            }
            if item["binding_consistent"]:
                _append(group["authority_refs"], binding_ref)
            else:
                _append(
                    group["heuristic_refs"],
                    {
                        **binding_ref,
                        "kind": "checkout-lifecycle-binding-drift",
                        "authority": False,
                    },
                )
        _append(group["checkout_refs"], item)
        for process in item["processes"]:
            _append(
                group["physical_refs"]["processes"],
                {"source": "checkout-inventory", "pid": process["pid"], "command": process["command"], "checkout_path": item["path"]},
            )
        group["source_states"].append(f"checkout:{item['lifecycle_state'] or 'unknown'}")
        if item["binding_present"]:
            group["source_states"].append(
                f"checkout-binding:{item['binding_phase'] or 'unknown'}"
            )

        if item["binding_present"] and not item["binding_consistent"]:
            if _historical_binding_drift_is_hygiene(item):
                _hygiene(group, "managed-lifecycle-drift")
            else:
                _blocking(group, "managed-lifecycle-drift")
            for reason in item["binding_drift_reasons"]:
                if reason not in group["action_reasons"]:
                    group["action_reasons"].append(reason)
        if item["dirty"]:
            identifying_live_lease = any(
                _resource_identifies_checkout(lease["resource_key"], item)
                for lease in item["resource_leases"]
            )
            resource_overlap = _dirty_has_resource_overlap(item)
            sole_active_leased_owner = (
                not item["is_main"]
                and len(exact) == 1
                and group["projection_state"] == "active"
                and identifying_live_lease
            )
            if item["is_main"]:
                _blocking(group, "dirty-main-checkout")
            elif sole_active_leased_owner:
                # Exact live path/branch lease keeps dirty work operative, not blocking.
                pass
            elif resource_overlap:
                # Dirty is coordination-blocking only with real resource overlap.
                _blocking(group, "dirty-checkout-resource-overlap")
            else:
                # Dirty remains visible as hygiene; it never authorizes cleanup.
                _hygiene(group, "dirty-checkout-visible")
        elif item["cleanup_candidate"]:
            if item["coordination_blocking"] or item["processes"]:
                _blocking(group, "cleanup-candidate-coordination-blocked")
            elif item["retention_active"]:
                _hygiene(group, "cleanup-candidate-retention-active")
            else:
                _hygiene(group, "cleanup-candidate-ready")
        elif (
            item["binding_present"]
            and item["binding_consistent"]
            and item["binding_phase"] == "externally_terminal_missing"
        ):
            if item["coordination_blocking"] or item["processes"]:
                _blocking(group, "external-terminal-checkout-with-live-coordination")
            else:
                _set_projection_state(group, "terminal_archived")
        elif (
            item["binding_present"]
            and item["binding_consistent"]
            and item["binding_phase"] in {"completed_retained", "archived"}
        ):
            if item["coordination_blocking"] or item["processes"]:
                _blocking(group, "closed-checkout-with-live-coordination")
            else:
                _set_projection_state(group, "terminal_archived")
                if "closed-not-cleaned" not in group["action_reasons"]:
                    group["action_reasons"].append("closed-not-cleaned")
        elif item["binding_phase"] == "active" and item["binding_consistent"]:
            # Active lifecycle bindings keep identity authority. Finalization may
            # demote only the attention projection when expiry is proven and no
            # independent live operational evidence exists.
            _set_projection_state(group, "active")
        elif item["coordination_blocking"]:
            _set_projection_state(group, "active")
        elif item["processes"] and not exact:
            group["binding_status"] = "physical-only"
            _hygiene(group, "physical-checkout-rescue-candidate")
        elif view == "history":
            _set_projection_state(group, "terminal_archived")


def _validated_authority_blocker(
    raw: dict[str, Any],
    *,
    state: str,
) -> dict[str, Any] | None:
    blocker = raw.get("authority_blocker")
    evidence = raw.get("evidence")
    source = evidence.get("source") if isinstance(evidence, dict) else None
    source_kind = source.get("kind") if isinstance(source, dict) else None
    evidence_source_id = source.get("id") if isinstance(source, dict) else None
    blocker_required = source_kind in {"automation", "work_lane"}
    if blocker is None:
        if blocker_required:
            raise CurrentWorkProjectionError(
                "blocking automation/work_lane reconciliation is missing authority_blocker"
            )
        return None
    if not isinstance(blocker, dict):
        raise CurrentWorkProjectionError(
            "checkout binding reconciliation authority_blocker must be an object"
        )
    schema_version = _integer(
        blocker.get("schema_version"),
        "checkout_binding_reconciliation.authority_blocker.schema_version",
    )
    if schema_version != 1:
        raise CurrentWorkProjectionError(
            "checkout binding reconciliation authority_blocker schema_version is unsupported"
        )
    blocker_source_kind = _text(
        blocker.get("source_kind"),
        "checkout_binding_reconciliation.authority_blocker.source_kind",
    )
    if blocker_source_kind not in {"automation", "work_lane"}:
        raise CurrentWorkProjectionError(
            "checkout binding reconciliation authority_blocker source_kind is unsupported"
        )
    if source_kind is not None and blocker_source_kind != source_kind:
        raise CurrentWorkProjectionError(
            "checkout binding reconciliation authority_blocker source_kind does not match evidence"
        )
    source_id = _text(
        blocker.get("source_id"),
        "checkout_binding_reconciliation.authority_blocker.source_id",
    )
    if evidence_source_id is not None and source_id != evidence_source_id:
        raise CurrentWorkProjectionError(
            "checkout binding reconciliation authority_blocker source_id does not match evidence"
        )
    blocker_state = _text(
        blocker.get("state"),
        "checkout_binding_reconciliation.authority_blocker.state",
    )
    if blocker_state != state:
        raise CurrentWorkProjectionError(
            "checkout binding reconciliation authority_blocker state does not match reconciliation"
        )
    blocker_code = _text(
        blocker.get("blocker_code"),
        "checkout_binding_reconciliation.authority_blocker.blocker_code",
    )
    authority = _text(
        blocker.get("authority"),
        "checkout_binding_reconciliation.authority_blocker.authority",
    )
    permitted = blocker.get("permitted_repair_paths")
    if (
        not isinstance(permitted, list)
        or not permitted
        or len(permitted) > MAX_EVIDENCE
        or not all(isinstance(item, str) and item.strip() for item in permitted)
    ):
        raise CurrentWorkProjectionError(
            "checkout binding reconciliation authority_blocker permitted_repair_paths are invalid"
        )
    safe_repair_condition = _text(
        blocker.get("safe_repair_condition"),
        "checkout_binding_reconciliation.authority_blocker.safe_repair_condition",
    )
    does_not_establish = blocker.get("does_not_establish")
    if (
        not isinstance(does_not_establish, list)
        or not does_not_establish
        or len(does_not_establish) > MAX_EVIDENCE
        or not all(isinstance(item, str) and item.strip() for item in does_not_establish)
    ):
        raise CurrentWorkProjectionError(
            "checkout binding reconciliation authority_blocker does_not_establish is invalid"
        )
    return {
        "schema_version": schema_version,
        "source_kind": blocker_source_kind,
        "source_id": source_id,
        "state": blocker_state,
        "blocker_code": blocker_code,
        "authority": authority,
        "permitted_repair_paths": [item.strip() for item in permitted],
        "safe_repair_condition": safe_repair_condition,
        "does_not_establish": [item.strip() for item in does_not_establish],
    }


def _add_binding_reconciliation(
    groups: dict[str, dict[str, Any]],
    rows: list[dict[str, Any]],
) -> None:
    """Attach only blocking reconciliation evidence without duplicating present checkouts."""
    supported_states = {
        "bound_present",
        "archived_cleaned",
        "externally_terminal_missing",
        "orphaned_binding",
        "repository_unobservable",
        "binding_identity_drift",
    }
    for raw in rows:
        checkout_key = _identifier(
            raw.get("checkout_key"),
            "checkout_binding_reconciliation.checkout_key",
        )
        state = _text(
            raw.get("state"),
            "checkout_binding_reconciliation.state",
        )
        if state not in supported_states:
            raise CurrentWorkProjectionError(
                f"unsupported checkout binding reconciliation state: {state}"
            )
        blocking = _boolean(
            raw.get("blocking"),
            "checkout_binding_reconciliation.blocking",
        )
        reasons_raw = raw.get("reasons", [])
        if (
            not isinstance(reasons_raw, list)
            or len(reasons_raw) > MAX_EVIDENCE
            or not all(isinstance(reason, str) and reason for reason in reasons_raw)
        ):
            raise CurrentWorkProjectionError(
                "checkout binding reconciliation reasons are invalid"
            )
        if state in {"bound_present", "archived_cleaned", "externally_terminal_missing"}:
            if blocking or reasons_raw:
                raise CurrentWorkProjectionError(
                    f"{state} reconciliation must be non-blocking and drift-free"
                )
            continue
        if not blocking:
            raise CurrentWorkProjectionError(
                "non-present reconciliation states must be blocking"
            )
        authority_blocker = _validated_authority_blocker(raw, state=state)
        work_id = f"checkout:{checkout_key}"
        group = groups.get(work_id)
        historical_only = group is None and raw.get("worktree_identity") is None
        if group is None:
            work_id = f"checkout-binding:{checkout_key}"
            group = _ensure(groups, work_id, "checkout-binding", checkout_key)
        _append(
            group["explicit_bindings"],
            {"kind": "checkout-key", "id": checkout_key},
        )
        _append(
            group["heuristic_refs"],
            {
                "source": "checkout-binding-reconciliation",
                "checkout_key": checkout_key,
                "state": state,
                "reasons": sorted(set(reasons_raw)),
                "binding_identity": raw.get("binding_identity"),
                "worktree_identity": raw.get("worktree_identity"),
                "evidence": raw.get("evidence"),
                **(
                    {"authority_blocker": authority_blocker}
                    if authority_blocker is not None
                    else {}
                ),
                "recommended_next_step": raw.get("recommended_next_step"),
                "authority": False,
            },
        )
        group["source_states"].append(
            f"checkout-binding-reconciliation:{state}"
        )
        terminal_drift_hygiene = bool(
            state == "binding_identity_drift"
            and group.get("checkout_refs")
            and all(
                _historical_binding_drift_is_hygiene(item)
                for item in group["checkout_refs"]
            )
        )
        if historical_only or terminal_drift_hygiene:
            _hygiene(group, f"checkout-binding-{state}")
        else:
            _blocking(group, f"checkout-binding-{state}")
        for reason in sorted(set(reasons_raw)):
            if len(group["action_reasons"]) >= MAX_EVIDENCE:
                break
            if reason not in group["action_reasons"]:
                group["action_reasons"].append(reason)


def _add_physical_surfaces(
    groups: dict[str, dict[str, Any]],
    tmux: dict[str, Any],
    processes: dict[str, Any],
) -> tuple[list[dict[str, Any]], int, list[dict[str, Any]], int]:
    unbound_tmux: list[dict[str, Any]] = []
    unbound_tmux_total = 0
    for session in tmux["sessions"]:
        name = session["session_name"]
        authoritative_work_id = f"workspace:{name}"
        if authoritative_work_id in groups:
            group = groups[authoritative_work_id]
            _append(group["physical_refs"]["tmux_sessions"], {"source": "tmux", **session})
            group["latest_activity_unix"] = max(group["latest_activity_unix"], session["activity_unix"])
        elif name.startswith("gaw-"):
            group = _ensure(groups, f"physical-tmux:{name}", "physical-session", name)
            group["binding_status"] = "physical-only"
            _append(group["physical_refs"]["tmux_sessions"], {"source": "tmux", **session})
            _append(
                group["heuristic_refs"],
                {
                    "kind": "tmux-session-name-workspace-candidate",
                    "candidate_work_id": authoritative_work_id,
                    "session_name": name,
                    "authority": False,
                },
            )
            group["related_work_ids"].append(authoritative_work_id)
            group["latest_activity_unix"] = max(group["latest_activity_unix"], session["activity_unix"])
            _hygiene(group, "physical-workspace-rescue-candidate")
        else:
            unbound_tmux_total += 1
            if len(unbound_tmux) < MAX_UNBOUND_SAMPLE:
                unbound_tmux.append(session)
            # Bounded hygiene/rescue projection without elevating heuristics to authority.
            rescue_id = f"physical-tmux-rescue:{name}"
            group = _ensure(groups, rescue_id, "physical-session-rescue", name)
            group["binding_status"] = "physical-only"
            _append(group["physical_refs"]["tmux_sessions"], {"source": "tmux", **session})
            _append(
                group["heuristic_refs"],
                {
                    "kind": "unbound-tmux-rescue-candidate",
                    "session_name": name,
                    "authority": False,
                },
            )
            group["latest_activity_unix"] = max(
                group["latest_activity_unix"], session["activity_unix"]
            )
            _hygiene(group, "unbound-tmux-rescue-candidate")

    unbound_processes: list[dict[str, Any]] = []
    unbound_process_total = 0
    for process in processes["processes"]:
        workspace_id = process["workspace_id"]
        if workspace_id:
            authoritative_work_id = f"workspace:{workspace_id}"
            if authoritative_work_id in groups:
                group = groups[authoritative_work_id]
            else:
                group = _ensure(groups, f"physical-workspace:{workspace_id}", "physical-workspace", workspace_id)
                group["binding_status"] = "physical-only"
                _append(
                    group["heuristic_refs"],
                    {
                        "kind": "process-argv-workspace-candidate",
                        "candidate_work_id": authoritative_work_id,
                        "workspace_id": workspace_id,
                        "authority": False,
                    },
                )
                group["related_work_ids"].append(authoritative_work_id)
                _hygiene(group, "physical-workspace-rescue-candidate")
            _append(group["physical_refs"]["processes"], {"source": "process-list", **process})
        elif process["command_class"] == "coding-agent":
            lifecycle_state = str(process.get("lifecycle_state") or "unbound")
            if lifecycle_state == "infrastructure":
                continue
            pid = int(process.get("pid") or 0)
            identity = process.get("process_identity_sha256")
            binding_id = str(identity) if isinstance(identity, str) else str(pid)
            if lifecycle_state == "protected":
                protected_id = (
                    f"physical-process-protected:{identity[:24]}"
                    if isinstance(identity, str)
                    else f"physical-process-protected:{pid}"
                )
                group = _ensure(
                    groups,
                    protected_id,
                    "physical-process-protected",
                    binding_id,
                )
                group["binding_status"] = "physical-only"
                _append(
                    group["physical_refs"]["processes"],
                    {"source": "process-list", **process},
                )
                _append(
                    group["heuristic_refs"],
                    {
                        "kind": "protected-coding-agent-process",
                        "process_identity_sha256": identity,
                        "protection_reason": process.get("protection_reason"),
                        "authority": False,
                    },
                )
                _set_projection_state(group, "active")
                continue
            unbound_process_total += 1
            if len(unbound_processes) < MAX_UNBOUND_SAMPLE:
                unbound_processes.append(process)
            rescue_id = (
                f"physical-process-rescue:{identity[:24]}"
                if isinstance(identity, str)
                else f"physical-process-rescue:{pid}"
            )
            group = _ensure(
                groups,
                rescue_id,
                "physical-process-rescue",
                binding_id,
            )
            group["binding_status"] = "physical-only"
            _append(
                group["physical_refs"]["processes"],
                {"source": "process-list", **process},
            )
            _append(
                group["heuristic_refs"],
                {
                    "kind": "unbound-process-rescue-candidate",
                    "pid": pid,
                    "process_identity_sha256": identity,
                    "identity_status": process.get("identity_status"),
                    "command_class": process.get("command_class"),
                    "authority": False,
                },
            )
            _hygiene(group, "unbound-process-rescue-candidate")
    return unbound_tmux, unbound_tmux_total, unbound_processes, unbound_process_total


def _finalize_groups(
    groups: dict[str, dict[str, Any]],
    tasks: dict[str, dict[str, Any]],
    *,
    view: str,
    source_truncation: dict[str, bool],
    source_errors: list[dict[str, Any]],
    task_checkout_presence: dict[str, list[str]],
    task_checkout_presence_complete: bool,
    attention_current_work_filter_applied: bool,
) -> list[dict[str, Any]]:
    projected: list[dict[str, Any]] = []
    source_error_sources = {
        str(item.get("source", "unknown")) for item in source_errors
    }
    for group in groups.values():
        task_id = (
            group["binding"]["id"]
            if group["binding"]["kind"] == "task"
            else None
        )
        task_item = tasks.get(task_id) if task_id is not None else None
        task_checkout_keys = (
            task_checkout_presence.get(task_id, [])
            if task_id is not None
            else []
        )
        has_live_surface = bool(
            group["lease_summary"]["count"]
            or group["checkout_refs"]
            or group["worker_refs"]
            or group["physical_refs"]["tmux_sessions"]
            or group["physical_refs"]["processes"]
        )
        if task_item and task_item["state"] in TERMINAL_TASK_STATES and has_live_surface:
            _blocking(group, "terminal-task-with-live-surfaces")
        if (
            group["binding"]["kind"] == "task"
            and group["lease_summary"]["count"]
            and task_item is None
        ):
            _blocking(group, "task-lifecycle-unresolved-for-live-lease")
        if task_item is None and task_checkout_keys:
            for checkout_key in task_checkout_keys:
                _append(
                    group["authority_refs"],
                    {
                        "source": "checkout-lifecycle-presence",
                        "task_id": task_id,
                        "checkout_key": checkout_key,
                        "authority": True,
                    },
                )
            _blocking(group, "task-lifecycle-unresolved-for-live-checkout")
        archived_attention = bool(
            {"attention:decision_closed", "attention:decision_superseded"}
            & set(group["source_states"])
        )
        if archived_attention and has_live_surface:
            _blocking(group, "archived-attention-with-live-surfaces")

        active_lifecycle_checkouts = [
            item
            for item in group["checkout_refs"]
            if item["binding_present"]
            and item["binding_consistent"]
            and item["binding_phase"] == "active"
        ]
        expired_coordination_free_active_only = bool(active_lifecycle_checkouts) and all(
            item["retention_expiration_proven"]
            and not item["retention_active"]
            and not item["dirty"]
            and not item["coordination_blocking"]
            and not item["resource_leases"]
            and not item["processes"]
            for item in active_lifecycle_checkouts
        )
        live_worker_authority = any(
            item["state"] in ACTIVE_WORKER_STATES
            for item in group["worker_refs"]
        )
        resumable_worker_authority = any(
            item["state"] == "interrupted"
            for item in group["worker_refs"]
        )
        independent_live_authority = bool(
            (task_item and task_item["state"] in ACTIVE_TASK_STATES)
            or group["lease_summary"]["count"]
            or live_worker_authority
            or group["physical_refs"]["tmux_sessions"]
            or group["physical_refs"]["processes"]
            or any(
                ref.get("source") not in {"checkout-lifecycle-binding", "worker-registry"}
                for ref in group["authority_refs"]
            )
        )
        negative_authority_sources = {
            "checkouts",
            "resources",
            "tmux",
            "processes",
            "checkout_binding_reconciliation",
        }
        if group["binding"]["kind"] == "task":
            negative_authority_sources.update({"tasks", "attention"})
        elif group["binding"]["kind"] == "worker":
            negative_authority_sources.update({"browser_workers", "gui_workers"})
        live_authority_absence_proven = (
            not source_truncation.get("source_errors", False)
            and not any(
                source_truncation.get(source, False)
                for source in negative_authority_sources
            )
            and not (negative_authority_sources & source_error_sources)
        )
        if (
            group["projection_state"] == "active"
            and expired_coordination_free_active_only
            and not independent_live_authority
            and live_authority_absence_proven
        ):
            if resumable_worker_authority:
                group["projection_state"] = "resumable"
                group["work_class"] = "operational"
            else:
                group["projection_state"] = "hygiene"
                group["work_class"] = "hygiene"
                group["action_required"] = True
                if "managed-active-retention-expired" not in group["action_reasons"]:
                    group["action_reasons"].append("managed-active-retention-expired")

        current_binding_absence_sources = {
            "tasks",
            "resources",
            "checkout_binding_reconciliation",
        }
        current_binding_absence_proven = (
            task_checkout_presence_complete
            and not task_checkout_keys
            and not source_truncation.get("source_errors", False)
            and not source_truncation.get("tasks", False)
            and not source_truncation.get("resources", False)
            and not (current_binding_absence_sources & source_error_sources)
        )
        attention_page_safe_to_suppress = bool(
            not attention_current_work_filter_applied
            and not source_truncation.get("attention", False)
        )
        attention_only_hygiene = (
            group["binding"]["kind"] == "task"
            and task_item is None
            and group["projection_state"] == "hygiene"
            and "attention-actionable" in group["action_reasons"]
            and bool(group["authority_refs"])
            and all(
                ref.get("source") == "task-attention-decision-evidence"
                for ref in group["authority_refs"]
            )
            and not group["heuristic_refs"]
        )
        if (
            view == "current"
            and attention_only_hygiene
            and not has_live_surface
            and current_binding_absence_proven
            and attention_page_safe_to_suppress
        ):
            continue

        if view == "current" and group["projection_state"] == "terminal_archived" and not has_live_surface and not group["action_required"]:
            continue

        if group["binding_status"] != "ambiguous":
            if group["authority_refs"]:
                group["binding_status"] = "authority-bound"
            elif group["lease_summary"]["count"]:
                group["binding_status"] = "lease-bound"
            elif group["checkout_refs"] and group["binding_status"] != "physical-only":
                group["binding_status"] = "checkout-bound"
            elif group["physical_refs"]["tmux_sessions"] or group["physical_refs"]["processes"]:
                group["binding_status"] = "physical-only"

        group["action_reasons"] = sorted(set(group["action_reasons"]))
        group["source_states"] = sorted(set(group["source_states"]))
        group["related_work_ids"] = sorted(set(group["related_work_ids"]))
        group["authority_refs"].sort(key=_digest)
        group["heuristic_refs"] = [
            {_k: _v for _k, _v in item.items()}
            for _digest_key, item in sorted({_digest(item): item for item in group["heuristic_refs"]}.items())
        ]
        group["explicit_bindings"] = [
            item for _digest_key, item in sorted({_digest(item): item for item in group["explicit_bindings"]}.items())
        ]
        group["lease_refs"].sort(key=lambda item: item["resource_key"])
        group["lease_summary"]["resource_classes"] = dict(sorted(group["lease_summary"]["resource_classes"].items()))
        group["lease_summary"]["sample_truncated"] = bool(
            group["lease_summary"]["sample_truncated"]
            or group["lease_summary"]["count"] > len(group["lease_refs"])
        )
        group["checkout_refs"].sort(key=lambda item: item["path"])
        group["worker_refs"].sort(key=lambda item: item["worker_id"])
        group["physical_refs"]["tmux_sessions"].sort(key=lambda item: item["session_name"])
        group["physical_refs"]["processes"].sort(key=lambda item: (item.get("pid", 0), item.get("command", "")))
        group["surface_counts"] = {
            "authority_refs": len(group["authority_refs"]),
            "leases": group["lease_summary"]["count"],
            "checkouts": len(group["checkout_refs"]),
            "workers": len(group["worker_refs"]),
            "tmux_sessions": len(group["physical_refs"]["tmux_sessions"]),
            "processes": len(group["physical_refs"]["processes"]),
            "heuristic_refs": len(group["heuristic_refs"]),
        }
        drill_down: list[dict[str, Any]] = []
        if group["binding"]["kind"] == "task":
            drill_down.append({"surface": "grabowski_task_list", "task_id": group["binding"]["id"]})
        if group["lease_summary"]["count"]:
            owner_id = group["binding"]["id"] if group["binding"]["kind"] in {"lease-owner", "operation-owner", "agent-workspace"} else None
            drill_down.append({"surface": "grabowski_resource_list", "owner_id": owner_id})
        for repository in sorted({item["repository"] for item in group["checkout_refs"]}):
            drill_down.append({"surface": "grabowski_checkout_inventory", "repository": repository})
        if any(
            item.get("source") == "checkout-binding-reconciliation"
            for item in group["heuristic_refs"]
        ):
            drill_down.append(
                {
                    "surface": "grabowski_checkout_binding_reconciliation",
                    "checkout_key": group["binding"]["id"],
                }
            )
        if group["worker_refs"]:
            drill_down.append({"surface": "worker-status", "worker_ids": [item["worker_id"] for item in group["worker_refs"]]})
        group["drill_down_refs"] = drill_down
        projected.append(group)
    projected.sort(key=_sort_key)
    return projected


def _annotate_groups(
    groups: list[dict[str, Any]],
    *,
    generated_at_unix: int,
    source_truncation: dict[str, bool],
    source_errors: list[dict[str, Any]],
) -> None:
    global_error_sources = {str(item.get("source", "unknown")) for item in source_errors}
    for group in groups:
        authoritative_sources = {
            str(item.get("source"))
            for item in group["authority_refs"]
            if item.get("source")
        }
        relevant_sources: set[str] = set()
        if group["binding"]["kind"] == "task" or any(
            item.get("source") in {"task-ledger", "task-attention-decision-evidence"}
            for item in group["authority_refs"]
        ):
            relevant_sources.update({"tasks", "attention"})
        if group["lease_summary"]["count"]:
            authoritative_sources.add("resource-lease-store")
            relevant_sources.add("resources")
        if group["checkout_refs"]:
            authoritative_sources.add("checkout-inventory")
            relevant_sources.add("checkouts")
        if any(
            item.get("source") == "checkout-binding-reconciliation"
            for item in group["heuristic_refs"]
        ):
            relevant_sources.add("checkout_binding_reconciliation")
        if group["worker_refs"]:
            authoritative_sources.add("worker-registry")
            worker_kinds = {str(item.get("kind", "")) for item in group["worker_refs"]}
            if "browser" in worker_kinds:
                relevant_sources.add("browser_workers")
            if "gui" in worker_kinds:
                relevant_sources.add("gui_workers")
        observed_sources: set[str] = set()
        if group["physical_refs"]["tmux_sessions"]:
            observed_sources.add("tmux")
            relevant_sources.add("tmux")
        if group["physical_refs"]["processes"]:
            observed_sources.add("process-list")
            relevant_sources.add("processes")

        partial_sources = sorted(
            source for source in relevant_sources if source_truncation.get(source, False)
        )
        error_sources = sorted(relevant_sources & global_error_sources)
        uncertainty_reasons: list[str] = []
        if group["binding_status"] in {"ambiguous", "physical-only", "unbound"}:
            uncertainty_reasons.append(f"binding:{group['binding_status']}")
        if group["heuristic_refs"]:
            uncertainty_reasons.append("heuristic-relations-present")
        if partial_sources:
            uncertainty_reasons.append("truncated-sources:" + ",".join(partial_sources))
        if error_sources:
            uncertainty_reasons.append("source-errors:" + ",".join(error_sources))
        high_uncertainty = group["binding_status"] in {"ambiguous", "physical-only", "unbound"}
        medium_uncertainty = bool(
            partial_sources
            or error_sources
            or (group["heuristic_refs"] and group["binding_status"] == "checkout-bound")
        )
        group["observation"] = {
            "observed_at_unix": generated_at_unix,
            "authoritative_sources": sorted(authoritative_sources),
            "observed_non_authoritative_sources": sorted(observed_sources),
            "relevant_sources": sorted(relevant_sources),
            "completeness": "partial" if partial_sources or error_sources else "complete",
            "uncertainty": {
                "level": "high" if high_uncertainty else "medium" if medium_uncertainty else "low",
                "reasons": uncertainty_reasons,
            },
        }


def derive_group_convergence_recommendation(group: dict[str, Any]) -> dict[str, Any]:
    """
    Evaluates evidence signals for a single projected work group and derives
    a read-only convergence stage and recommended next action.
    Operates strictly on evidence collected by current_work (tasks, attention, leases, checkouts, workers, physical).
    Does NOT grant mutation authority.
    """
    source_states = set(group.get("source_states", []))
    action_reasons = set(group.get("action_reasons", []))
    projection_state = group.get("projection_state", "unknown")
    checkout_refs = group.get("checkout_refs", [])
    external_terminal_checkout_refs = [
        c
        for c in checkout_refs
        if c.get("binding_present") is True
        and c.get("binding_consistent") is True
        and c.get("binding_phase") == "externally_terminal_missing"
    ]
    actionable_checkout_refs = [
        c for c in checkout_refs if c not in external_terminal_checkout_refs
    ]
    has_terminal_checkout_binding = any(
        c.get("binding_present") is True
        and c.get("binding_consistent") is True
        and c.get("binding_phase") in {"completed_retained", "archived"}
        for c in actionable_checkout_refs
    )
    has_live_surfaces = bool(
        group.get("lease_summary", {}).get("count", 0)
        or actionable_checkout_refs
        or group.get("worker_refs")
        or group.get("physical_refs", {}).get("tmux_sessions")
        or group.get("physical_refs", {}).get("processes")
    )

    has_terminal_evidence = bool(
        {
            "task:completed",
            "task:failed",
            "task:cancelled",
            "task:interrupted",
            "task:timed_out",
            "task:signalled",
            "attention:decision_closed",
            "attention:decision_superseded",
        }
        & source_states
        or has_terminal_checkout_binding
        or projection_state == "terminal_archived"
    )

    # A retained terminal surface is immediately finishable only when checkout
    # inventory explicitly classified it as cleanup-ready. Terminal lifecycle
    # state alone is descriptive evidence, not cleanup authority; in particular,
    # blocked cleanup candidates must never win finish pressure by prefix match.
    cleanup_ready = "cleanup-candidate-ready" in action_reasons
    if has_terminal_evidence and cleanup_ready:
        return {
            "convergence_stage": "closed-not-cleaned",
            "next_convergence_action": "reconcile terminal worktree hygiene and safe lifecycle reconciliation",
            "finishable_chain": True,
            "priority": 1,
        }

    retained_terminal_surface = has_terminal_evidence and (
        has_terminal_checkout_binding
        or "closed-not-cleaned" in action_reasons
        or (projection_state == "terminal_archived" and has_live_surfaces)
    )
    if retained_terminal_surface:
        return {
            "convergence_stage": "closed-not-cleaned",
            "next_convergence_action": (
                "verify authoritative cleanup eligibility before lifecycle action"
            ),
            "finishable_chain": False,
            "priority": 5,
        }

    if (
        projection_state == "hygiene"
        and "attention-actionable" in action_reasons
    ):
        return {
            "convergence_stage": "hygiene",
            "next_convergence_action": (
                "review actionable attention without blocking independent work"
            ),
            "finishable_chain": False,
            "priority": 5,
        }

    # Historical reconciliation without a current authority or physical surface is
    # hygiene.  It remains visible but must not displace operative work.
    if projection_state == "hygiene":
        return {
            "convergence_stage": "hygiene",
            "next_convergence_action": "process historical checkout-binding hygiene separately",
            "finishable_chain": False,
            "priority": 5,
        }

    # Fallbacks for active/blocking/resumable states
    if projection_state == "blocking":
        reason_str = ", ".join(sorted(action_reasons)[:2]) or "unresolved evidence"
        return {
            "convergence_stage": "blocking",
            "next_convergence_action": f"inspect blocking work group: {reason_str}",
            "finishable_chain": False,
            "priority": 2,
        }
    elif projection_state == "resumable":
        return {
            "convergence_stage": "resumable",
            "next_convergence_action": "inspect resumable work group and attention state",
            "finishable_chain": False,
            "priority": 3,
        }
    elif projection_state == "active":
        return {
            "convergence_stage": "active",
            "next_convergence_action": "monitor active work execution",
            "finishable_chain": False,
            "priority": 4,
        }
    elif projection_state == "terminal_archived" and not has_live_surfaces:
        return {
            "convergence_stage": "terminal_archived",
            "next_convergence_action": "none: work group terminal and cleaned",
            "finishable_chain": False,
            "priority": 6,
        }

    return {
        "convergence_stage": "unknown",
        "next_convergence_action": "inspect work group bindings and authority references",
        "finishable_chain": False,
        "priority": 7,
    }


def build_current_work_projection(
    *,
    tasks_payload: dict[str, Any] | None,
    attention_payload: dict[str, Any] | None,
    resources_payload: dict[str, Any] | None,
    checkout_payloads: list[dict[str, Any]] | None,
    repository_filters: list[str],
    tmux_payload: dict[str, Any] | None,
    process_payload: dict[str, Any] | None,
    browser_payload: dict[str, Any] | None,
    gui_payload: dict[str, Any] | None,
    source_errors: list[dict[str, Any]] | None = None,
    generated_at_unix: int,
    reconciliation_payload: dict[str, Any] | None = None,
    view: str = "current",
    limit: int = 20,
    cursor: str | None = None,
    freeze: bool = False,
) -> dict[str, Any]:
    generated_at_unix = _integer(generated_at_unix, "generated_at_unix")
    if view not in CURRENT_WORK_VIEWS:
        raise CurrentWorkProjectionError("view must be current or history")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= PAGE_LIMIT_MAX:
        raise CurrentWorkProjectionError(f"limit must be between 1 and {PAGE_LIMIT_MAX}")
    if not isinstance(repository_filters, list) or not 1 <= len(repository_filters) <= MAX_REPOSITORIES:
        raise CurrentWorkProjectionError(
            f"repository_filters must contain between 1 and {MAX_REPOSITORIES} repositories"
        )
    repositories = [_text(item, "repository_filter") for item in repository_filters]
    if len(repositories) != len(set(repositories)):
        raise CurrentWorkProjectionError("repository_filters must be unique")

    task_rows = _records(tasks_payload, "tasks", MAX_TASKS, "tasks")
    attention_rows = _attention_records(attention_payload)
    attention_current_work_filter_applied = bool(
        attention_payload
        and "current_work_orphan_filter_safe" in attention_payload
    )
    if attention_current_work_filter_applied:
        _boolean(
            attention_payload.get("current_work_orphan_filter_safe"),
            "attention.current_work_orphan_filter_safe",
        )
    lease_rows = _records(resources_payload, "leases", MAX_LEASES, "resources")
    browser_rows = _records(browser_payload, "workers", MAX_WORKERS, "browser")
    gui_rows = _records(gui_payload, "workers", MAX_WORKERS, "gui")
    reconciliation_rows = _records(
        reconciliation_payload,
        "bindings",
        MAX_WORKTREES,
        "checkout_binding_reconciliation",
    )
    task_checkout_presence, task_checkout_presence_complete = _task_checkout_presence(
        reconciliation_payload
    )
    if checkout_payloads is None:
        checkout_payloads = []
    if not isinstance(checkout_payloads, list) or len(checkout_payloads) > MAX_REPOSITORIES:
        raise CurrentWorkProjectionError("checkout_payloads exceed repository bound")

    checkouts: list[dict[str, Any]] = []
    checkout_truncated = False
    seen_repositories: set[str] = set()
    for index, payload in enumerate(checkout_payloads):
        if not isinstance(payload, dict):
            raise CurrentWorkProjectionError(f"checkout_payloads[{index}] must be an object")
        repository = _text(payload.get("repository"), "checkout.repository")
        if repository not in repositories:
            raise CurrentWorkProjectionError(
                f"checkout repository {repository!r} is outside repository_filters"
            )
        seen_repositories.add(repository)
        checkout_truncated |= _boolean(payload.get("truncated"), f"checkout_payloads[{index}].truncated")
        for raw in _records(payload, "worktrees", MAX_WORKTREES_PER_REPOSITORY, f"checkout[{repository}]"):
            checkouts.append(_checkout(raw, repository))
        if len(checkouts) > MAX_WORKTREES:
            raise CurrentWorkProjectionError(
                f"combined worktrees exceed the bounded maximum of {MAX_WORKTREES}"
            )

    tmux = parse_tmux_sessions(tmux_payload)
    processes = parse_processes(process_payload)
    if source_errors is None:
        source_errors = []
    if not isinstance(source_errors, list) or not all(isinstance(item, dict) for item in source_errors):
        raise CurrentWorkProjectionError("source_errors must be a list of objects")
    source_errors_truncated = len(source_errors) > 100
    errors = [dict(item) for item in source_errors[:100]]
    if tmux["errors"]:
        errors.append({"source": "tmux", "parse_errors": tmux["errors"]})
    if processes["errors"]:
        errors.append({"source": "processes", "parse_errors": processes["errors"]})

    resource_count = _integer(
        resources_payload.get("count", len(lease_rows)) if resources_payload else 0,
        "resources.count",
    )
    resource_truncated = resource_count > len(lease_rows) or _boolean(
        resources_payload.get("truncated") if resources_payload else False,
        "resources.truncated",
    )
    source_truncation = {
        "tasks": _task_has_more(tasks_payload),
        "attention": _task_has_more(attention_payload),
        "resources": resource_truncated,
        "checkouts": checkout_truncated,
        "tmux": tmux["truncated"],
        "processes": processes["truncated"],
        "browser_workers": _has_more(browser_payload, "browser"),
        "gui_workers": _has_more(gui_payload, "gui"),
        "checkout_binding_reconciliation": _reconciliation_has_more(
            reconciliation_payload
        ),
        "source_errors": source_errors_truncated,
    }

    groups: dict[str, dict[str, Any]] = {}
    tasks, task_paths = _add_tasks(groups, task_rows)
    _apply_attention(groups, tasks, attention_rows)
    _add_leases(groups, lease_rows, set(tasks) | {item["task_id"] for item in attention_rows})
    _add_workers(groups, browser_rows, gui_rows)
    _add_checkouts(groups, checkouts, tasks, task_paths, view=view)
    _add_binding_reconciliation(groups, reconciliation_rows)
    unbound_tmux, unbound_tmux_total, unbound_processes, unbound_process_total = _add_physical_surfaces(
        groups, tmux, processes
    )
    projected = _finalize_groups(
        groups,
        tasks,
        view=view,
        source_truncation=source_truncation,
        source_errors=errors,
        task_checkout_presence=task_checkout_presence,
        task_checkout_presence_complete=task_checkout_presence_complete,
        attention_current_work_filter_applied=attention_current_work_filter_applied,
    )

    _annotate_groups(
        projected,
        generated_at_unix=generated_at_unix,
        source_truncation=source_truncation,
        source_errors=errors,
    )

    chain_candidates: list[dict[str, Any]] = []
    for group in projected:
        rec = derive_group_convergence_recommendation(group)
        group["convergence_stage"] = rec["convergence_stage"]
        group["next_convergence_action"] = rec["next_convergence_action"]
        chain_candidates.append(rec)

    finishable_items = [c for c in chain_candidates if c["finishable_chain"]]
    if finishable_items:
        finishable_items.sort(key=lambda x: x["priority"])
        top_rec = finishable_items[0]
    elif chain_candidates:
        chain_candidates.sort(key=lambda x: x["priority"])
        top_rec = chain_candidates[0]
    else:
        top_rec = {
            "convergence_stage": "none",
            "next_convergence_action": "none: workspace converged",
            "priority": 9,
        }

    scope_contract = _scope_contract(repositories)
    snapshot_material = {
        "view": view,
        "scope_contract": scope_contract,
        "groups": [_snapshot_group(group) for group in projected],
        "unbound_tmux": unbound_tmux,
        "unbound_processes": sorted(
            (_snapshot_process(process) for process in unbound_processes),
            key=lambda process: (
                int(process.get("pid", 0)),
                int(process.get("ppid", 0)),
                str(process.get("executable", "")),
                str(process.get("command_class", "")),
                str(process.get("workspace_id") or ""),
            ),
        ),
        "coding_agent_process_lifecycle": {
            "counts": processes["lifecycle_counts"],
            "provider_pool_sessions": processes["provider_pool_sessions"],
            "provider_pool_lifecycle_sessions": processes[
                "provider_pool_lifecycle_sessions"
            ],
            "strong_identity_count": processes["strong_identity_count"],
            "identity_partial_count": processes["identity_partial_count"],
        },
        "source_errors": errors,
        "source_truncation": source_truncation,
        "repository_filters": repositories,
    }
    snapshot_sha256 = _digest(snapshot_material)
    state_counts = {
        state: sum(1 for group in projected if group["projection_state"] == state)
        for state in sorted(PROJECTION_STATES)
    }
    scope_notes = [
        "repository filters apply only to checkout and checkout-binding reconciliation "
        "sources; aggregate values also include global operator sources and may change "
        "when repository-filtered checkout evidence binds to global work groups"
    ]
    has_actionable_attention_followup = any(
        group["projection_state"] == "hygiene"
        and group["action_required"]
        and "attention-actionable" in group["action_reasons"]
        for group in projected
    )

    snapshot = {
        "schema_version": SCHEMA_VERSION,
        "projection": "current-operator-work",
        "view": view,
        "generated_at_unix": generated_at_unix,
        "snapshot_sha256": snapshot_sha256,
        "repository_filters": repositories,
        "scope_contract": scope_contract,
        "work": projected,
        "total_projected": len(projected),
        "total_projected_scope": MIXED_SOURCE_SCOPE,
        "state_counts": state_counts,
        "state_counts_scope": MIXED_SOURCE_SCOPE,
        "convergence_summary_scope": MIXED_SOURCE_SCOPE,
        "source_authority": {
            "tasks": "persistent task store",
            "attention": "task store plus create-only decision and outcome receipts",
            "resources": "resource lease store",
            "checkouts": "Git linked-worktree state plus checkout lifecycle store",
            "checkout_binding_reconciliation": (
                "read-only checkout lifecycle database snapshot plus canonical Git observation"
            ),
            "workers": "browser and GUI worker registries with bounded fresh observation",
            "tmux": "non-authoritative physical observation",
            "processes": "non-authoritative physical observation",
        },
        "source_counts": {
            "tasks": len(task_rows),
            "attention_records": len(attention_rows),
            "leases": len(lease_rows),
            "repositories": len(seen_repositories),
            "worktrees": len(checkouts),
            "checkout_binding_reconciliations": len(reconciliation_rows),
            "tmux_sessions": len(tmux["sessions"]),
            "processes": len(processes["processes"]),
            "browser_workers": len(browser_rows),
            "gui_workers": len(gui_rows),
        },
        "source_counts_scope": MIXED_SOURCE_SCOPE,
        "source_truncation": source_truncation,
        "source_errors": errors,
        "unbound_physical": {
            "tmux_sessions": unbound_tmux,
            "tmux_total_unbound": unbound_tmux_total,
            "processes": unbound_processes,
            "process_total_unbound": unbound_process_total,
            "sample_truncated": unbound_tmux_total > len(unbound_tmux) or unbound_process_total > len(unbound_processes),
        },
        "unbound_physical_scope": MIXED_SOURCE_SCOPE,
        "coding_agent_process_lifecycle": {
            "counts": processes["lifecycle_counts"],
            "provider_pool_sessions": processes["provider_pool_sessions"],
            "provider_pool_lifecycle_sessions": processes[
                "provider_pool_lifecycle_sessions"
            ],
            "strong_identity_count": processes["strong_identity_count"],
            "identity_partial_count": processes["identity_partial_count"],
            "terminalized_count": 0,
            "terminalization_policy": (
                "physical observation never authorizes signalling; terminalization requires "
                "separate strong orphan proof and a receipt-bound lifecycle effect"
            ),
        },
        "scope_notes": scope_notes,
        "recommended_next_action_scope": MIXED_SOURCE_SCOPE,
        "recommended_next_action": (
            "inspect the first positively bound blocking work group and its authority references"
            if state_counts["blocking"]
            else "inspect resumable work groups"
            if state_counts["resumable"]
            else "review actionable attention without blocking independent work"
            if has_actionable_attention_followup
            else "process hygiene and rescue candidates separately"
            if state_counts["hygiene"]
            else "none"
        ),
        "next_convergence_action_scope": MIXED_SOURCE_SCOPE,
        "next_convergence_action": top_rec["next_convergence_action"],
        "convergence_summary": {
            "finishable_chain_prioritized": top_rec.get("finishable_chain", False),
            "primary_stage": top_rec["convergence_stage"],
            "closed_not_cleaned_count": sum(1 for c in chain_candidates if c["convergence_stage"] == "closed-not-cleaned"),
            "cleanup_ready_closed_not_cleaned_count": sum(
                1 for c in chain_candidates
                if c["convergence_stage"] == "closed-not-cleaned" and c["finishable_chain"]
            ),
            "blocking_count": sum(1 for c in chain_candidates if c["convergence_stage"] == "blocking"),
            "resumable_count": sum(1 for c in chain_candidates if c["convergence_stage"] == "resumable"),
            "active_count": sum(1 for c in chain_candidates if c["convergence_stage"] == "active"),
            "hygiene_count": sum(1 for c in chain_candidates if c["convergence_stage"] == "hygiene"),
        },
        "does_not_establish": [
            "a new independently mutable lifecycle or work-state truth",
            "a new task, lease, checkout, worker, process or tmux authority",
            "permission to stop processes, release leases or remove checkouts",
            "terminal success from a tmux session, process or heuristic relation alone",
            "absence of work beyond any explicitly truncated or failed source",
            "authority from task cwd overlap or session naming heuristics",
            "mutation authority or automatic execution from convergence recommendation",
            "GitHub PR status or remote deployment truth not collected by current_work",
            "permission to delete dirty checkout state",
            "cleanup safety without terminal+clean+remote-secured+coordination-free evidence",
            "repository-scoped total_projected, state_counts or convergence_summary from repository_filters alone",
            "repository-filter-invariant aggregate values from globally sourced work groups",
        ],
    }

    if freeze:
        return snapshot
    return projection_page(snapshot, limit, cursor)


def projection_page(
    snapshot: dict[str, Any], limit: int, cursor: str | None
) -> dict[str, Any]:
    """Apply the same selection and coverage rules to fresh and frozen groups."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= PAGE_LIMIT_MAX:
        raise CurrentWorkProjectionError(f"limit must be between 1 and {PAGE_LIMIT_MAX}")
    projected = snapshot["work"]
    snapshot_sha256 = snapshot["snapshot_sha256"]
    source_truncation = snapshot["source_truncation"]
    errors = snapshot["source_errors"]
    offset = _cursor_offset(cursor, snapshot_sha256)
    if offset > len(projected):
        raise CurrentWorkProjectionError("cursor offset exceeds live snapshot")
    page = projected[offset : offset + limit]
    next_offset = offset + len(page)
    has_more = next_offset < len(projected)
    page_positive_bound = sum(1 for group in page if _has_positive_binding(group))
    page_heuristic_only = sum(1 for group in page if _is_heuristic_only_group(group))
    page_hygiene = sum(1 for group in page if group["projection_state"] == "hygiene")
    # Selection is unsafe when hygiene/heuristic inventory crowds out operative surfaces.
    selection_safe = not (
        len(page) > 0
        and page_heuristic_only * 2 >= len(page)
        and page_positive_bound > 0
        and any(
            group["projection_state"] in {"active", "blocking", "resumable"}
            and _has_positive_binding(group)
            for group in projected
        )
    )

    warnings: list[str] = []
    if any(source_truncation.values()):
        warnings.append("one or more source surfaces were truncated")
    if errors:
        warnings.append("one or more source surfaces returned errors or malformed records")
    if not selection_safe:
        warnings.append(
            "bounded page mixes heuristic-only hygiene with positively bound work"
        )
    return {
        **snapshot,
        "count": len(page),
        "warnings": warnings,
        "selection": {
            "authority_or_physical_bound_count": page_positive_bound,
            "heuristic_only_count": page_heuristic_only,
            "hygiene_count": page_hygiene,
            "selection_safe": selection_safe,
            "scope": "returned_page",
        },
        "work": page,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "has_more": has_more,
            "next_cursor": f"cw1.{snapshot_sha256[:32]}.{next_offset}" if has_more else None,
            "snapshot_bound": True,
        },
    }
