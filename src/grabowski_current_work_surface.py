from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import importlib
import json
import re
import secrets
import threading
from pathlib import Path
import time
from typing import Any, Callable

import grabowski_current_work as current_work


MAX_SOURCE_TASKS = current_work.MAX_TASKS
MAX_SOURCE_LEASES = current_work.MAX_LEASES
MAX_SOURCE_WORKERS = current_work.MAX_WORKERS
CURRENT_TASK_STATES = ("launching", "running", "interrupted", "outcome_unknown")
CURRENT_WORK_GIT_TIMEOUT_SECONDS = 1.0
# Bounded full-worktree observation needs headroom beyond idle Git-probe timings.
# Retain a finite limit; unavailable probes remain explicitly partial.
CURRENT_WORK_CHECKOUT_OBSERVATION_BUDGET_SECONDS = 45.0
CURRENT_WORK_CHECKOUT_MAX_WORKTREES: int | None = None
CURRENT_WORK_MAX_PARALLEL_SOURCES = 2


def _module(name: str) -> Any:
    return importlib.import_module(name)


def _operator() -> Any:
    return _module("grabowski_operator_core")


def _checkout_wal_admission(shm_path: Path) -> None:
    # A native WAL read can update this exact SHM path; honor path freezes.
    _operator()._require_operator_mutation(
        "resource_lease", path=str(shm_path), host="heim-pc"
    )


def _require_repositories(repositories: list[str]) -> list[str]:
    if not isinstance(repositories, list) or not 1 <= len(repositories) <= current_work.MAX_REPOSITORIES:
        raise ValueError(
            f"repositories must contain between 1 and {current_work.MAX_REPOSITORIES} paths"
        )
    normalized: list[str] = []
    for repository in repositories:
        if not isinstance(repository, str) or not repository or "\x00" in repository:
            raise ValueError("repository paths must be non-empty strings")
        candidate = Path(repository).expanduser()
        if not candidate.is_absolute():
            raise ValueError(
                "repository paths must be absolute; repository aliases are not accepted"
            )
        canonical = str(candidate.resolve(strict=False))
        if canonical in normalized:
            raise ValueError("repositories must resolve to unique canonical paths")
        normalized.append(canonical)
    return normalized


def _source_error(source: str, exc: Exception) -> dict[str, str]:
    return {
        "source": source,
        "error": type(exc).__name__,
    }


def _transient_sqlite_snapshot_change(source: str, exc: Exception) -> bool:
    # A checkpoint can remove WAL/SHM between preflight and reader entry.
    # Only these exact snapshot errors justify one completely new observation.
    classes = {
        "resources": ("grabowski_resources", "ResourceSchemaInventoryChanged"),
        "tasks": ("grabowski_tasks", "TaskSchemaInventoryChanged"),
        "attention": ("grabowski_tasks", "TaskSchemaInventoryChanged"),
    }
    target = classes.get(source)
    if target is None:
        return False
    try:
        changed_type = getattr(_module(target[0]), target[1])
    except (ImportError, AttributeError):
        return False
    return isinstance(changed_type, type) and isinstance(exc, changed_type)


def _attempt_source(
    source: str,
    capability: str,
    loader: Callable[[], Any],
    errors: list[dict[str, Any]],
    default: Any,
    admitted: list[str] | None = None,
) -> Any:
    try:
        _operator()._require_operator_capability(capability)
        if admitted is not None:
            admitted.append(capability)
        # Attention starts after checkout/binding observation and can overlap
        # a second transient WAL creation/checkpoint on the task store. Retry
        # its whole read at most twice; no individual snapshot is reused.
        attempts = 3 if source == "attention" else 2
        for attempt in range(attempts):
            try:
                return loader()
            except Exception as exc:
                if (
                    attempt + 1 == attempts
                    or not _transient_sqlite_snapshot_change(source, exc)
                ):
                    raise
                # The reader has closed its failed transaction before here.
                # Short bounded spacing avoids racing the same sidecar turnover.
                if source == "attention":
                    time.sleep(0.04 * (attempt + 1))
    except Exception as exc:  # Each unavailable source remains explicit and partial.
        errors.append(_source_error(source, exc))
        return default


def _task_lease_ids(payload: dict[str, Any]) -> tuple[list[str], bool]:
    leases = payload.get("leases", [])
    if not isinstance(leases, list):
        return [], True
    task_ids = sorted(
        {
            owner_id.removeprefix("task:")
            for item in leases
            if isinstance(item, dict)
            and isinstance((owner_id := item.get("owner_id")), str)
            and owner_id.startswith("task:")
            and owner_id != "task:"
        }
    )
    return task_ids[:MAX_SOURCE_TASKS], len(task_ids) > MAX_SOURCE_TASKS


def _task_payload(
    view: str,
    required_task_ids: list[str] | None = None,
    *,
    required_ids_truncated: bool = False,
) -> dict[str, Any]:
    tasks = _module("grabowski_tasks")
    projection = tasks._task_current_projection()
    required_task_ids = list(required_task_ids or [])
    with tasks._task_readonly_snapshot() as connection:
        if view == "current":
            placeholders = ",".join("?" for _ in CURRENT_TASK_STATES)
            current_rows = tasks._task_list_current_rows(
                connection,
                where=[f"state IN ({placeholders})"],
                parameters=list(CURRENT_TASK_STATES),
                cursor_created_at=None,
                cursor_task_id=None,
                limit=MAX_SOURCE_TASKS,
                projection=projection,
            )
            valid_required_ids = [
                task_id
                for task_id in required_task_ids[:MAX_SOURCE_TASKS]
                if isinstance(task_id, str) and tasks.TASK_ID.fullmatch(task_id) is not None
            ]
            exact_rows = []
            if valid_required_ids:
                exact_placeholders = ",".join("?" for _ in valid_required_ids)
                exact_rows = connection.execute(
                    f"SELECT * FROM tasks WHERE task_id IN ({exact_placeholders}) "
                    "ORDER BY created_at_unix DESC, task_id DESC",
                    valid_required_ids,
                ).fetchall()
            merged: list[Any] = []
            seen_task_ids: set[str] = set()
            for row in [*exact_rows, *current_rows]:
                task_id = str(row["task_id"])
                if task_id in seen_task_ids:
                    continue
                seen_task_ids.add(task_id)
                merged.append(row)
            has_more = (
                required_ids_truncated
                or len(required_task_ids) > MAX_SOURCE_TASKS
                or len(current_rows) > MAX_SOURCE_TASKS
                or len(merged) > MAX_SOURCE_TASKS
            )
            selected = merged[:MAX_SOURCE_TASKS]
            source_projection = "current-task-projection-plus-exact-active-lease-lifecycles"
        else:
            rows = connection.execute(
                "SELECT * FROM tasks ORDER BY created_at_unix DESC, task_id DESC LIMIT ?",
                (MAX_SOURCE_TASKS + 1,),
            ).fetchall()
            has_more = len(rows) > MAX_SOURCE_TASKS
            selected = rows[:MAX_SOURCE_TASKS]
            source_projection = "raw-task-ledger-window"
    return {
        "tasks": [tasks._public_for_view(dict(row), "standard") for row in selected],
        "pagination": {"has_more": has_more},
        "source_projection": source_projection,
    }


def _attention_payload(
    view: str,
    *,
    current_work_task_ids: set[str] | None = None,
) -> dict[str, Any]:
    task_attention = _module("grabowski_task_attention")
    parameters = {"limit": task_attention.MAX_PAGE_LIMIT, "view": view}
    if view == "current":
        kwargs: dict[str, Any] = {"_bounded_current_projection": True}
        if current_work_task_ids is not None:
            kwargs["_current_work_task_ids"] = current_work_task_ids
        return task_attention.reconcile_attention(parameters, **kwargs)
    if current_work_task_ids is not None:
        raise ValueError("current_work task ids are only valid for current view")
    return task_attention.reconcile_attention(parameters)


def _resources_payload() -> dict[str, Any]:
    resources = _module("grabowski_resources")
    # Use one transaction and one expiry cutoff for both values.  Separate
    # list/count snapshots may disagree when a lease is renewed mid-read.
    now = resources._now()
    live_filter = "typeof(expires_at_unix)='integer' AND expires_at_unix>?"
    with resources._resource_readonly_snapshot() as connection:
        rows = connection.execute(
            "SELECT * FROM leases WHERE " + live_filter
            + " ORDER BY resource_key LIMIT ?",
            (now, MAX_SOURCE_LEASES),
        ).fetchall()
        count_row = connection.execute(
            "SELECT COUNT(*) AS count FROM leases WHERE " + live_filter,
            (now,),
        ).fetchone()
    leases = [resources._public(row) for row in rows]
    total = int(count_row["count"])
    return {
        "leases": leases,
        "count": total,
        "truncated": total > len(leases),
    }


def _checkout_payloads(
    repositories: list[str],
    errors: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    checkouts = _module("grabowski_checkouts")
    payloads: list[dict[str, Any]] = []
    # Bound the union before projection. Preserve single-repo behaviour.
    # Rotate unused capacity forward, keeping space for every other repo.
    remaining = current_work.MAX_WORKTREES
    for index, repository in enumerate(repositories):
        cap = CURRENT_WORK_CHECKOUT_MAX_WORKTREES
        if len(repositories) > 1:
            share = max(1, remaining // (len(repositories) - index))
            cap = min(cap or current_work.MAX_WORKTREES_PER_REPOSITORY, share)
        try:
            # Public Current Work is READ_ONLY.  Direct internal inventory
            # uses WAL-aware SQLite readers that may create a missing SHM file;
            # enforce the same strict non-writing scope as checkout_inventory.
            with checkouts._strict_inventory_readonly_scope():
                payload = checkouts.checkout_inventory(
                    repository,
                    include_processes=False,
                    include_tasks=False,
                    include_resources=True,
                    git_timeout_seconds=CURRENT_WORK_GIT_TIMEOUT_SECONDS,
                    observation_budget_seconds=(
                        CURRENT_WORK_CHECKOUT_OBSERVATION_BUDGET_SECONDS
                    ),
                    max_worktrees=cap,
                )
            remaining -= len(payload["worktrees"])
            payloads.append(payload)
            if payload.get("truncated") is True and errors is not None:
                errors.append(
                    {
                        "source": "checkouts",
                        "repository": repository,
                        "error": "CheckoutObservationPartial",
                        "omitted_worktree_count": int(
                            payload.get("omitted_worktree_count", 0) or 0
                        ),
                        "probe_error_count": len(
                            payload.get("probe_errors", [])
                            if isinstance(payload.get("probe_errors"), list)
                            else []
                        ),
                    }
                )
        except Exception as exc:
            if errors is None:
                raise
            error = _source_error("checkouts", exc)
            error["repository"] = repository
            errors.append(error)
            payloads.append(
                {"repository": repository, "worktrees": [], "truncated": True}
            )
    return payloads


def _task_checkout_presence(
    repositories: list[str],
    *,
    reconciler: Any,
    reconciliation_payload: dict[str, Any],
    database_snapshot: dict[str, Any] | None = None,
) -> tuple[dict[str, list[str]], bool]:
    source_snapshot = reconciliation_payload.get("source_snapshot")
    expected_database_sha256 = (
        source_snapshot.get("database_snapshot_sha256")
        if isinstance(source_snapshot, dict)
        else None
    )
    if not isinstance(expected_database_sha256, str):
        raise RuntimeError("checkout reconciliation database snapshot is missing")

    database_before = (
        reconciler.collect_lifecycle_bindings_from_db()
        if database_snapshot is None
        else reconciler._validated_database_snapshot(database_snapshot)
    )
    if database_before.get("snapshot_sha256") != expected_database_sha256:
        raise RuntimeError(
            "checkout lifecycle database changed during current_work observation"
        )
    bindings = database_before.get("bindings")
    retentions = database_before.get("retentions")
    if not isinstance(bindings, list) or not isinstance(retentions, list):
        raise RuntimeError("checkout lifecycle database snapshot is incomplete")

    task_owned_repository_paths: set[str] = set()

    def task_owner_repository(item: object) -> None:
        if not isinstance(item, dict):
            raise RuntimeError("checkout lifecycle database row is invalid")
        owner_id = item.get("owner_id")
        if (
            not isinstance(owner_id, str)
            or not owner_id.startswith("task:")
            or owner_id == "task:"
        ):
            return
        repo_path = item.get("repo_path")
        if not isinstance(repo_path, str) or not repo_path:
            raise RuntimeError("task-owned checkout repository is invalid")
        task_owned_repository_paths.add(
            str(Path(repo_path).expanduser().resolve(strict=False))
        )

    for binding in bindings:
        task_owner_repository(binding)
    for retention in retentions:
        task_owner_repository(retention)

    # The ordinary current_work checkout projection stays caller-scoped.  This
    # extra observer exists only to prove the absence of task-owned checkouts
    # before global attention may be pruned.
    if len(task_owned_repository_paths) > current_work.MAX_REPOSITORIES:
        return {}, False
    observation_targets = sorted(
        set(repositories) | task_owned_repository_paths
    )
    if len(observation_targets) > current_work.MAX_REPOSITORIES:
        return {}, False
    git = reconciler.collect_git_worktrees_for_repos(
        observation_targets,
        git_timeout_seconds=CURRENT_WORK_GIT_TIMEOUT_SECONDS,
    )
    if git.get("errors") or git.get("errors_truncated"):
        return {}, False
    observable = {
        str(Path(item).expanduser().resolve(strict=False))
        for item in git.get("observable_repo_paths", [])
        if isinstance(item, str)
    }
    required_observable = set(repositories) | task_owned_repository_paths
    if not required_observable.issubset(observable):
        return {}, False
    present_keys = {
        str(item.get("checkout_key"))
        for item in git.get("worktrees", [])
        if isinstance(item, dict) and isinstance(item.get("checkout_key"), str)
    }

    checkout_keys_by_task: dict[str, set[str]] = {}

    def add(item: object) -> None:
        if not isinstance(item, dict):
            raise RuntimeError("checkout lifecycle database row is invalid")
        owner_id = item.get("owner_id")
        checkout_key = item.get("checkout_key")
        if (
            not isinstance(owner_id, str)
            or not owner_id.startswith("task:")
            or owner_id == "task:"
            or not isinstance(checkout_key, str)
            or checkout_key not in present_keys
        ):
            return
        task_id = owner_id.removeprefix("task:")
        checkout_keys_by_task.setdefault(task_id, set()).add(checkout_key)

    for binding in bindings:
        add(binding)
    for retention in retentions:
        add(retention)

    database_after = reconciler.collect_lifecycle_bindings_from_db(
        _wal_mutation_admission=_checkout_wal_admission,
    )
    if database_after.get("snapshot_sha256") != expected_database_sha256:
        raise RuntimeError(
            "checkout lifecycle database changed during current_work observation"
        )

    if len(checkout_keys_by_task) > MAX_SOURCE_TASKS:
        raise RuntimeError("task checkout presence exceeds bounded task maximum")
    result: dict[str, list[str]] = {}
    for task_id, checkout_keys in sorted(checkout_keys_by_task.items()):
        if len(checkout_keys) > current_work.MAX_EVIDENCE:
            raise RuntimeError("task checkout presence exceeds bounded evidence maximum")
        result[task_id] = sorted(checkout_keys)
    return result, True


def _reconciliation_payload(repositories: list[str]) -> dict[str, Any]:
    reconciler = _module("grabowski_checkout_binding_reconciler")
    database_snapshot = reconciler.collect_lifecycle_bindings_from_db(
        _wal_mutation_admission=_checkout_wal_admission,
    )
    # Public reconciliation stays paginated at 100 rows. Current Work can
    # consume the existing single-snapshot admission path while the result
    # fits its own bounded evidence capacity; no second Git scan is needed.
    bindings = database_snapshot.get("bindings")
    complete_snapshot = (
        isinstance(bindings, list)
        and all(
            isinstance(row, dict) and isinstance(row.get("repo_path"), str)
            for row in bindings
        )
        and sum(
            str(Path(row["repo_path"]).expanduser().resolve(strict=False)) in repositories
            for row in bindings
        ) <= current_work.MAX_WORKTREES
    )
    payload = reconciler.reconcile_checkout_bindings(
        repository_filters=repositories,
        limit=reconciler.MAX_PAGE_LIMIT,
        git_timeout_seconds=CURRENT_WORK_GIT_TIMEOUT_SECONDS,
        _database_snapshot=database_snapshot,
        _single_complete_snapshot=complete_snapshot,
    )
    (
        task_checkout_presence,
        task_checkout_presence_complete,
    ) = _task_checkout_presence(
        repositories,
        reconciler=reconciler,
        reconciliation_payload=payload,
        database_snapshot=database_snapshot,
    )
    return {
        **payload,
        "task_checkout_presence": task_checkout_presence,
        "task_checkout_presence_complete": task_checkout_presence_complete,
    }


def _current_work_attention_task_ids(
    tasks_payload: dict[str, Any],
    resources_payload: dict[str, Any],
    reconciliation_payload: dict[str, Any],
    *,
    lease_task_ids: list[str],
    lease_task_ids_truncated: bool,
) -> set[str] | None:
    task_pagination = tasks_payload.get("pagination")
    task_rows = tasks_payload.get("tasks")
    leases = resources_payload.get("leases")
    resource_count = resources_payload.get("count")
    if (
        not isinstance(task_pagination, dict)
        or task_pagination.get("has_more") is not False
        or not isinstance(task_rows, list)
        or lease_task_ids_truncated
        or resources_payload.get("truncated") is not False
        or not isinstance(leases, list)
        or isinstance(resource_count, bool)
        or not isinstance(resource_count, int)
        or resource_count != len(leases)
        or reconciliation_payload.get("task_checkout_presence_complete") is not True
    ):
        return None

    task_checkout_presence = reconciliation_payload.get(
        "task_checkout_presence", {}
    )
    if not isinstance(task_checkout_presence, dict):
        return None

    task_ids = set(lease_task_ids)
    for item in task_rows:
        if not isinstance(item, dict):
            return None
        task_id = item.get("task_id")
        if not isinstance(task_id, str):
            return None
        task_ids.add(task_id)
    for task_id in task_checkout_presence:
        if not isinstance(task_id, str):
            return None
        task_ids.add(task_id)
    return task_ids


def _tmux_payload() -> dict[str, Any]:
    return _operator().grabowski_tmux_list()


def _process_payload() -> dict[str, Any]:
    return _operator().grabowski_process_list()


def _worker_payload(kind: str, view: str) -> dict[str, Any]:
    workers = _module("grabowski_workers")
    return workers.worker_list(kind, MAX_SOURCE_WORKERS, view=view)


def _collect_independent_source(
    source: str,
    capability: str,
    loader: Callable[[list[dict[str, Any]]], Any],
    default: Any,
    admitted: list[str] | None = None,
) -> tuple[Any, list[dict[str, Any]]]:
    errors: list[dict[str, Any]] = []
    value = _attempt_source(
        source,
        capability,
        lambda: loader(errors),
        errors,
        default,
        admitted,
    )
    return value, errors


def _compact_current_work(payload: dict[str, Any]) -> dict[str, Any]:
    """Keep selection/coverage metadata; omit detailed work evidence on request."""
    work_fields = (
        "work_id", "binding", "binding_status", "work_class", "projection_state",
        "action_required", "action_reasons", "lease_summary", "source_states",
        "surface_counts", "drill_down_refs", "convergence_stage",
        "next_convergence_action",
    )
    checkout_fields = (
        "checkout_key", "repository", "path", "head", "branch", "dirty",
        "lifecycle_state", "coordination_blocking",
    )
    work = []
    for group in payload["work"]:
        item = {key: group[key] for key in work_fields if key in group}
        item["checkout_refs"] = [
            {key: ref[key] for key in checkout_fields if key in ref}
            for ref in group.get("checkout_refs", [])
        ]
        work.append(item)
    return {
        **payload,
        "view": "compact",
        "work": work,
        "detail_projection": {
            "work_evidence_omitted": True,
            "evidence_view": "current",
            "same_selection_and_cursor_contract": True,
            "next_action": "Use view=current and verify fresh exact authority evidence before effects.",
        },
        "does_not_establish": [
            *payload["does_not_establish"],
            "complete work-group evidence from the compact selection view",
        ],
    }


# Bind cached pages to the server-verified connector. Never retain raw process
# arguments, SQLite snapshots, leases or live handles. A cursor is not authority.
_SNAPSHOTS: dict[str, tuple[float, bytes, str | None, tuple[str, ...]]] = {}
_SNAPSHOT_LOCK = threading.Lock()
_SNAPSHOT_TTL = 300
_SNAPSHOT_BYTES = 32 * 1024 * 1024
_PINNED = re.compile(r"cw2\.([0-9a-f]{32})\.([1-9][0-9]{0,5})")


def _principal() -> str | None:
    server = importlib.import_module("grabowski_mcp")
    return server._transport_connector_identity(server.mcp.get_context())


def _expire(now: float) -> None:
    for key, (deadline, _, _, _) in list(_SNAPSHOTS.items()):
        if deadline <= now:
            del _SNAPSHOTS[key]


def _pinned_page(snapshot: dict[str, Any], limit: int, cursor: str | None,
                 handle: str | None = None, *, admitted: tuple[str, ...]) -> dict[str, Any]:
    page = current_work.projection_page(snapshot, limit, cursor)
    pagination = page["pagination"]
    replay = handle is not None
    if not replay and pagination["has_more"]:
        data = json.dumps(snapshot, separators=(",", ":"), ensure_ascii=True).encode()
        if len(data) > _SNAPSHOT_BYTES:
            page["warnings"].append("snapshot too large to retain; live cursor only")
            return page
        owner = _principal()
        handle = secrets.token_hex(16)
        with _SNAPSHOT_LOCK:
            now = time.monotonic()
            _expire(now)
            while len(_SNAPSHOTS) >= 8 or sum(
                len(entry[1]) for entry in _SNAPSHOTS.values()
            ) + len(data) > _SNAPSHOT_BYTES:
                del _SNAPSHOTS[next(iter(_SNAPSHOTS))]
            _SNAPSHOTS[handle] = (now + _SNAPSHOT_TTL, data, owner, admitted)
    if handle:
        pagination["snapshot_replay"] = replay
        pagination["snapshot_ttl_seconds"] = _SNAPSHOT_TTL
        if pagination["has_more"]:
            pagination["next_cursor"] = f"cw2.{handle}.{pagination['offset'] + page['count']}"
        if replay:
            page["warnings"].append("Pinned observation only; recheck live authority before effects.")
    return page


def _replay(cursor: str, repositories: list[str], view: str, limit: int) -> dict[str, Any]:
    match = _PINNED.fullmatch(cursor)
    if not match:
        raise current_work.CurrentWorkProjectionError("cursor is invalid")
    handle, offset = match.groups()
    with _SNAPSHOT_LOCK:
        _expire(time.monotonic())
        entry = _SNAPSHOTS.get(handle)
    if entry is None or entry[2] != _principal():
        raise current_work.CurrentWorkProjectionError("snapshot unavailable or expired; restart without cursor")
    snapshot = json.loads(entry[1])
    if snapshot["repository_filters"] != repositories or snapshot["view"] != view:
        raise current_work.CurrentWorkProjectionError("cursor belongs to another scope")
    # Revocation must take effect even if the caller still has a handle.
    for capability in entry[3]:
        _operator()._require_operator_capability(capability)
    legacy = f"cw1.{snapshot['snapshot_sha256'][:32]}.{offset}"
    return _pinned_page(snapshot, limit, legacy, handle, admitted=entry[3])


def grabowski_current_work(
    repositories: list[str],
    view: str = "current",
    limit: int = 20,
    cursor: str | None = None,
) -> dict[str, Any]:
    """Project global operator work plus repository-filtered Git checkout surfaces."""
    repository_filters = _require_repositories(repositories)
    compact = view == "compact"
    if compact:
        view = "current"
    if view not in current_work.CURRENT_WORK_VIEWS:
        raise ValueError("view must be current, compact or history")

    if isinstance(cursor, str) and cursor.startswith("cw2."):
        page = _replay(cursor, repository_filters, view, limit)
        return _compact_current_work(page) if compact else page

    # Capture admissions, not error labels. Two sources can share a capability.
    admitted: list[str] = []
    source_errors: list[dict[str, Any]] = []
    independent_sources = [
        (
            "checkouts",
            "git_cli",
            lambda errors: _checkout_payloads(repository_filters, errors),
            [
                {"repository": repository, "worktrees": [], "truncated": True}
                for repository in repository_filters
            ],
        ),
        (
            "tmux",
            "tmux_interaction",
            lambda _errors: _tmux_payload(),
            {"returncode": 1, "stdout": ""},
        ),
        (
            "processes",
            "process_inspect",
            lambda _errors: _process_payload(),
            {"returncode": 1, "lines": []},
        ),
        (
            "browser_workers",
            "browser_worker",
            lambda _errors: _worker_payload("browser", view),
            {"workers": [], "has_more": True},
        ),
        (
            "gui_workers",
            "gui_worker",
            lambda _errors: _worker_payload("gui", view),
            {"workers": [], "has_more": True},
        ),
    ]
    source_order = [
        "attention",
        "checkouts",
        "checkout_binding_reconciliation",
        "tmux",
        "processes",
        "browser_workers",
        "gui_workers",
    ]

    with ThreadPoolExecutor(
        max_workers=min(CURRENT_WORK_MAX_PARALLEL_SOURCES, len(independent_sources)),
        thread_name_prefix="grabowski-current-work",
    ) as executor:
        futures = {
            source: executor.submit(
                _collect_independent_source,
                source,
                capability,
                loader,
                default,
                admitted,
            )
            for source, capability, loader, default in independent_sources
        }

        # Resource leases determine which exact task lifecycles must be retained,
        # so this dependency stays ordered while independent sources overlap it.
        resources_payload = _attempt_source(
            "resources",
            "resource_lease",
            _resources_payload,
            source_errors,
            {"leases": [], "count": 0, "truncated": True},
            admitted,
        )
        lease_task_ids, lease_task_ids_truncated = _task_lease_ids(resources_payload)
        tasks_payload = _attempt_source(
            "tasks",
            "durable_job",
            lambda: _task_payload(
                view,
                lease_task_ids,
                required_ids_truncated=lease_task_ids_truncated,
            ),
            source_errors,
            {"tasks": [], "pagination": {"has_more": True}},
            admitted,
        )

        # Checkout inventory and binding reconciliation share checkout-binding
        # storage. Keep that pair ordered while still overlapping it with the
        # other independent read surfaces.
        independent_results = {
            "checkouts": futures["checkouts"].result(),
        }
        reconciliation_future = executor.submit(
            _collect_independent_source,
            "checkout_binding_reconciliation",
            "git_cli",
            lambda _errors: _reconciliation_payload(repository_filters),
            {
                "bindings": [],
                "pagination": {"has_more": True},
                "total_count": 0,
            },
            admitted,
        )
        for source, future in futures.items():
            if source == "checkouts":
                continue
            independent_results[source] = future.result()
        independent_results["checkout_binding_reconciliation"] = (
            reconciliation_future.result()
        )

        reconciliation_payload_for_attention = independent_results[
            "checkout_binding_reconciliation"
        ][0]
        current_work_task_ids = (
            _current_work_attention_task_ids(
                tasks_payload,
                resources_payload,
                reconciliation_payload_for_attention,
                lease_task_ids=lease_task_ids,
                lease_task_ids_truncated=lease_task_ids_truncated,
            )
            if view == "current"
            else None
        )
        # Attention is collected last so orphan suppression is bound to the same
        # complete task/lease/exact-checkout presence evidence used by current_work.
        attention_loader = (
            (lambda _errors: _attention_payload(view))
            if current_work_task_ids is None
            else (
                lambda _errors: _attention_payload(
                    view,
                    current_work_task_ids=current_work_task_ids,
                )
            )
        )
        independent_results["attention"] = _collect_independent_source(
            "attention",
            "durable_job",
            attention_loader,
            {"records": [], "pagination": {"has_more": True}},
            admitted,
        )

    independent_payloads: dict[str, Any] = {}
    for source in source_order:
        payload, errors = independent_results[source]
        independent_payloads[source] = payload
        source_errors.extend(errors)

    attention_payload = independent_payloads["attention"]
    checkout_payloads = independent_payloads["checkouts"]
    reconciliation_payload = independent_payloads["checkout_binding_reconciliation"]
    tmux_payload = independent_payloads["tmux"]
    process_payload = independent_payloads["processes"]
    browser_payload = independent_payloads["browser_workers"]
    gui_payload = independent_payloads["gui_workers"]

    snapshot = current_work.build_current_work_projection(
        tasks_payload=tasks_payload,
        attention_payload=attention_payload,
        resources_payload=resources_payload,
        checkout_payloads=checkout_payloads,
        repository_filters=repository_filters,
        tmux_payload=tmux_payload,
        process_payload=process_payload,
        browser_payload=browser_payload,
        gui_payload=gui_payload,
        source_errors=source_errors,
        generated_at_unix=int(time.time()),
        reconciliation_payload=reconciliation_payload,
        view=view,
        limit=limit,
        freeze=True,
    )
    payload = _pinned_page(snapshot, limit, cursor, admitted=tuple(sorted(set(admitted))))
    return _compact_current_work(payload) if compact else payload
