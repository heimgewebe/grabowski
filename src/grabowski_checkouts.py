from __future__ import annotations

from contextlib import ExitStack, closing, contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import time
import urllib.parse
import uuid
from typing import Any, Iterable, Iterator, Mapping

import grabowski_audit_query as audit_query
import grabowski_mcp as base
import grabowski_physical_checkout as physical_checkout
import grabowski_resources as resources
import grabowski_sqlite_store as sqlite_store
import grabowski_tasks as tasks
import grabowski_transport_roundtrip as transport_roundtrip
try:
    import grabowski_operator_core as operator
except ModuleNotFoundError:
    import grabowski_operator as operator


mcp = operator.mcp
READ_ONLY = operator.READ_ONLY
MUTATING = operator.MUTATING
CHECKOUT_DB = Path(
    os.environ.get(
        "GRABOWSKI_CHECKOUT_DB",
        str(operator.STATE_DIR / "checkouts.sqlite3"),
    )
).expanduser()
ARCHIVE_ROOT = Path(
    os.environ.get(
        "GRABOWSKI_CHECKOUT_ARCHIVE_ROOT",
        str(operator.STATE_DIR / "checkout-archives"),
    )
).expanduser()
ARCHIVE_REF_ROOT = "refs/grabowski/checkouts"
CHECKOUT_LOCK = Path(
    os.environ.get(
        "GRABOWSKI_CHECKOUT_LOCK",
        str(operator.STATE_DIR / "checkouts.lock"),
    )
).expanduser()
CHECKOUT_OPERATION_LOCK_POLL_SECONDS = 0.05
AUTO_SOURCE_CLEANUP_ACTIVITY_LOCK = (
    Path.home() / ".local/state/grabowski/runtime-deploy-schedule.lock"
)
DRY_RUN_TTL_SECONDS = 15 * 60
OPERATION_LEASE_TTL_SECONDS = 10 * 60
OWNER_HANDOFF_PREVIEW_TTL_SECONDS = 5 * 60
OWNER_HANDOFF_CONFIRMATION = "align-checkout-owner-bindings"
BINDING_IDENTITY_REBIND_PREVIEW_TTL_SECONDS = 5 * 60
BINDING_IDENTITY_REBIND_CONFIRMATION = "rebind-checkout-lifecycle-identity"
MAX_RETENTION_SECONDS = 365 * 24 * 60 * 60
# Compatibility telemetry remains in schema 2; cleanup itself is immediately eligible.
CHECKOUT_CLEANUP_GRACE_SECONDS = 0
CLEANUP_PLAN_SCHEMA_VERSION = 3
CLEANUP_PLAN_HASH_EXCLUDED_FIELDS = (
    "archive_age_seconds",
    "remote_secured",
    "remote_secured_refs",
)
ACTIVE_CHECKOUT_LIMIT_ENV = "GRABOWSKI_MAX_ACTIVE_CHECKOUTS_PER_REPO"
DEFAULT_MAX_ACTIVE_CHECKOUTS_PER_REPO = 16
MIN_CONFIGURABLE_ACTIVE_CHECKOUTS_PER_REPO = 16
MAX_CONFIGURABLE_ACTIVE_CHECKOUTS_PER_REPO = 256
ACTIVE_CHECKOUT_LIMITING_REASON = "configured-per-repository-active-checkout-cap"
MAX_COMPLETED_RETAINED_CHECKOUTS_PER_REPO = 4
LIFECYCLE_PHASES = frozenset(
    {"active", "completed_retained", "archived", "externally_terminal_missing"}
)
TERMINAL_RECONCILIATION_SCHEMA_VERSION = 1
TERMINAL_RECONCILIATION_PREVIEW_TTL_SECONDS = 15 * 60
TERMINAL_RECONCILIATION_CONFIRMATION = "record-external-terminal-missing"
TERMINAL_EVIDENCE_SOURCE_KINDS = frozenset({"bureau_task", "operator_obligation", "thread_focus", "github_issue", "work_lane"})
ARTIFACT_CLASS_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
SOURCE_KIND_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}\Z")
SOURCE_ID_RE = re.compile(r"[^\x00-\x1f\x7f]{1,256}\Z")
OWNER_RE = re.compile(r"[A-Za-z0-9._:@-]{1,128}\Z")
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
GIT_OBJECT_RE = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
ARCHIVE_ID_RE = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}\Z")
PLAN_ID_RE = re.compile(r"[0-9a-f]{24}\Z")
DEFAULT_GIT_READ_TIMEOUT_SECONDS = 30.0
MIN_GIT_READ_TIMEOUT_SECONDS = 0.1
MAX_GIT_READ_TIMEOUT_SECONDS = 30.0
MAX_INVENTORY_PROBE_ERRORS = 32
MAX_ACTIVE_CAPACITY_PATH_OBSERVATIONS = 64


def _configured_active_checkout_limit(
    environment: Mapping[str, str] | None = None,
) -> int:
    source = os.environ if environment is None else environment
    raw = source.get(ACTIVE_CHECKOUT_LIMIT_ENV)
    if raw is None:
        return DEFAULT_MAX_ACTIVE_CHECKOUTS_PER_REPO
    if (
        not isinstance(raw, str)
        or not raw
        or raw != raw.strip()
        or re.fullmatch(r"[0-9]+", raw) is None
    ):
        raise ValueError(
            f"{ACTIVE_CHECKOUT_LIMIT_ENV} must be a canonical positive integer"
        )
    value = int(raw)
    if not (
        MIN_CONFIGURABLE_ACTIVE_CHECKOUTS_PER_REPO
        <= value
        <= MAX_CONFIGURABLE_ACTIVE_CHECKOUTS_PER_REPO
    ):
        raise ValueError(
            f"{ACTIVE_CHECKOUT_LIMIT_ENV} must be between "
            f"{MIN_CONFIGURABLE_ACTIVE_CHECKOUTS_PER_REPO} and "
            f"{MAX_CONFIGURABLE_ACTIVE_CHECKOUTS_PER_REPO}"
        )
    return value


MAX_ACTIVE_CHECKOUTS_PER_REPO = _configured_active_checkout_limit()


def _git_timeout_seconds(value: int | float) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(float(value))
        or not MIN_GIT_READ_TIMEOUT_SECONDS
        <= float(value)
        <= MAX_GIT_READ_TIMEOUT_SECONDS
    ):
        raise ValueError(
            "git_timeout_seconds must be a finite number between "
            f"{MIN_GIT_READ_TIMEOUT_SECONDS:g} and "
            f"{MAX_GIT_READ_TIMEOUT_SECONDS:g}"
        )
    return float(value)


def _observation_budget_seconds(value: int | float | None) -> float | None:
    if value is None:
        return None
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(float(value))
        or not 0.1 <= float(value) <= 120.0
    ):
        raise ValueError(
            "observation_budget_seconds must be null or a finite number "
            "between 0.1 and 120"
        )
    return float(value)


def _max_inventory_worktrees(value: int | None) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 1000:
        raise ValueError("max_worktrees must be null or an integer between 1 and 1000")
    return value


def _now() -> int:
    return int(time.time())


def _utc_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _validate_sha256(value: str, label: str = "sha256") -> str:
    if not isinstance(value, str) or SHA256_RE.fullmatch(value) is None:
        raise ValueError(f"{label} must be a lowercase SHA-256 hex digest")
    return value


def _validate_git_object_id(value: str, label: str = "object_id") -> str:
    if not isinstance(value, str) or GIT_OBJECT_RE.fullmatch(value) is None:
        raise ValueError(f"{label} must be a lowercase Git object id")
    return value


def _owner(value: str) -> str:
    if not isinstance(value, str) or OWNER_RE.fullmatch(value) is None:
        raise ValueError("owner_id must match [A-Za-z0-9._:@-]{1,128}")
    return value


def _purpose(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("purpose must be text")
    normalized = value.strip()
    if not normalized or len(normalized.encode("utf-8")) > 512 or "\x00" in normalized:
        raise ValueError("purpose is empty, too large or contains NUL")
    return normalized


def _artifact_class(value: str) -> str:
    if not isinstance(value, str) or ARTIFACT_CLASS_RE.fullmatch(value) is None:
        raise ValueError("artifact_class must be a safe non-empty identifier")
    return value


def _source_binding(source_kind: str, source_id: str) -> tuple[str, str]:
    if not isinstance(source_kind, str) or SOURCE_KIND_RE.fullmatch(source_kind) is None:
        raise ValueError("source_kind must be a safe non-empty identifier")
    if not isinstance(source_id, str) or SOURCE_ID_RE.fullmatch(source_id) is None:
        raise ValueError("source_id must be non-empty, bounded text without NUL")
    normalized = source_id.strip()
    if not normalized or normalized != source_id:
        raise ValueError("source_id must be trimmed non-empty text")
    return source_kind, normalized


def _lifecycle_phase(value: str) -> str:
    if value not in LIFECYCLE_PHASES:
        raise ValueError(f"lifecycle phase must be one of {sorted(LIFECYCLE_PHASES)}")
    return value


def _retention_until_at(value: int, validated_at_unix: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("retention_until_unix must be an integer timestamp")
    if not isinstance(validated_at_unix, int) or isinstance(validated_at_unix, bool):
        raise ValueError("retention validation timestamp must be an integer")
    if value <= validated_at_unix:
        raise ValueError("retention_until_unix must be in the future")
    if value - validated_at_unix > MAX_RETENTION_SECONDS:
        raise ValueError("retention_until_unix is too far in the future")
    return value


def _retention_until(value: int) -> int:
    return _retention_until_at(value, _now())


def _validate_archive_id(value: str) -> str:
    if not isinstance(value, str) or ARCHIVE_ID_RE.fullmatch(value) is None:
        raise ValueError("Invalid archive id")
    return value


def _validate_plan_id(value: str) -> str:
    if not isinstance(value, str) or PLAN_ID_RE.fullmatch(value) is None:
        raise ValueError("Invalid cleanup plan id")
    return value


def _path_inside(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _paths_related(first: Path, second: Path) -> bool:
    return _path_inside(first, second) or _path_inside(second, first)


def _path_inside_any(path: Path, roots: Iterable[Path]) -> bool:
    """Return true only when path is equal to or below one coordination root."""
    return any(_path_inside(path, root) for root in roots)


def _safe_path(raw: str | Path, *, must_exist: bool) -> Path:
    path = Path(raw).expanduser()
    if not path.is_absolute():
        raise ValueError("Path must be absolute")
    return path.resolve(strict=must_exist)


class CheckoutPhysicalIdentityPreconditionError(RuntimeError):
    """Physical checkout identity failed before the destructive Git mutation."""


def _verify_expected_physical_checkout_identity(
    checkout: Path, expected: dict[str, Any]
) -> dict[str, Any]:
    root = expected.get("root") if isinstance(expected, dict) else None
    if not isinstance(root, dict) or root.get("path") != str(checkout):
        raise CheckoutPhysicalIdentityPreconditionError(
            "Checkout physical identity precondition does not belong to checkout path"
        )
    try:
        return physical_checkout.verify_physical_checkout_identity(expected)
    except physical_checkout.PhysicalCheckoutIdentityError as exc:
        raise CheckoutPhysicalIdentityPreconditionError(
            f"Checkout physical identity precondition failed: {exc}"
        ) from exc


def _resolve_repo(raw: str | Path) -> Path:
    repo = _safe_path(raw, must_exist=True)
    if not repo.is_dir():
        raise ValueError(f"Repository path is not a directory: {repo}")
    if (
        repo == operator.EVIDENCE_ROOT or operator.EVIDENCE_ROOT in repo.parents
    ) and not operator._trusted_owner_mode():
        raise PermissionError("Git checkout lifecycle may not mutate immutable evidence.")
    return repo


def _reject_evidence_checkout(path: Path) -> None:
    if (
        path == operator.EVIDENCE_ROOT or operator.EVIDENCE_ROOT in path.parents
    ) and not operator._trusted_owner_mode():
        raise PermissionError("Checkout lifecycle may not target immutable evidence.")


def _git_read(
    repo: Path,
    arguments: list[str],
    *,
    check: bool = True,
    timeout_seconds: int | float = DEFAULT_GIT_READ_TIMEOUT_SECONDS,
) -> subprocess.CompletedProcess[str]:
    timeout_value = _git_timeout_seconds(timeout_seconds)
    completed = subprocess.run(
        ["git", "-C", str(repo), *arguments],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout_value,
        env=operator._safe_environment(),
    )
    if check and completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()
        raise RuntimeError(detail or f"git {' '.join(arguments)} failed")
    return completed


@contextmanager
def _operation_lock(
    *,
    deadline_monotonic: float | None = None,
):
    parent = CHECKOUT_LOCK.parent
    if parent.is_symlink():
        raise PermissionError(f"Checkout lock directory may not be a symlink: {parent}")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if CHECKOUT_LOCK.is_symlink():
        raise PermissionError(f"Checkout lock may not be a symlink: {CHECKOUT_LOCK}")
    descriptor = os.open(CHECKOUT_LOCK, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    locked = False
    try:
        if deadline_monotonic is None:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            locked = True
        else:
            if (
                isinstance(deadline_monotonic, bool)
                or not isinstance(deadline_monotonic, (int, float))
                or not (0 < float(deadline_monotonic) < float("inf"))
            ):
                raise ValueError("deadline_monotonic must be a finite positive monotonic timestamp")
            deadline = float(deadline_monotonic)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError("Checkout operation lock deadline exceeded")
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                except BlockingIOError:
                    time.sleep(
                        min(CHECKOUT_OPERATION_LOCK_POLL_SECONDS, remaining)
                    )
                    continue
                if time.monotonic() >= deadline:
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
                    locked = False
                    raise RuntimeError("Checkout operation lock deadline exceeded")
                break
        yield
    finally:
        if locked:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def _git_mutate(
    repo: Path,
    arguments: list[str],
    *,
    timeout_seconds: int = 60,
    expected_physical_identity: dict[str, Any] | None = None,
    expected_physical_checkout: Path | None = None,
) -> dict[str, Any]:
    if (expected_physical_identity is None) != (expected_physical_checkout is None):
        raise ValueError(
            "expected_physical_identity and expected_physical_checkout must be supplied together"
        )
    with _operation_lock():
        if expected_physical_identity is not None:
            assert expected_physical_checkout is not None
            _verify_expected_physical_checkout_identity(
                expected_physical_checkout, expected_physical_identity
            )
        result = operator._run(
            ["git", "-C", str(repo), *arguments],
            cwd=repo,
            timeout_seconds=timeout_seconds,
            max_output_bytes=operator.MAX_OUTPUT_BYTES,
        )
    if result["returncode"] != 0:
        raise RuntimeError(result["stderr"] or result["stdout"] or "git command failed")
    return result


def _git_common_dir(
    repo: Path,
    *,
    timeout_seconds: int | float = DEFAULT_GIT_READ_TIMEOUT_SECONDS,
) -> Path:
    raw = _git_read(
        repo,
        ["rev-parse", "--git-common-dir"],
        timeout_seconds=timeout_seconds,
    ).stdout.strip()
    path = Path(raw)
    if not path.is_absolute():
        path = repo / path
    return path.resolve(strict=True)


def _git_top_level(
    repo: Path,
    *,
    timeout_seconds: int | float = DEFAULT_GIT_READ_TIMEOUT_SECONDS,
) -> Path:
    raw = _git_read(
        repo,
        ["rev-parse", "--show-toplevel"],
        timeout_seconds=timeout_seconds,
    ).stdout.strip()
    return Path(raw).resolve(strict=True)


def _checkout_key(common_dir: Path, checkout_path: Path) -> str:
    material = f"{common_dir}\0{checkout_path}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def _database() -> sqlite3.Connection:
    parent = CHECKOUT_DB.parent
    if parent.is_symlink():
        raise PermissionError(f"Checkout state directory may not be a symlink: {parent}")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if CHECKOUT_DB.is_symlink():
        raise PermissionError(f"Checkout database may not be a symlink: {CHECKOUT_DB}")
    connection = sqlite3.connect(CHECKOUT_DB, timeout=10)
    try:
        return _initialize_checkout_database_connection(connection)
    except BaseException:
        # _database() has not returned: caller-side closing() cannot run.
        connection.close()
        raise


def _initialize_checkout_database_connection(
    connection: sqlite3.Connection,
) -> sqlite3.Connection:
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA synchronous=FULL")
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS metadata (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS retention (
            checkout_key TEXT PRIMARY KEY,
            repo_common_dir TEXT NOT NULL,
            repo_path TEXT NOT NULL,
            checkout_path TEXT NOT NULL,
            owner_id TEXT NOT NULL,
            purpose TEXT NOT NULL,
            retention_until_unix INTEGER NOT NULL,
            expected_head TEXT,
            expected_branch TEXT,
            created_at_unix INTEGER NOT NULL,
            updated_at_unix INTEGER NOT NULL
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS lifecycle_bindings (
            checkout_key TEXT PRIMARY KEY,
            repo_common_dir TEXT NOT NULL,
            repo_path TEXT NOT NULL,
            checkout_path TEXT NOT NULL,
            owner_id TEXT NOT NULL,
            purpose TEXT NOT NULL,
            source_kind TEXT NOT NULL,
            source_id TEXT NOT NULL,
            artifact_class TEXT NOT NULL,
            phase TEXT NOT NULL,
            retention_until_unix INTEGER NOT NULL,
            expected_head TEXT,
            expected_branch TEXT,
            created_at_unix INTEGER NOT NULL,
            updated_at_unix INTEGER NOT NULL,
            terminal_at_unix INTEGER,
            archived_at_unix INTEGER
        )
        """
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS lifecycle_repo_phase_idx "
        "ON lifecycle_bindings(repo_common_dir, phase, retention_until_unix)"
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS archives (
            archive_id TEXT PRIMARY KEY,
            checkout_key TEXT NOT NULL,
            repo_common_dir TEXT NOT NULL,
            repo_path TEXT NOT NULL,
            checkout_path TEXT NOT NULL,
            head TEXT NOT NULL,
            branch TEXT,
            owner_id TEXT NOT NULL,
            purpose TEXT NOT NULL,
            retention_until_unix INTEGER NOT NULL,
            recovery_refs_json TEXT NOT NULL,
            manifest_path TEXT NOT NULL,
            created_at_unix INTEGER NOT NULL,
            cleaned_at_unix INTEGER,
            cleanup_plan_id TEXT
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS dry_runs (
            plan_id TEXT PRIMARY KEY,
            archive_id TEXT NOT NULL,
            checkout_key TEXT NOT NULL,
            owner_id TEXT NOT NULL,
            plan_sha256 TEXT NOT NULL,
            plan_json TEXT NOT NULL,
            created_at_unix INTEGER NOT NULL,
            expires_at_unix INTEGER NOT NULL,
            applied_at_unix INTEGER
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS terminal_reconciliations (
            checkout_key TEXT PRIMARY KEY,
            owner_id TEXT NOT NULL,
            binding_before_sha256 TEXT NOT NULL,
            retention_sha256 TEXT NOT NULL,
            source_evidence_json TEXT NOT NULL,
            source_evidence_sha256 TEXT NOT NULL,
            preview_sha256 TEXT NOT NULL,
            preview_created_at_unix INTEGER NOT NULL,
            applied_at_unix INTEGER NOT NULL,
            receipt_json TEXT NOT NULL,
            receipt_sha256 TEXT NOT NULL
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS operation_uncertainty (
            fence_id TEXT PRIMARY KEY,
            checkout_key TEXT NOT NULL,
            owner_id TEXT NOT NULL,
            lease_owner_id TEXT NOT NULL,
            operation TEXT NOT NULL,
            operation_id TEXT NOT NULL,
            resource_keys_json TEXT NOT NULL,
            evidence_json TEXT NOT NULL,
            evidence_sha256 TEXT NOT NULL,
            created_at_unix INTEGER NOT NULL,
            cleared_at_unix INTEGER,
            clearance_json TEXT,
            clearance_sha256 TEXT,
            UNIQUE(operation, operation_id)
        )
        """
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS operation_uncertainty_active_idx "
        "ON operation_uncertainty(cleared_at_unix, checkout_key)"
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS operation_uncertainty_intents (
            fence_id TEXT NOT NULL,
            intent_kind TEXT NOT NULL,
            intent_json TEXT NOT NULL,
            intent_sha256 TEXT NOT NULL,
            created_at_unix INTEGER NOT NULL,
            PRIMARY KEY(fence_id, intent_kind)
        )
        """
    )
    current = connection.execute(
        "SELECT value FROM metadata WHERE key='schema_version'"
    ).fetchone()
    if current is None:
        connection.execute(
            "INSERT INTO metadata(key, value) VALUES('schema_version', '1')"
        )
    elif current["value"] != "1":
        raise RuntimeError("Unsupported checkout database schema")
    connection.commit()
    os.chmod(CHECKOUT_DB, 0o600)
    return connection


# Only public checkout inventory enters this strict mode.  Lifecycle writers
# and separately governed internal status readers retain WAL-aware semantics.
_INVENTORY_READ_ONLY_STACK: ContextVar[ExitStack | None] = ContextVar(
    "checkout_inventory_read_only_sqlite", default=None
)


@contextmanager
def _strict_inventory_readonly_scope() -> Iterator[None]:
    with ExitStack() as stack:
        token = _INVENTORY_READ_ONLY_STACK.set(stack)
        try:
            yield
        finally:
            _INVENTORY_READ_ONLY_STACK.reset(token)


def _finish_inventory_readonly_snapshot() -> None:
    """Validate and release captured SQL rows before slow Git observation.

    The strict reader pins DB/WAL identity only while fetching lifecycle and
    lease rows. Holding those pins across hundreds of Git probes incorrectly
    fails ordinary concurrent SQLite commits after the rows were captured.
    """
    stack = _INVENTORY_READ_ONLY_STACK.get()
    if stack is not None:
        stack.pop_all().close()


def _readonly_connection(path: Path) -> sqlite3.Connection | None:
    stack = _INVENTORY_READ_ONLY_STACK.get()
    if not path.exists():
        if stack is not None:
            raise RuntimeError("Strict read-only snapshot unavailable: SQLite database is absent")
        return None
    if path.is_symlink():
        raise PermissionError(f"SQLite database may not be a symlink: {path}")
    if stack is not None:
        # SQLite mode=ro can mutate an existing SHM read mark. The admission
        # capability belongs to the observed store, not the checkout caller.
        if path == tasks.TASK_DB:
            wal_mutation_admission = lambda: operator._require_operator_mutation(
                "durable_job"
            )
        else:
            wal_mutation_admission = lambda: operator._require_operator_mutation(
                "resource_lease"
            )
        # Pin the existing WAL transaction when both private sidecars exist.
        # Missing/unsafe sidecars fail closed without creating SHM.
        return stack.enter_context(
            sqlite_store.inventory_coherent_readonly_sqlite(
                path,
                temporary_prefix="unused-checkout-inventory-readonly.",
                error_type=RuntimeError,
                message="Strict read-only checkout inventory changed",
                wal_mutation_admission=wal_mutation_admission,
            )
        )
    resolved = path.resolve(strict=True)
    uri = "file:" + urllib.parse.quote(str(resolved)) + "?mode=ro"
    connection = sqlite3.connect(uri, uri=True, timeout=5)
    connection.row_factory = sqlite3.Row
    return connection


def _retention_public(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    record = dict(row)
    return {
        "checkout_key": record["checkout_key"],
        "repo_common_dir": record["repo_common_dir"],
        "repo_path": record["repo_path"],
        "checkout_path": record["checkout_path"],
        "owner_id": record["owner_id"],
        "purpose": record["purpose"],
        "retention_until_unix": record["retention_until_unix"],
        "expected_head": record["expected_head"],
        "expected_branch": record["expected_branch"],
        "created_at_unix": record["created_at_unix"],
        "updated_at_unix": record["updated_at_unix"],
    }


def _archive_public(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    record = dict(row)
    return {
        "archive_id": record["archive_id"],
        "checkout_key": record["checkout_key"],
        "repo_common_dir": record["repo_common_dir"],
        "repo_path": record["repo_path"],
        "checkout_path": record["checkout_path"],
        "head": record["head"],
        "branch": record["branch"],
        "owner_id": record["owner_id"],
        "purpose": record["purpose"],
        "retention_until_unix": record["retention_until_unix"],
        "recovery_refs": json.loads(record["recovery_refs_json"]),
        "manifest_path": record["manifest_path"],
        "created_at_unix": record["created_at_unix"],
        "cleaned_at_unix": record["cleaned_at_unix"],
        "cleanup_plan_id": record["cleanup_plan_id"],
    }


def _lifecycle_public(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    record = dict(row)
    return {
        "checkout_key": record["checkout_key"],
        "repo_common_dir": record["repo_common_dir"],
        "repo_path": record["repo_path"],
        "checkout_path": record["checkout_path"],
        "owner_id": record["owner_id"],
        "purpose": record["purpose"],
        "source": {"kind": record["source_kind"], "id": record["source_id"]},
        "artifact_class": record["artifact_class"],
        "phase": record["phase"],
        "retention_until_unix": record["retention_until_unix"],
        "expected_head": record["expected_head"],
        "expected_branch": record["expected_branch"],
        "created_at_unix": record["created_at_unix"],
        "updated_at_unix": record["updated_at_unix"],
        "terminal_at_unix": record["terminal_at_unix"],
        "archived_at_unix": record["archived_at_unix"],
    }


def _lifecycle_bindings(
    keys: Iterable[str], *, connection: sqlite3.Connection | None = None,
) -> dict[str, dict[str, Any]]:
    wanted = sorted(set(keys))
    if not wanted:
        return {}
    owns_connection = connection is None
    if owns_connection:
        connection = _readonly_connection(CHECKOUT_DB)
    if connection is None:
        return {}
    try:
        rows = connection.execute(
            f"SELECT * FROM lifecycle_bindings WHERE checkout_key IN ({','.join('?' for _ in wanted)})",
            wanted,
        ).fetchall()
    except sqlite3.OperationalError:
        return {}
    finally:
        if owns_connection:
            connection.close()
    return {row["checkout_key"]: _lifecycle_public(row) for row in rows}


def _strict_lifecycle_binding(
    checkout_key: str, *, write_free: bool = False,
) -> dict[str, Any] | None:
    """Read one binding without collapsing SQLite failures into legacy absence.

    Review admission uses an immutable or bounded private snapshot, never the
    native WAL reader which can create SHM or update read marks. A checkpointed
    empty WAL retains the strict immutable fast path; committed nonempty WAL
    frames are read from a verified copy, never ignored.
    Internal lifecycle operations retain their existing WAL-aware contract.
    """
    with ExitStack() as stack:
        if write_free:
            if CHECKOUT_DB.is_symlink():
                raise PermissionError("Checkout database may not be a symlink")
            if not CHECKOUT_DB.exists():
                return None
            wal = Path(str(CHECKOUT_DB) + "-wal")
            copy_wal = wal.is_file() and not wal.is_symlink() and wal.stat().st_size > 0
            connection = stack.enter_context(sqlite_store.inventory_readonly_sqlite(
                CHECKOUT_DB,
                temporary_prefix="review-checkout-readonly.",
                error_type=RuntimeError,
                message="Review checkout lifecycle snapshot changed",
                allow_wal_copy=copy_wal,
                max_copy_bytes=64 * 1024 * 1024,
                allow_checkpointed_empty_wal=True,
            ))
        else:
            connection = _readonly_connection(CHECKOUT_DB)
            if connection is None:
                return None
            stack.enter_context(closing(connection))
        table = connection.execute(
            "SELECT 1 FROM sqlite_master "
            "WHERE type='table' AND name='lifecycle_bindings'"
        ).fetchone()
        if table is None:
            return None
        row = connection.execute(
            "SELECT * FROM lifecycle_bindings WHERE checkout_key=?",
            (checkout_key,),
        ).fetchone()
        return None if row is None else _lifecycle_public(row)


def _phase_limit(phase: str) -> int:
    normalized = _lifecycle_phase(phase)
    if normalized == "active":
        return MAX_ACTIVE_CHECKOUTS_PER_REPO
    if normalized == "completed_retained":
        return MAX_COMPLETED_RETAINED_CHECKOUTS_PER_REPO
    raise ValueError("archived checkouts do not consume an active retention limit")


def _phase_count(
    connection: sqlite3.Connection,
    *,
    repo_common_dir: Path,
    phase: str,
    exclude_checkout_key: str,
) -> int:
    row = connection.execute(
        """
        SELECT count(*) AS total
        FROM lifecycle_bindings
        WHERE repo_common_dir=? AND phase=? AND checkout_key<>?
        """,
        (str(repo_common_dir), phase, exclude_checkout_key),
    ).fetchone()
    return int(row["total"] if row is not None else 0)



def _live_checkout_lease_keys(*, now: int) -> dict[str, str]:
    """Observe exact live checkout path/branch lease keys, never generic owner activity.

    An owner may preserve multiple historical checkouts while writing to one.
    Counting every checkout with that owner would incorrectly block new work.
    """
    if not resources.RESOURCE_DB.exists():
        return {}

    def read_once() -> dict[str, str]:
        with resources._resource_readonly_snapshot() as resource_connection:
            rows = resource_connection.execute(
                "SELECT resource_key, owner_id FROM leases WHERE expires_at_unix>?",
                (now,),
            ).fetchall()
        return {str(row["resource_key"]): str(row["owner_id"]) for row in rows}

    # Resource-store WAL creation/checkpoint can turn over two sidecars while
    # an inventory starts. Reopen the entire read, never combine partial rows.
    # Persistent churn still propagates to the caller as an explicit partial.
    for attempt in range(3):
        try:
            return read_once()
        except resources.ResourceSchemaInventoryChanged:
            if attempt == 2:
                raise
            time.sleep(0.04 * (attempt + 1))


def _active_lifecycle_consumes_capacity(
    lifecycle: sqlite3.Row,
    *,
    now: int,
    live_leases: Mapping[str, str] | None = None,
) -> bool:
    """Count only resources bound to this checkout, not another lane of its owner."""
    leases = _live_checkout_lease_keys(now=now) if live_leases is None else live_leases
    owner = str(lifecycle["owner_id"])
    path_key = f"path:{lifecycle['checkout_path']}"
    branch = lifecycle["expected_branch"]
    branch_key = (
        f"repo:{lifecycle['repo_path']}:branch:{branch}"
        if isinstance(branch, str) and branch
        else None
    )
    return leases.get(path_key) == owner or (
        branch_key is not None and leases.get(branch_key) == owner
    )


def _active_creation_count(
    connection: sqlite3.Connection,
    *,
    repo_common_dir: Path,
    exclude_checkout_key: str,
    now: int,
    live_leases: Mapping[str, str] | None = None,
) -> int:
    """Count distinct checkout identities with exact, live execution leases."""
    leases = _live_checkout_lease_keys(now=now) if live_leases is None else live_leases
    rows = connection.execute(
        """
        SELECT owner_id, repo_path, checkout_path, expected_branch
        FROM lifecycle_bindings
        WHERE repo_common_dir=? AND phase='active' AND checkout_key<>?
        """,
        (str(repo_common_dir), exclude_checkout_key),
    ).fetchall()
    return sum(
        1 for row in rows
        if _active_lifecycle_consumes_capacity(row, now=now, live_leases=leases)
    )


def _active_capacity_projection_from_connection(
    connection: sqlite3.Connection,
    *,
    repo_common_dir: Path,
    now: int,
    max_path_observations: int = MAX_ACTIVE_CAPACITY_PATH_OBSERVATIONS,
    deadline_monotonic: float | None = None,
) -> dict[str, Any]:
    """Project exact slot use plus bounded, non-authorizing path telemetry."""
    if (
        isinstance(max_path_observations, bool)
        or not isinstance(max_path_observations, int)
        or not 0 <= max_path_observations <= MAX_ACTIVE_CAPACITY_PATH_OBSERVATIONS
    ):
        raise ValueError(
            "max_path_observations must be between 0 and "
            f"{MAX_ACTIVE_CAPACITY_PATH_OBSERVATIONS}"
        )
    rows = connection.execute(
        """
        SELECT checkout_path, repo_path, expected_branch, owner_id, retention_until_unix
        FROM lifecycle_bindings
        WHERE repo_common_dir=? AND phase='active'
        ORDER BY checkout_path ASC
        """,
        (str(repo_common_dir),),
    ).fetchall()
    live_leases = _live_checkout_lease_keys(now=now)
    live_reserved = sum(
        1 for row in rows
        if _active_lifecycle_consumes_capacity(row, now=now, live_leases=live_leases)
    )
    unexpired = sum(
        1 for row in rows if int(row["retention_until_unix"]) > now
    )
    expired_rows = [
        row for row in rows if int(row["retention_until_unix"]) <= now
    ]
    expired_present = 0
    expired_missing = 0
    expired_unobservable = 0
    path_observations_attempted = 0
    for row in expired_rows:
        if path_observations_attempted >= max_path_observations:
            break
        if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
            break
        path_observations_attempted += 1
        try:
            Path(str(row["checkout_path"])).lstat()
        except FileNotFoundError:
            expired_missing += 1
        except OSError:
            expired_unobservable += 1
        else:
            expired_present += 1
    classified_expired = (
        expired_present + expired_missing + expired_unobservable
    )
    expired_unclassified = len(expired_rows) - classified_expired
    classification_complete = expired_unclassified == 0
    limit = _phase_limit("active")
    used = live_reserved
    does_not_establish = [
        "checkout_terminality",
        "checkout_cleanup_eligibility",
        "checkout_path_reuse_authority",
        "branch_reuse_authority",
        "dirty_state_safety",
    ]
    if not classification_complete:
        does_not_establish.append("complete_expired_path_presence")
    return {
        "available": True,
        "configured_limit": limit,
        "effective_capacity": limit,
        "used": used,
        "free": max(0, limit - used),
        "saturated": used >= limit,
        "limiting_reason": (
            ACTIVE_CHECKOUT_LIMITING_REASON if used >= limit else None
        ),
        "raw_active_rows": len(rows),
        "unexpired_active_rows": unexpired,
        "live_lease_backed_active_rows": live_reserved,
        "retained_without_live_lease_rows": sum(
            1 for row in rows
            if int(row["retention_until_unix"]) > now
            and not _active_lifecycle_consumes_capacity(
                row, now=now, live_leases=live_leases,
            )
        ),
        "expired_active_rows": len(expired_rows),
        "expired_present_active_rows": expired_present,
        "expired_missing_active_rows": expired_missing,
        "expired_unobservable_active_rows": expired_unobservable,
        "expired_unclassified_active_rows": expired_unclassified,
        "path_classification_complete": classification_complete,
        "path_observations_attempted": path_observations_attempted,
        "path_observation_limit": max_path_observations,
        "capacity_semantics": "live_checkout_path_or_branch_leases",
        "does_not_establish": does_not_establish,
    }


def _unavailable_active_capacity_projection() -> dict[str, Any]:
    return {
        "available": False,
        "configured_limit": _phase_limit("active"),
        "effective_capacity": _phase_limit("active"),
        "used": None,
        "free": None,
        "saturated": None,
        "limiting_reason": None,
        "raw_active_rows": None,
        "unexpired_active_rows": None,
        "live_lease_backed_active_rows": None,
        "retained_without_live_lease_rows": None,
        "expired_active_rows": None,
        "expired_present_active_rows": None,
        "expired_missing_active_rows": None,
        "expired_unobservable_active_rows": None,
        "expired_unclassified_active_rows": None,
        "path_classification_complete": False,
        "path_observations_attempted": 0,
        "path_observation_limit": None,
        "capacity_semantics": "live_checkout_path_or_branch_leases",
        "does_not_establish": [
            "absence_of_active_bindings",
            "checkout_terminality",
            "checkout_cleanup_eligibility",
            "checkout_path_reuse_authority",
            "branch_reuse_authority",
            "dirty_state_safety",
            "complete_expired_path_presence",
        ],
    }


def _active_capacity_projection(
    repo_common_dir: Path,
    *,
    now: int,
    max_path_observations: int = MAX_ACTIVE_CAPACITY_PATH_OBSERVATIONS,
    deadline_monotonic: float | None = None,
    connection: sqlite3.Connection | None = None,
) -> dict[str, Any]:
    """Read one repository's active capacity without creating state on absence."""
    owns_connection = connection is None
    if owns_connection:
        connection = _readonly_connection(CHECKOUT_DB)
    if connection is None:
        return _unavailable_active_capacity_projection()
    try:
        return _active_capacity_projection_from_connection(
            connection,
            repo_common_dir=repo_common_dir,
            now=now,
            max_path_observations=max_path_observations,
            deadline_monotonic=deadline_monotonic,
        )
    except sqlite3.OperationalError:
        return _unavailable_active_capacity_projection()
    finally:
        if owns_connection:
            connection.close()


def active_capacity_projection(repo: Path) -> dict[str, Any]:
    """Return current per-repository active creation capacity read-only."""
    resolved_repo = repo.expanduser().resolve(strict=True)
    common_dir = _git_common_dir(resolved_repo)
    return _active_capacity_projection(common_dir, now=_now())


def _canonical_worktree_repo_path(
    repo: Path, *, expected_common_dir: Path
) -> Path:
    """Return Git's primary worktree path for one exact repository common-dir."""
    resolved_repo = _safe_path(repo, must_exist=True)
    # For the standard primary-worktree layout, the common-dir itself already
    # identifies the canonical worktree.  Bind that structural shortcut with an
    # independent Git common-dir readback; never use the caller path as fallback.
    if (
        expected_common_dir.name == ".git"
        and resolved_repo == expected_common_dir.parent
    ):
        if _git_common_dir(resolved_repo) != expected_common_dir:
            raise RuntimeError(
                "Primary repository path does not match the expected Git common-dir"
            )
        return resolved_repo
    _, observed_common_dir, records = _worktree_records(resolved_repo)
    if observed_common_dir != expected_common_dir:
        raise RuntimeError(
            "Repository common-dir does not match the checkout lifecycle binding"
        )
    canonical_paths = {
        str(record.get("repo_path"))
        for record in records
        if isinstance(record.get("repo_path"), str) and record.get("repo_path")
    }
    if len(canonical_paths) != 1:
        raise RuntimeError(
            "Git worktree inventory does not expose one canonical repository path"
        )
    canonical = _safe_path(next(iter(canonical_paths)), must_exist=True)
    if _git_common_dir(canonical) != observed_common_dir:
        raise RuntimeError(
            "Canonical repository path does not match the observed Git common-dir"
        )
    return canonical


def _reserve_checkout_lifecycle(
    *,
    repo_common_dir: Path,
    repo_path: Path,
    checkout_path: Path,
    owner_id: str,
    purpose: str,
    source_kind: str,
    source_id: str,
    artifact_class: str,
    retention_until_unix: int,
    expected_head: str | None,
    expected_branch: str | None,
) -> dict[str, Any]:
    owner = _owner(owner_id)
    normalized_purpose = _purpose(purpose)
    source_kind, source_id = _source_binding(source_kind, source_id)
    if source_kind not in TERMINAL_EVIDENCE_SOURCE_KINDS:
        raise ValueError(
            f"source_kind={source_kind} has no immutable terminal evidence observer; "
            "managed checkout creation requires an evidence-bearing source"
        )
    artifact = _artifact_class(artifact_class)
    until = _retention_until(retention_until_unix)
    common_dir = _safe_path(repo_common_dir, must_exist=True)
    requested_repo = _resolve_repo(repo_path)
    canonical_repo = _canonical_worktree_repo_path(
        requested_repo, expected_common_dir=common_dir
    )
    checkout = _safe_path(checkout_path, must_exist=False)
    _reject_evidence_checkout(checkout)
    head = (
        _validate_git_object_id(expected_head, "expected_head")
        if expected_head is not None
        else None
    )
    branch = _expected_branch(expected_branch)
    checkout_key = _checkout_key(common_dir, checkout)
    with closing(_database()) as connection, connection:
        # Capacity and the lease snapshot must share one serialized checkout
        # admission point. A snapshot taken before BEGIN IMMEDIATE can omit
        # another lane's newly committed checkout despite seeing its lifecycle
        # row, allowing an extra active writer beyond the configured limit.
        connection.execute("BEGIN IMMEDIATE")
        now = _now()
        live_leases = _live_checkout_lease_keys(now=now)
        existing = connection.execute(
            "SELECT * FROM lifecycle_bindings WHERE checkout_key=?",
            (checkout_key,),
        ).fetchone()
        if existing is not None and existing["owner_id"] != owner:
            raise PermissionError("Checkout lifecycle binding is owned by another owner")
        if existing is not None and existing["phase"] != "active":
            raise RuntimeError("Completed or archived checkout lifecycle cannot be reopened")
        if existing is not None:
            expected_contract = (
                normalized_purpose,
                source_kind,
                source_id,
                artifact,
                head,
                branch,
            )
            observed_contract = (
                existing["purpose"],
                existing["source_kind"],
                existing["source_id"],
                existing["artifact_class"],
                existing["expected_head"],
                existing["expected_branch"],
            )
            if observed_contract != expected_contract:
                raise RuntimeError("Checkout lifecycle source or identity binding conflicts")
            if (
                existing["repo_common_dir"] != str(common_dir)
                or existing["checkout_path"] != str(checkout)
            ):
                raise RuntimeError("Checkout lifecycle repository identity binding conflicts")
            if existing["repo_path"] != str(canonical_repo):
                raise RuntimeError(
                    "Checkout lifecycle repo_path drift requires identity rebind"
                )
        count = _active_creation_count(
            connection,
            repo_common_dir=common_dir,
            exclude_checkout_key=checkout_key,
            now=now,
            live_leases=live_leases,
        )
        limit = _phase_limit("active")
        # The count excludes the candidate checkout. A returning lease cannot
        # exempt a separate 17th active writer when every other slot is full.
        if count >= limit:
            raise RuntimeError(
                f"Per-repository active checkout limit reached: active={count} limit={limit}"
            )
        created = now if existing is None else int(existing["created_at_unix"])
        connection.execute(
            """
            INSERT INTO lifecycle_bindings(
                checkout_key, repo_common_dir, repo_path, checkout_path,
                owner_id, purpose, source_kind, source_id, artifact_class,
                phase, retention_until_unix, expected_head, expected_branch,
                created_at_unix, updated_at_unix, terminal_at_unix, archived_at_unix
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, NULL, NULL)
            ON CONFLICT(checkout_key) DO UPDATE SET
                repo_common_dir=excluded.repo_common_dir,
                repo_path=excluded.repo_path,
                checkout_path=excluded.checkout_path,
                owner_id=excluded.owner_id,
                purpose=excluded.purpose,
                source_kind=excluded.source_kind,
                source_id=excluded.source_id,
                artifact_class=excluded.artifact_class,
                phase='active',
                retention_until_unix=excluded.retention_until_unix,
                expected_head=excluded.expected_head,
                expected_branch=excluded.expected_branch,
                updated_at_unix=excluded.updated_at_unix,
                terminal_at_unix=NULL,
                archived_at_unix=NULL
            """,
            (
                checkout_key,
                str(common_dir),
                str(canonical_repo),
                str(checkout),
                owner,
                normalized_purpose,
                source_kind,
                source_id,
                artifact,
                until,
                head,
                branch,
                created,
                now,
            ),
        )
        connection.commit()
        row = connection.execute(
            "SELECT * FROM lifecycle_bindings WHERE checkout_key=?",
            (checkout_key,),
        ).fetchone()
    assert row is not None
    public = _lifecycle_public(row)
    public["limit"] = {"phase": "active", "count_before": count, "maximum": limit}
    return public


def _release_checkout_lifecycle_exact(binding: dict[str, Any]) -> bool:
    required = (
        binding.get("checkout_key"),
        binding.get("owner_id"),
        binding.get("created_at_unix"),
        binding.get("updated_at_unix"),
    )
    if not isinstance(required[0], str) or not isinstance(required[1], str):
        return False
    if not all(isinstance(value, int) and not isinstance(value, bool) for value in required[2:]):
        return False
    with closing(_database()) as connection, connection:
        deleted = connection.execute(
            """
            DELETE FROM lifecycle_bindings
            WHERE checkout_key=? AND owner_id=?
              AND created_at_unix=? AND updated_at_unix=? AND phase='active'
            """,
            required,
        )
        connection.commit()
    return deleted.rowcount == 1


def _mark_checkout_completed_retained(
    *,
    checkout_key: str,
    owner_id: str,
    expected_head: str,
    expected_branch: str | None,
) -> dict[str, Any]:
    owner = _owner(owner_id)
    head = _validate_git_object_id(expected_head, "expected_head")
    branch = _expected_branch(expected_branch)
    now = _now()
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            "SELECT * FROM lifecycle_bindings WHERE checkout_key=?",
            (checkout_key,),
        ).fetchone()
        if row is None:
            raise RuntimeError("Checkout lifecycle binding is missing")
        if row["owner_id"] != owner:
            raise PermissionError("Checkout lifecycle binding is owned by another owner")
        if row["expected_branch"] != branch:
            raise RuntimeError("Checkout branch changed before lifecycle completion")
        if row["phase"] == "completed_retained":
            if row["expected_head"] != head:
                raise RuntimeError(
                    "Completed-retained checkout head changed after terminal decision"
                )
            return _lifecycle_public(row)
        if row["phase"] != "active":
            raise RuntimeError("Only an active checkout may become completed-retained")
        count = _phase_count(
            connection,
            repo_common_dir=Path(row["repo_common_dir"]),
            phase="completed_retained",
            exclude_checkout_key=checkout_key,
        )
        limit = _phase_limit("completed_retained")
        over_threshold = count >= limit
        # Completed-retained is preservation state, not active creation
        # capacity.  Its count threshold is therefore advisory hygiene
        # pressure only; a terminal transition must never stay active solely
        # because retained evidence already reached that threshold.
        connection.execute(
            """
            UPDATE lifecycle_bindings
            SET phase='completed_retained', expected_head=?,
                terminal_at_unix=?, updated_at_unix=?
            WHERE checkout_key=?
            """,
            (head, now, now, checkout_key),
        )
        retention_update = connection.execute(
            """
            UPDATE retention
            SET expected_head=?, expected_branch=?, updated_at_unix=?
            WHERE checkout_key=? AND owner_id=?
            """,
            (head, branch, now, checkout_key, owner),
        )
        if retention_update.rowcount != 1:
            raise RuntimeError(
                "Checkout retention binding is missing at terminal transition"
            )
        connection.commit()
        updated = connection.execute(
            "SELECT * FROM lifecycle_bindings WHERE checkout_key=?",
            (checkout_key,),
        ).fetchone()
    assert updated is not None
    public = _lifecycle_public(updated)
    public["limit"] = {
        "phase": "completed_retained",
        "count_before": count,
        "maximum": limit,
        "enforcement": "advisory_hygiene_threshold",
        "over_threshold_before_transition": over_threshold,
    }
    return public


def _mark_checkout_archived_in_connection(
    connection: sqlite3.Connection,
    checkout_key: str,
    owner_id: str,
    archived_at: int,
    expected_head: str,
    expected_branch: str | None,
) -> dict[str, Any] | None:
    owner = _owner(owner_id)
    head = _validate_git_object_id(expected_head, "expected_head")
    branch = _expected_branch(expected_branch)
    row = connection.execute(
        "SELECT * FROM lifecycle_bindings WHERE checkout_key=?",
        (checkout_key,),
    ).fetchone()
    if row is None:
        return None
    if row["owner_id"] != owner:
        raise PermissionError("Checkout lifecycle binding is owned by another owner")
    updated = connection.execute(
        """
        UPDATE lifecycle_bindings
        SET phase='archived', expected_head=?, expected_branch=?,
            terminal_at_unix=COALESCE(terminal_at_unix, ?),
            archived_at_unix=?, updated_at_unix=?
        WHERE checkout_key=? AND owner_id=?
        """,
        (head, branch, archived_at, archived_at, archived_at, checkout_key, owner),
    )
    if updated.rowcount != 1:
        raise RuntimeError("Checkout lifecycle archive transition was not applied exactly")
    row = connection.execute(
        "SELECT * FROM lifecycle_bindings WHERE checkout_key=?",
        (checkout_key,),
    ).fetchone()
    return None if row is None else _lifecycle_public(row)


def _mark_checkout_archived(
    checkout_key: str,
    owner_id: str,
    archived_at: int,
    expected_head: str,
    expected_branch: str | None,
) -> dict[str, Any] | None:
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        lifecycle = _mark_checkout_archived_in_connection(
            connection,
            checkout_key,
            owner_id,
            archived_at,
            expected_head,
            expected_branch,
        )
        connection.commit()
    return lifecycle


def _retention_records(
    keys: Iterable[str], *, connection: sqlite3.Connection | None = None,
) -> dict[str, dict[str, Any]]:
    wanted = sorted(set(keys))
    if not wanted:
        return {}
    owns_connection = connection is None
    if owns_connection:
        connection = _readonly_connection(CHECKOUT_DB)
    if connection is None:
        return {}
    try:
        rows = connection.execute(
            f"SELECT * FROM retention WHERE checkout_key IN ({','.join('?' for _ in wanted)})",
            wanted,
        ).fetchall()
    except sqlite3.OperationalError:
        return {}
    finally:
        if owns_connection:
            connection.close()
    return {row["checkout_key"]: _retention_public(row) for row in rows}

def _release_retention_exact(retention: dict[str, Any]) -> bool:
    required = (
        retention.get("checkout_key"),
        retention.get("owner_id"),
        retention.get("created_at_unix"),
        retention.get("updated_at_unix"),
    )
    if not isinstance(required[0], str) or not isinstance(required[1], str):
        return False
    if not all(
        isinstance(value, int) and not isinstance(value, bool)
        for value in required[2:]
    ):
        return False
    with closing(_database()) as connection, connection:
        deleted = connection.execute(
            """
            DELETE FROM retention
            WHERE checkout_key=? AND owner_id=?
              AND created_at_unix=? AND updated_at_unix=?
            """,
            required,
        )
        connection.commit()
    return deleted.rowcount == 1



def _archive_supersession_ids(connection: sqlite3.Connection) -> set[str]:
    try:
        rows = connection.execute(
            "SELECT archive_id FROM checkout_identity_archive_supersessions"
        ).fetchall()
    except sqlite3.OperationalError:
        return set()
    return {
        str(row["archive_id"])
        for row in rows
        if isinstance(row["archive_id"], str) and row["archive_id"]
    }


def _latest_archives(
    keys: Iterable[str], *, connection: sqlite3.Connection | None = None,
) -> dict[str, dict[str, Any]]:
    wanted = sorted(set(keys))
    if not wanted:
        return {}
    owns_connection = connection is None
    if owns_connection:
        connection = _readonly_connection(CHECKOUT_DB)
    if connection is None:
        return {}
    try:
        rows = connection.execute(
            f"""
            SELECT * FROM archives
            WHERE checkout_key IN ({','.join('?' for _ in wanted)})
            ORDER BY checkout_key, created_at_unix DESC, archive_id DESC
            """,
            wanted,
        ).fetchall()
        superseded = _archive_supersession_ids(connection)
    except sqlite3.OperationalError:
        return {}
    finally:
        if owns_connection:
            connection.close()
    latest: dict[str, dict[str, Any]] = {}
    for row in rows:
        if row["archive_id"] in superseded or row["checkout_key"] in latest:
            continue
        latest[row["checkout_key"]] = _archive_public(row)
    return latest


def _load_archive(archive_id: str) -> dict[str, Any]:
    identifier = _validate_archive_id(archive_id)
    with closing(_database()) as connection, connection:
        row = connection.execute(
            "SELECT * FROM archives WHERE archive_id=?",
            (identifier,),
        ).fetchone()
    if row is None:
        raise ValueError(f"Unknown checkout archive: {identifier}")
    return _archive_public(row)


def _latest_archive_for_key(checkout_key: str) -> dict[str, Any] | None:
    with closing(_database()) as connection, connection:
        rows = connection.execute(
            """
            SELECT * FROM archives
            WHERE checkout_key=? AND cleaned_at_unix IS NULL
            ORDER BY created_at_unix DESC, archive_id DESC
            """,
            (checkout_key,),
        ).fetchall()
        superseded = _archive_supersession_ids(connection)
    row = next((candidate for candidate in rows if candidate["archive_id"] not in superseded), None)
    return None if row is None else _archive_public(row)


def _upsert_retention_in_connection(
    connection: sqlite3.Connection,
    *,
    checkout_key: str,
    repo_common_dir: Path,
    repo_path: Path,
    checkout_path: Path,
    owner_id: str,
    purpose: str,
    retention_until_unix: int,
    expected_head: str | None,
    expected_branch: str | None,
    now: int | None = None,
) -> dict[str, Any]:
    owner = _owner(owner_id)
    retain_purpose = _purpose(purpose)
    until = _retention_until(retention_until_unix)
    observed_now = _now() if now is None else now
    existing = connection.execute(
        "SELECT * FROM retention WHERE checkout_key=?",
        (checkout_key,),
    ).fetchone()
    if (
        existing is not None
        and existing["retention_until_unix"] > observed_now
        and existing["owner_id"] != owner
    ):
        raise PermissionError("Active checkout retention is owned by another owner")
    created_at = observed_now if existing is None else existing["created_at_unix"]
    connection.execute(
        """
        INSERT INTO retention(
            checkout_key, repo_common_dir, repo_path, checkout_path,
            owner_id, purpose, retention_until_unix, expected_head,
            expected_branch, created_at_unix, updated_at_unix
        ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(checkout_key) DO UPDATE SET
            repo_common_dir=excluded.repo_common_dir,
            repo_path=excluded.repo_path,
            checkout_path=excluded.checkout_path,
            owner_id=excluded.owner_id,
            purpose=excluded.purpose,
            retention_until_unix=excluded.retention_until_unix,
            expected_head=excluded.expected_head,
            expected_branch=excluded.expected_branch,
            updated_at_unix=excluded.updated_at_unix
        """,
        (
            checkout_key,
            str(repo_common_dir),
            str(repo_path),
            str(checkout_path),
            owner,
            retain_purpose,
            until,
            expected_head,
            expected_branch,
            created_at,
            observed_now,
        ),
    )
    row = connection.execute(
        "SELECT * FROM retention WHERE checkout_key=?",
        (checkout_key,),
    ).fetchone()
    assert row is not None
    return _retention_public(row)


def _upsert_retention(
    *,
    checkout_key: str,
    repo_common_dir: Path,
    repo_path: Path,
    checkout_path: Path,
    owner_id: str,
    purpose: str,
    retention_until_unix: int,
    expected_head: str | None,
    expected_branch: str | None,
) -> dict[str, Any]:
    with closing(_database()) as connection, connection:
        retention = _upsert_retention_in_connection(
            connection,
            checkout_key=checkout_key,
            repo_common_dir=repo_common_dir,
            repo_path=repo_path,
            checkout_path=checkout_path,
            owner_id=owner_id,
            purpose=purpose,
            retention_until_unix=retention_until_unix,
            expected_head=expected_head,
            expected_branch=expected_branch,
        )
        connection.commit()
    return retention


def _lease_ttl(retention_until_unix: int) -> int:
    remaining = max(resources.MIN_TTL_SECONDS, retention_until_unix - _now())
    return min(resources.MAX_TTL_SECONDS, remaining)


def _checkout_resource_keys(
    repo_common_dir: Path,
    checkout_path: Path,
    *,
    repo_path: Path | None = None,
    branch: str | None = None,
) -> list[str]:
    """Return exact checkout, Git-metadata and optional branch serialization claims."""
    keys = [
        resources.normalize_resource_key(f"path:{checkout_path}"),
        resources.normalize_resource_key(f"path:{repo_common_dir}"),
    ]
    if repo_path is not None and isinstance(branch, str) and branch:
        keys.append(
            resources.normalize_resource_key(f"repo:{repo_path}:branch:{branch}")
        )
    return keys


def _operation_uncertainty_public(
    row: sqlite3.Row | dict[str, Any],
) -> dict[str, Any]:
    record = dict(row)
    evidence = json.loads(record["evidence_json"])
    if _sha256_json(evidence) != record["evidence_sha256"]:
        raise RuntimeError("Checkout operation uncertainty evidence integrity failed")
    clearance = None
    if record.get("clearance_json") is not None:
        clearance = json.loads(record["clearance_json"])
        if _sha256_json(clearance) != record.get("clearance_sha256"):
            raise RuntimeError("Checkout operation uncertainty clearance integrity failed")
    return {
        "fence_id": record["fence_id"],
        "checkout_key": record["checkout_key"],
        "owner_id": record["owner_id"],
        "lease_owner_id": record["lease_owner_id"],
        "operation": record["operation"],
        "operation_id": record["operation_id"],
        "resource_keys": json.loads(record["resource_keys_json"]),
        "evidence": evidence,
        "evidence_sha256": record["evidence_sha256"],
        "created_at_unix": record["created_at_unix"],
        "cleared_at_unix": record["cleared_at_unix"],
        "clearance": clearance,
        "clearance_sha256": record["clearance_sha256"],
    }


def _active_checkout_operation_uncertainties(
    resource_keys: Iterable[str] = (),
) -> list[dict[str, Any]]:
    raw_resource_keys = list(resource_keys)
    wanted = (
        set(resources.normalize_resource_keys(raw_resource_keys))
        if raw_resource_keys
        else set()
    )
    connection = _readonly_connection(CHECKOUT_DB)
    if connection is None:
        return []
    try:
        table = connection.execute(
            """
            SELECT 1 FROM sqlite_master
            WHERE type='table' AND name='operation_uncertainty'
            """
        ).fetchone()
        if table is None:
            return []
        rows = connection.execute(
            """
            SELECT * FROM operation_uncertainty
            WHERE cleared_at_unix IS NULL
            ORDER BY created_at_unix ASC, fence_id ASC
            """
        ).fetchall()
    finally:
        connection.close()
    fences = [_operation_uncertainty_public(row) for row in rows]
    if not wanted:
        return fences
    return [
        fence
        for fence in fences
        if wanted.intersection(fence["resource_keys"])
    ]


def _load_checkout_operation_uncertainty(fence_id: str) -> dict[str, Any]:
    if not isinstance(fence_id, str) or re.fullmatch(r"[0-9a-f]{32}", fence_id) is None:
        raise ValueError("fence_id must be a 32-character lowercase hex identifier")
    connection = _readonly_connection(CHECKOUT_DB)
    if connection is None:
        raise ValueError(f"Unknown checkout uncertainty fence: {fence_id}")
    try:
        row = connection.execute(
            "SELECT * FROM operation_uncertainty WHERE fence_id=?",
            (fence_id,),
        ).fetchone()
    except sqlite3.OperationalError as exc:
        raise ValueError(f"Unknown checkout uncertainty fence: {fence_id}") from exc
    finally:
        connection.close()
    if row is None:
        raise ValueError(f"Unknown checkout uncertainty fence: {fence_id}")
    return _operation_uncertainty_public(row)


def _require_no_checkout_operation_uncertainty(resource_keys: Iterable[str]) -> None:
    blockers = _active_checkout_operation_uncertainties(resource_keys)
    if not blockers:
        return
    blocker = blockers[0]
    raise RuntimeError(
        "Checkout resources are durably fenced by an uncertain "
        f"{blocker['operation']} outcome: {blocker['fence_id']}"
    )


def _persist_checkout_operation_uncertainty(
    *,
    lease: dict[str, Any],
    checkout_key: str,
    owner_id: str,
    operation: str,
    operation_id: str,
    evidence: dict[str, Any],
) -> dict[str, Any]:
    checkout_identity = _validate_sha256(checkout_key, "checkout_key")
    owner = _owner(owner_id)
    if operation not in {"archive", "cleanup", "materialize", "auto-source-cleanup"}:
        raise ValueError(
            "Checkout uncertainty operation must be archive, cleanup, materialize or auto-source-cleanup"
        )
    if (
        not isinstance(operation_id, str)
        or not operation_id
        or len(operation_id.encode("utf-8")) > 128
        or "\x00" in operation_id
    ):
        raise ValueError("Checkout uncertainty operation_id is invalid")
    lease_owner = _owner(str(lease.get("owner_id")))
    resource_keys = sorted(
        {
            resources.normalize_resource_key(str(item["resource_key"]))
            for item in lease.get("leases", [])
            if isinstance(item, dict) and isinstance(item.get("resource_key"), str)
        }
    )
    evidence_value = dict(evidence)
    evidence_sha256 = _sha256_json(evidence_value)
    fence_id = uuid.uuid4().hex
    created = _now()
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        active_rows = connection.execute(
            "SELECT * FROM operation_uncertainty WHERE cleared_at_unix IS NULL"
        ).fetchall()
        for active_row in active_rows:
            active = _operation_uncertainty_public(active_row)
            if set(active["resource_keys"]).intersection(resource_keys):
                raise RuntimeError(
                    "Checkout operation uncertainty already fences requested resources"
                )
        connection.execute(
            """
            INSERT INTO operation_uncertainty(
                fence_id, checkout_key, owner_id, lease_owner_id,
                operation, operation_id, resource_keys_json,
                evidence_json, evidence_sha256, created_at_unix,
                cleared_at_unix, clearance_json, clearance_sha256
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL)
            """,
            (
                fence_id,
                checkout_identity,
                owner,
                lease_owner,
                operation,
                operation_id,
                _canonical_json(resource_keys),
                _canonical_json(evidence_value),
                evidence_sha256,
                created,
            ),
        )
        row = connection.execute(
            "SELECT * FROM operation_uncertainty WHERE fence_id=?",
            (fence_id,),
        ).fetchone()
        if row is None:
            raise RuntimeError(
                "Checkout operation uncertainty insert readback is missing"
            )
        fence = _operation_uncertainty_public(row)
        connection.commit()
    return fence


def _clear_checkout_operation_uncertainty(
    fence_id: str,
    *,
    outcome: str,
    evidence: dict[str, Any],
) -> dict[str, Any]:
    if outcome not in {"confirmed_success", "confirmed_no_effect", "reconciled_success"}:
        raise ValueError("Checkout uncertainty clearance outcome is invalid")
    clearance = {
        "outcome": outcome,
        "evidence": dict(evidence),
        "cleared_at_unix": _now(),
    }
    clearance_sha256 = _sha256_json(clearance)
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            "SELECT * FROM operation_uncertainty WHERE fence_id=?",
            (fence_id,),
        ).fetchone()
        if row is None:
            raise ValueError(f"Unknown checkout uncertainty fence: {fence_id}")
        current = _operation_uncertainty_public(row)
        if current["cleared_at_unix"] is not None:
            return current
        connection.execute(
            """
            UPDATE operation_uncertainty
            SET cleared_at_unix=?, clearance_json=?, clearance_sha256=?
            WHERE fence_id=? AND cleared_at_unix IS NULL
            """,
            (
                clearance["cleared_at_unix"],
                _canonical_json(clearance),
                clearance_sha256,
                fence_id,
            ),
        )
        row = connection.execute(
            "SELECT * FROM operation_uncertainty WHERE fence_id=?",
            (fence_id,),
        ).fetchone()
        if row is None:
            raise RuntimeError("Checkout operation uncertainty clearance readback is missing")
        cleared = _operation_uncertainty_public(row)
        if (
            cleared["cleared_at_unix"] is None
            or cleared["clearance_sha256"] != clearance_sha256
            or cleared["clearance"] != clearance
        ):
            raise RuntimeError("Checkout operation uncertainty clearance readback mismatch")
        connection.commit()
    return cleared


def _acquire_checkout_resources(
    *,
    owner_id: str,
    repo_common_dir: Path,
    checkout_path: Path,
    purpose: str,
    retention_until_unix: int,
    metadata: dict[str, Any],
    repo_path: Path | None = None,
    branch: str | None = None,
) -> dict[str, Any]:
    durable_owner = _owner(owner_id)
    lease_owner = f"checkout-op:{uuid.uuid4().hex[:20]}"
    keys = _checkout_resource_keys(
        repo_common_dir,
        checkout_path,
        repo_path=repo_path,
        branch=branch,
    )
    _require_no_checkout_operation_uncertainty(keys)
    bureau_keys = resources.bureau_leases.bureau_resource_keys(keys)
    bureau_key_set = set(bureau_keys)
    non_bureau_keys = [key for key in keys if key not in bureau_key_set]
    groups = [group for group in (bureau_keys, non_bureau_keys) if group]
    lease_metadata = {
        **metadata,
        "durable_owner_id": durable_owner,
        "git_common_dir": str(repo_common_dir),
    }
    acquisitions: list[dict[str, Any]] = []
    acquired_keys: list[str] = []
    try:
        for group in groups:
            acquired = resources.acquire_resources(
                lease_owner,
                group,
                purpose=purpose,
                ttl_seconds=OPERATION_LEASE_TTL_SECONDS,
                metadata=lease_metadata,
            )
            acquisitions.append(acquired)
            acquired_keys.extend(item["resource_key"] for item in acquired["leases"])
    except Exception:
        if acquired_keys:
            resources.release_resources(lease_owner, acquired_keys)
        raise
    return {
        "owner_id": lease_owner,
        "leases": [
            item
            for acquisition in acquisitions
            for item in acquisition["leases"]
        ],
        "acquisitions": acquisitions,
        "resource_classes": {
            "bureau": bureau_keys,
            "non_bureau": non_bureau_keys,
        },
    }


def _release_checkout_resources(lease: dict[str, Any]) -> dict[str, Any]:
    keys = [item["resource_key"] for item in lease["leases"]]
    return resources.release_resources(lease["owner_id"], keys)


def _auto_source_cleanup_effect_lease_snapshots(
    fence: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    evidence = fence.get("evidence")
    if (
        not isinstance(evidence, dict)
        or evidence.get("kind")
        != "grabowski_auto_runtime_deploy_source_cleanup_uncertainty"
    ):
        raise RuntimeError("auto-source-cleanup evidence contract is invalid")
    raw = evidence.get("effect_leases")
    if not isinstance(raw, list) or not raw:
        raise RuntimeError("auto-source-cleanup effect lease evidence is missing")
    fields = (
        "resource_key",
        "owner_id",
        "acquired_at_unix",
        "updated_at_unix",
        "expires_at_unix",
        "metadata_sha256",
    )
    owner = str(fence["lease_owner_id"])
    snapshots: dict[str, dict[str, Any]] = {}
    for item in raw:
        if not isinstance(item, dict):
            raise RuntimeError("auto-source-cleanup effect lease evidence is malformed")
        snapshot = {field: item.get(field) for field in fields}
        key = snapshot["resource_key"]
        if (
            not isinstance(key, str)
            or resources.normalize_resource_key(key) != key
            or snapshot["owner_id"] != owner
            or any(snapshot[field] is None for field in fields)
            or key in snapshots
        ):
            raise RuntimeError("auto-source-cleanup effect lease evidence is malformed")
        snapshots[key] = snapshot
    expected_keys = {
        resources.normalize_resource_key(str(key))
        for key in fence["resource_keys"]
    }
    if set(snapshots) != expected_keys:
        raise RuntimeError("auto-source-cleanup effect lease evidence is incomplete")
    return snapshots


def _auto_source_cleanup_effect_leases_readback(
    fence: dict[str, Any],
) -> dict[str, Any]:
    expected = _auto_source_cleanup_effect_lease_snapshots(fence)
    fields = (
        "resource_key",
        "owner_id",
        "acquired_at_unix",
        "updated_at_unix",
        "expires_at_unix",
        "metadata_sha256",
    )
    owner = str(fence["lease_owner_id"])
    observed = {
        str(item["lease"]["resource_key"]): {
            field: item["lease"].get(field) for field in fields
        }
        for item in _uncertainty_resource_lease_rows(fence)
        if item["lease"].get("owner_id") == owner
    }
    if set(observed) != set(expected):
        return {
            "state": "still_fenced",
            "reason": "auto-source-cleanup-effect-lease-set-drift",
        }
    for key, snapshot in expected.items():
        if observed[key] != snapshot:
            return {
                "state": "still_fenced",
                "reason": "auto-source-cleanup-effect-lease-snapshot-drift",
                "resource_key": key,
            }
    return {"state": "expected", "leases": [expected[key] for key in sorted(expected)]}


@contextmanager
def _auto_source_cleanup_activity_guard(
    fence: dict[str, Any],
):
    evidence = fence.get("evidence")
    if (
        not isinstance(evidence, dict)
        or evidence.get("kind")
        != "grabowski_auto_runtime_deploy_source_cleanup_uncertainty"
    ):
        raise RuntimeError("auto-source-cleanup evidence contract is invalid")
    path = AUTO_SOURCE_CLEANUP_ACTIVITY_LOCK
    parent = path.parent
    if parent.is_symlink() or path.is_symlink():
        raise PermissionError("runtime deploy schedule lock path is unsafe")
    flags = os.O_RDWR | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise RuntimeError("runtime deploy schedule lock is unavailable") from exc
    locked = False
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or opened.st_uid != os.getuid()
        ):
            raise PermissionError(
                "runtime deploy schedule lock must be one owner-controlled regular file"
            )
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
        except BlockingIOError:
            yield False
            return
        yield True
    finally:
        if locked:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def _release_uncertainty_fence_resources(fence: dict[str, Any]) -> dict[str, Any]:
    owner = str(fence["lease_owner_id"])
    keys = list(fence["resource_keys"])
    if fence.get("operation") != "auto-source-cleanup":
        return resources.release_resources(owner, keys)
    expected = _auto_source_cleanup_effect_lease_snapshots(fence)
    fields = (
        "resource_key",
        "owner_id",
        "acquired_at_unix",
        "updated_at_unix",
        "expires_at_unix",
        "metadata_sha256",
    )
    observed = {
        str(item["lease"]["resource_key"]): {
            field: item["lease"].get(field) for field in fields
        }
        for item in _uncertainty_resource_lease_rows(fence)
        if item["lease"].get("owner_id") == owner
    }
    if not observed:
        return {"released": []}
    if set(observed) != set(expected):
        raise RuntimeError("auto-source-cleanup effect lease set drifted")
    for key, snapshot in expected.items():
        if observed[key] != snapshot:
            raise RuntimeError("auto-source-cleanup effect lease snapshot drifted")
    release_keys = sorted(expected)
    return resources.release_resources(
        owner,
        release_keys,
        expected_leases=[expected[key] for key in release_keys],
    )


def _archive_uncertainty_terminal_transition(
    evidence: dict[str, Any],
) -> dict[str, Any] | None:
    transition = evidence.get("terminal_detached_transition")
    if transition is None:
        return None
    if not isinstance(transition, dict):
        raise ValueError("terminal detached archive transition must be an object")
    expected_keys = {
        "schema_version",
        "kind",
        "source_evidence",
        "expected_head",
        "expected_branch",
        "branch_head",
        "detached_head",
        "current_remote_secured_refs",
        "branch_remote_secured_refs",
        "evidence_sha256",
    }
    if set(transition) != expected_keys:
        raise ValueError("terminal detached archive transition shape is invalid")
    if (
        transition.get("schema_version") != 1
        or transition.get("kind")
        != "checkout_terminal_detached_archive_transition"
    ):
        raise ValueError("terminal detached archive transition contract is invalid")
    core = {
        key: transition[key]
        for key in expected_keys
        if key != "evidence_sha256"
    }
    evidence_sha256 = transition.get("evidence_sha256")
    if (
        not isinstance(evidence_sha256, str)
        or evidence_sha256 != _sha256_json(core)
    ):
        raise ValueError("terminal detached archive transition evidence hash is invalid")
    _validate_git_object_id(
        transition.get("expected_head"), "terminal transition expected_head"
    )
    _validate_git_object_id(
        transition.get("branch_head"), "terminal transition branch_head"
    )
    detached_head = _validate_git_object_id(
        transition.get("detached_head"), "terminal transition detached_head"
    )
    expected_branch = transition.get("expected_branch")
    if not isinstance(expected_branch, str) or not expected_branch:
        raise ValueError("terminal detached archive transition branch is invalid")
    if evidence.get("expected_branch") is not None:
        raise ValueError("terminal detached archive transition requires detached checkout")
    if detached_head != evidence.get("expected_head"):
        raise ValueError("terminal detached archive transition head binding is invalid")
    if not isinstance(transition.get("source_evidence"), dict):
        raise ValueError("terminal detached archive transition source evidence is invalid")
    for field in ("current_remote_secured_refs", "branch_remote_secured_refs"):
        refs = transition.get(field)
        if not isinstance(refs, list) or any(
            not isinstance(item, str) or not item for item in refs
        ):
            raise ValueError(
                f"terminal detached archive transition {field} is invalid"
            )
    return transition


def _archive_manifest_matches_uncertainty(
    archive: dict[str, Any], evidence: dict[str, Any]
) -> bool:
    "Verify manifest contents before durable archive uncertainty may clear."
    try:
        archive_id = _validate_archive_id(str(evidence["archive_id"]))
        terminal_transition = _archive_uncertainty_terminal_transition(evidence)
        archive_root = ARCHIVE_ROOT.expanduser()
        if archive_root.is_symlink() or not archive_root.is_dir():
            return False
        archive_dir = archive_root.resolve(strict=True) / archive_id
        if archive_dir.is_symlink() or not archive_dir.is_dir():
            return False
        archive_dir = archive_dir.resolve(strict=True)
        manifest_path = Path(str(archive.get("manifest_path", "")))
        if manifest_path.is_symlink() or not manifest_path.is_file():
            return False
        if manifest_path.resolve(strict=True) != archive_dir / "manifest.json":
            return False
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (KeyError, OSError, UnicodeError, ValueError):
        return False
    if not isinstance(manifest, dict) or archive.get("archive_id") != archive_id:
        return False
    recovery_refs = archive.get("recovery_refs")
    if not isinstance(recovery_refs, list) or not recovery_refs:
        return False
    normalized_refs: list[dict[str, str]] = []
    for item in recovery_refs:
        if not isinstance(item, dict):
            return False
        ref = item.get("ref")
        target = item.get("target")
        if not isinstance(ref, str) or not isinstance(target, str):
            return False
        normalized_refs.append({"ref": ref, "target": target})
    return bool(
        manifest.get("schema_version") == 1
        and manifest.get("archive_id") == archive_id
        and manifest.get("checkout_key")
        == archive.get("checkout_key")
        == evidence.get("checkout_key")
        and manifest.get("repo")
        == archive.get("repo_path")
        == evidence.get("repo")
        and manifest.get("git_common_dir")
        == archive.get("repo_common_dir")
        == evidence.get("git_common_dir")
        and manifest.get("checkout_path")
        == archive.get("checkout_path")
        == evidence.get("checkout_path")
        and manifest.get("head")
        == archive.get("head")
        == evidence.get("expected_head")
        and manifest.get("branch")
        == archive.get("branch")
        == evidence.get("expected_branch")
        and manifest.get("owner_id")
        == archive.get("owner_id")
        == evidence.get("owner_id")
        and manifest.get("purpose") == archive.get("purpose")
        and manifest.get("retention_until_unix") == archive.get("retention_until_unix")
        and manifest.get("terminal_detached_transition") == terminal_transition
        and manifest.get("recovery_refs") == recovery_refs
        and normalized_refs == evidence.get("planned_recovery_refs")
    )


def _uncertainty_recovery_owner(fence: dict[str, Any]) -> str:
    fence_id = str(fence.get("fence_id", ""))
    if re.fullmatch(r"[0-9a-f]{32}", fence_id) is None:
        raise ValueError("Checkout uncertainty fence id is invalid")
    attempt_id = uuid.uuid4().hex[:12]
    return _owner(f"checkout-reconcile:{fence_id[:16]}:{attempt_id}")


def _acquire_uncertainty_recovery_resources(
    fence: dict[str, Any],
) -> dict[str, Any]:
    owner = _uncertainty_recovery_owner(fence)
    keys = [
        resources.normalize_resource_key(str(item))
        for item in fence.get("resource_keys", [])
    ]
    if not keys or len(keys) != len(set(keys)):
        raise RuntimeError("Checkout uncertainty recovery resources are invalid")
    bureau_keys = resources.bureau_leases.bureau_resource_keys(keys)
    bureau_key_set = set(bureau_keys)
    non_bureau_keys = [key for key in keys if key not in bureau_key_set]
    groups = [group for group in (bureau_keys, non_bureau_keys) if group]
    metadata = {
        "kind": "grabowski.checkout_uncertainty_recovery",
        "fence_id": str(fence["fence_id"]),
        "evidence_sha256": str(fence["evidence_sha256"]),
        "effect_operation": str(fence["operation"]),
        "effect_operation_id": str(fence["operation_id"]),
    }
    purpose = f"reconcile checkout uncertainty {fence['fence_id']}"
    acquisitions: list[dict[str, Any]] = []
    acquired_keys: list[str] = []
    acquired_leases: list[dict[str, Any]] = []
    try:
        for group in groups:
            acquired = resources.acquire_resources(
                owner,
                group,
                purpose=purpose,
                ttl_seconds=OPERATION_LEASE_TTL_SECONDS,
                metadata=metadata,
            )
            acquisitions.append(acquired)
            acquired_keys.extend(
                item["resource_key"] for item in acquired["leases"]
            )
            acquired_leases.extend(
                dict(item) for item in acquired["leases"]
            )
    except Exception:
        if acquired_keys:
            resources.release_resources(
                owner,
                acquired_keys,
                expected_leases=acquired_leases,
            )
        raise
    return {
        "owner_id": owner,
        "leases": acquired_leases,
        "acquisitions": acquisitions,
    }


def _uncertainty_resource_lease_rows(
    fence: dict[str, Any],
) -> list[dict[str, Any]]:
    keys = sorted(
        {
            resources.normalize_resource_key(str(item))
            for item in fence.get("resource_keys", [])
        }
    )
    if not keys:
        raise RuntimeError("Checkout uncertainty fence has no resource keys")
    connection = _readonly_connection(resources.RESOURCE_DB)
    if connection is None:
        return []
    try:
        resources._begin_resource_lease_projection_read(connection)
        placeholders = ",".join("?" for _ in keys)
        rows = connection.execute(
            f"SELECT * FROM leases WHERE resource_key IN ({placeholders}) "
            "ORDER BY resource_key",
            keys,
        ).fetchall()
        return [
            {
                "lease": resources._public(row),
                "metadata": resources._row_metadata(row),
            }
            for row in rows
        ]
    except sqlite3.OperationalError as exc:
        raise RuntimeError(
            "Resource lease projection is unavailable during uncertainty release"
        ) from exc
    finally:
        connection.close()


def _prepare_uncertainty_fence_release(
    fence: dict[str, Any],
) -> dict[str, Any]:
    fence_id = str(fence.get("fence_id", ""))
    if re.fullmatch(r"[0-9a-f]{32}", fence_id) is None:
        raise ValueError("Checkout uncertainty fence id is invalid")
    recovery_owner_re = re.compile(
        rf"checkout-reconcile:{re.escape(fence_id[:16])}:[0-9a-f]{{12}}\Z"
    )
    expected_metadata = {
        "kind": "grabowski.checkout_uncertainty_recovery",
        "fence_id": fence_id,
        "evidence_sha256": str(fence["evidence_sha256"]),
        "effect_operation": str(fence["operation"]),
        "effect_operation_id": str(fence["operation_id"]),
    }
    now = _now()
    live_recovery: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    expired_by_owner: dict[str, list[dict[str, Any]]] = {}
    for item in _uncertainty_resource_lease_rows(fence):
        lease = item["lease"]
        metadata = item["metadata"]
        owner = str(lease["owner_id"])
        if owner == str(fence["lease_owner_id"]):
            continue
        owned_recovery = (
            recovery_owner_re.fullmatch(owner) is not None
            and metadata == expected_metadata
        )
        if not owned_recovery:
            conflicts.append(
                {
                    "resource_key": lease["resource_key"],
                    "owner_id": owner,
                    "expires_at_unix": lease["expires_at_unix"],
                }
            )
            continue
        if int(lease["expires_at_unix"]) > now:
            live_recovery.append(
                {
                    "resource_key": lease["resource_key"],
                    "owner_id": owner,
                    "expires_at_unix": lease["expires_at_unix"],
                }
            )
            continue
        expired_by_owner.setdefault(owner, []).append(dict(lease))
    if live_recovery:
        return {
            "state": "blocked",
            "reason": "recovery-lease-still-live",
            "leases": live_recovery,
        }
    if conflicts:
        return {
            "state": "blocked",
            "reason": "resource-lease-residue-conflict",
            "leases": conflicts,
        }
    reclaimed: list[dict[str, Any]] = []
    for owner in sorted(expired_by_owner):
        snapshots = sorted(
            expired_by_owner[owner],
            key=lambda item: item["resource_key"],
        )
        release = resources.release_resources(
            owner,
            [item["resource_key"] for item in snapshots],
            expected_leases=snapshots,
        )
        reclaimed.extend(release["released"])
    return {
        "state": "ready",
        "reclaimed_recovery_leases": reclaimed,
    }


def _legacy_archive_argument_candidates(
    evidence: dict[str, Any],
    *,
    purpose: str,
    retention_until_unix: int,
) -> dict[str, dict[str, Any]]:
    base_arguments = {
        "checkout_path": str(evidence["checkout_path"]),
        "owner_id": str(evidence["owner_id"]),
        "purpose": purpose,
        "retention_until_unix": retention_until_unix,
        "expected_head": str(evidence["expected_head"]),
    }
    repo_values = [str(evidence["repo"])]
    checkout_repo = str(evidence["checkout_path"])
    if checkout_repo not in repo_values:
        repo_values.append(checkout_repo)
    omitted = object()
    branch = evidence.get("expected_branch")
    branch_values: list[Any] = [omitted, None]
    if isinstance(branch, str):
        branch_values.append(branch)
    physical = evidence.get("expected_physical_identity")
    physical_values: list[Any] = [omitted, None]
    if isinstance(physical, dict):
        physical_values.append(physical)
    candidates: dict[str, dict[str, Any]] = {}
    for repo_value in repo_values:
        for branch_value in branch_values:
            for physical_value in physical_values:
                arguments = {**base_arguments, "repo": repo_value}
                if branch_value is not omitted:
                    arguments["expected_branch"] = branch_value
                if physical_value is not omitted:
                    arguments["expected_physical_identity"] = physical_value
                digest = transport_roundtrip.canonical_arguments_sha256(arguments)
                candidates.setdefault(digest, arguments)
    return candidates


def _legacy_archive_audit_records(
    *,
    start_unix: int,
    end_unix: int,
) -> list[dict[str, Any]]:
    if start_unix > end_unix:
        raise ValueError("Legacy archive audit window is invalid")
    snapshot = audit_query.capture_verified_audit_snapshot()
    records: list[dict[str, Any]] = []
    for segment in reversed(snapshot.segments):
        data = audit_query._load_snapshot_segment(segment)
        lines = data.splitlines()
        if not lines:
            continue
        parsed_bounds: list[dict[str, Any]] = []
        for raw_line in (lines[0], lines[-1]):
            try:
                value = json.loads(raw_line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise RuntimeError("Verified audit segment could not be decoded") from exc
            if not isinstance(value, dict):
                raise RuntimeError("Verified audit segment yielded a non-object record")
            parsed_bounds.append(value)
        first_timestamp = parsed_bounds[0].get("timestamp_unix")
        last_timestamp = parsed_bounds[-1].get("timestamp_unix")
        if type(first_timestamp) is int and first_timestamp > end_unix:
            continue
        if type(last_timestamp) is int and last_timestamp < start_unix:
            break
        for raw_line in reversed(lines):
            try:
                record = json.loads(raw_line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise RuntimeError("Verified audit record could not be decoded") from exc
            if not isinstance(record, dict):
                raise RuntimeError("Verified audit chain yielded a non-object record")
            timestamp = record.get("timestamp_unix")
            if type(timestamp) is not int:
                continue
            if timestamp > end_unix:
                continue
            if timestamp < start_unix:
                break
            if record.get("operation") in {"effect-admission", "effect-completion"}:
                records.append(record)
    return records


def _legacy_archive_metadata_proof(
    evidence: dict[str, Any],
    *,
    purpose: str,
    retention_until_unix: int,
    fence_created_at_unix: int,
) -> dict[str, Any]:
    if type(fence_created_at_unix) is not int:
        return {"state": "invalid", "reason": "legacy-archive-fence-time-invalid"}
    candidates = _legacy_archive_argument_candidates(
        evidence,
        purpose=purpose,
        retention_until_unix=retention_until_unix,
    )
    window_start = fence_created_at_unix - OPERATION_LEASE_TTL_SECONDS
    window_end = fence_created_at_unix + OPERATION_LEASE_TTL_SECONDS
    try:
        records = _legacy_archive_audit_records(
            start_unix=window_start,
            end_unix=window_end,
        )
    except Exception as exc:
        return {
            "state": "invalid",
            "reason": f"legacy-archive-audit-unavailable:{type(exc).__name__}",
        }
    admissions = [
        record
        for record in records
        if record.get("operation") == "effect-admission"
        and record.get("tool") == "grabowski_checkout_archive"
        and record.get("effect_class") == "mutating"
        and record.get("arguments_sha256") in candidates
        and isinstance(record.get("admission_sha256"), str)
        and SHA256_RE.fullmatch(str(record["admission_sha256"])) is not None
    ]
    pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for admission in admissions:
        admission_sha256 = str(admission["admission_sha256"])
        completions = [
            record
            for record in records
            if record.get("operation") == "effect-completion"
            and record.get("admission_sha256") == admission_sha256
            and record.get("completion_class") == "outcome_unknown"
            and type(record.get("completed_at_unix")) is int
        ]
        for completion in completions:
            admitted_at = admission.get("admitted_at_unix")
            completed_at = completion.get("completed_at_unix")
            if (
                type(admitted_at) is int
                and admitted_at <= fence_created_at_unix
                and completed_at >= admitted_at
                and retention_until_unix > admitted_at
                and retention_until_unix - admitted_at <= MAX_RETENTION_SECONDS
                and abs(completed_at - fence_created_at_unix)
                <= OPERATION_LEASE_TTL_SECONDS
            ):
                pairs.append((admission, completion))
    if len(pairs) != 1:
        return {
            "state": "invalid",
            "reason": "legacy-archive-audit-proof-not-unique",
            "match_count": len(pairs),
        }
    admission, completion = pairs[0]
    admission_record_sha256 = admission.get("record_sha256")
    completion_record_sha256 = completion.get("record_sha256")
    if (
        not isinstance(admission_record_sha256, str)
        or SHA256_RE.fullmatch(admission_record_sha256) is None
        or not isinstance(completion_record_sha256, str)
        or SHA256_RE.fullmatch(completion_record_sha256) is None
    ):
        return {
            "state": "invalid",
            "reason": "legacy-archive-audit-record-binding-invalid",
        }
    return {
        "state": "proven",
        "source": "verified-audit-effect-admission",
        "arguments_sha256": str(admission["arguments_sha256"]),
        "admission_sha256": str(admission["admission_sha256"]),
        "admission_record_sha256": admission_record_sha256,
        "completion_record_sha256": completion_record_sha256,
        "intent_validated_at_unix": int(admission["admitted_at_unix"]),
    }


def _archive_uncertainty_metadata_binding(
    evidence: dict[str, Any],
    *,
    purpose: str,
    retention_until_unix: int,
    fence_created_at_unix: int | None,
) -> dict[str, Any]:
    has_purpose = "archive_purpose" in evidence
    has_retention = "archive_retention_until_unix" in evidence
    if has_purpose != has_retention:
        return {
            "state": "invalid",
            "reason": "archive-fence-metadata-binding-incomplete",
        }
    if has_purpose:
        intent_validated_at = evidence.get("archive_intent_validated_at_unix")
        if (
            not isinstance(intent_validated_at, int)
            or isinstance(intent_validated_at, bool)
        ):
            return {
                "state": "invalid",
                "reason": "archive-fence-intent-time-missing-or-invalid",
            }
        try:
            expected_purpose = _purpose(str(evidence["archive_purpose"]))
            expected_retention = evidence["archive_retention_until_unix"]
            if (
                not isinstance(expected_retention, int)
                or isinstance(expected_retention, bool)
            ):
                raise ValueError("archive retention binding is not an integer")
        except (KeyError, TypeError, ValueError) as exc:
            return {
                "state": "invalid",
                "reason": f"archive-fence-metadata-binding-invalid:{type(exc).__name__}",
            }
        if (
            purpose != expected_purpose
            or retention_until_unix != expected_retention
        ):
            return {
                "state": "invalid",
                "reason": "archive-manifest-metadata-binding-mismatch",
            }
        return {
            "state": "valid",
            "binding": {
                "source": "fence-evidence",
                "purpose_sha256": hashlib.sha256(
                    expected_purpose.encode("utf-8")
                ).hexdigest(),
                "retention_until_unix": expected_retention,
                "intent_validated_at_unix": intent_validated_at,
            },
        }
    if fence_created_at_unix is None:
        return {
            "state": "invalid",
            "reason": "legacy-archive-audit-proof-time-missing",
        }
    proof = _legacy_archive_metadata_proof(
        evidence,
        purpose=purpose,
        retention_until_unix=retention_until_unix,
        fence_created_at_unix=fence_created_at_unix,
    )
    if proof.get("state") != "proven":
        return proof
    return {
        "state": "valid",
        "binding": {
            key: value
            for key, value in proof.items()
            if key != "state"
        },
    }


def _partial_archive_manifest(
    evidence: dict[str, Any],
    *,
    fence_created_at_unix: int | None = None,
) -> dict[str, Any]:
    try:
        archive_id = _validate_archive_id(str(evidence["archive_id"]))
        archive_root = ARCHIVE_ROOT.expanduser()
        if archive_root.is_symlink() or not archive_root.is_dir():
            return {"state": "invalid", "reason": "archive-root-invalid"}
        archive_dir = archive_root.resolve(strict=True) / archive_id
        if archive_dir.is_symlink() or not archive_dir.is_dir():
            return {"state": "invalid", "reason": "archive-directory-invalid"}
        archive_dir = archive_dir.resolve(strict=True)
        entries = sorted(item.name for item in archive_dir.iterdir())
        if entries != ["manifest.json"]:
            return {
                "state": "invalid",
                "reason": "archive-directory-has-unexpected-effects",
                "entries": entries,
            }
        manifest_path = archive_dir / "manifest.json"
        if manifest_path.is_symlink() or not manifest_path.is_file():
            return {"state": "invalid", "reason": "archive-manifest-invalid"}
        raw = manifest_path.read_bytes()
        manifest = json.loads(raw.decode("utf-8"))
    except (KeyError, OSError, UnicodeError, ValueError, json.JSONDecodeError) as exc:
        return {
            "state": "invalid",
            "reason": f"archive-manifest-unreadable:{type(exc).__name__}",
        }
    if not isinstance(manifest, dict):
        return {"state": "invalid", "reason": "archive-manifest-not-object"}
    try:
        terminal_transition = _archive_uncertainty_terminal_transition(evidence)
    except ValueError as exc:
        return {
            "state": "invalid",
            "reason": f"archive-terminal-transition-invalid:{type(exc).__name__}",
        }
    expected_keys = {
        "schema_version",
        "archive_id",
        "checkout_key",
        "repo",
        "git_common_dir",
        "checkout_path",
        "head",
        "branch",
        "branch_head",
        "owner_id",
        "purpose",
        "retention_until_unix",
        "created_at",
        "terminal_detached_transition",
        "recovery_refs",
        "cleanup",
        "rollback",
    }
    if set(manifest) != expected_keys:
        return {"state": "invalid", "reason": "archive-manifest-shape-mismatch"}
    planned_refs = list(evidence.get("planned_recovery_refs") or [])
    if not planned_refs:
        return {"state": "invalid", "reason": "archive-fence-missing-planned-refs"}
    normalized_planned: list[dict[str, str]] = []
    for item in planned_refs:
        if not isinstance(item, dict) or set(item) != {"ref", "target"}:
            return {"state": "invalid", "reason": "archive-planned-ref-shape-mismatch"}
        ref = item.get("ref")
        target = item.get("target")
        if not isinstance(ref, str) or not isinstance(target, str):
            return {"state": "invalid", "reason": "archive-planned-ref-type-mismatch"}
        normalized_planned.append({"ref": ref, "target": target})
    manifest_refs = manifest.get("recovery_refs")
    if not isinstance(manifest_refs, list) or len(manifest_refs) != len(normalized_planned):
        return {"state": "invalid", "reason": "archive-manifest-ref-count-mismatch"}
    normalized_manifest: list[dict[str, str]] = []
    for item in manifest_refs:
        if not isinstance(item, dict) or set(item) != {"role", "ref", "target"}:
            return {"state": "invalid", "reason": "archive-manifest-ref-shape-mismatch"}
        ref = item.get("ref")
        target = item.get("target")
        role = item.get("role")
        if not all(isinstance(value, str) for value in (ref, target, role)):
            return {"state": "invalid", "reason": "archive-manifest-ref-type-mismatch"}
        expected_role = (
            "branch-head" if ref.endswith("/branch-head") else
            "head" if ref.endswith("/head") else None
        )
        if role != expected_role:
            return {"state": "invalid", "reason": "archive-manifest-ref-role-mismatch"}
        normalized_manifest.append({"ref": ref, "target": target})
    if normalized_manifest != normalized_planned:
        return {"state": "invalid", "reason": "archive-manifest-ref-binding-mismatch"}
    try:
        purpose = _purpose(str(manifest["purpose"]))
        retention_until = manifest["retention_until_unix"]
        if not isinstance(retention_until, int) or isinstance(retention_until, bool):
            raise ValueError("retention timestamp is not an integer")
        created_text = manifest["created_at"]
        if not isinstance(created_text, str):
            raise ValueError("created_at is not text")
        created = datetime.fromisoformat(created_text)
        if created.tzinfo is None:
            raise ValueError("created_at has no timezone")
        created_utc = created.astimezone(timezone.utc)
        archive_stamp = datetime.strptime(
            archive_id.split("-", 1)[0], "%Y%m%dT%H%M%SZ"
        ).replace(tzinfo=timezone.utc)
        created_at_unix = int(created_utc.timestamp())
        archive_started_at_unix = int(archive_stamp.timestamp())
        if (
            created_at_unix < archive_started_at_unix
            or created_at_unix - archive_started_at_unix
            > OPERATION_LEASE_TTL_SECONDS
        ):
            raise ValueError("manifest timestamp is outside the archive operation window")
    except (KeyError, TypeError, ValueError) as exc:
        return {
            "state": "invalid",
            "reason": f"archive-manifest-value-invalid:{type(exc).__name__}",
        }
    metadata_binding = _archive_uncertainty_metadata_binding(
        evidence,
        purpose=purpose,
        retention_until_unix=retention_until,
        fence_created_at_unix=fence_created_at_unix,
    )
    if metadata_binding.get("state") != "valid":
        return {
            "state": "invalid",
            "reason": str(
                metadata_binding.get(
                    "reason",
                    "archive-metadata-binding-unproven",
                )
            ),
        }
    metadata = metadata_binding.get("binding")
    intent_validated_at = (
        metadata.get("intent_validated_at_unix")
        if isinstance(metadata, dict)
        else None
    )
    if (
        not isinstance(intent_validated_at, int)
        or isinstance(intent_validated_at, bool)
        or retention_until <= intent_validated_at
        or retention_until - intent_validated_at > MAX_RETENTION_SECONDS
    ):
        return {
            "state": "invalid",
            "reason": "archive-manifest-retention-outside-validated-intent-window",
        }
    expected_branch = evidence.get("expected_branch")
    branch_head = None
    if isinstance(expected_branch, str):
        branch_ref = next(
            (
                item["target"]
                for item in normalized_planned
                if item["ref"].endswith("/branch-head")
            ),
            None,
        )
        if branch_ref is None:
            return {"state": "invalid", "reason": "archive-branch-ref-missing"}
        branch_head = branch_ref
    if (
        manifest.get("schema_version") != 1
        or manifest.get("archive_id") != archive_id
        or manifest.get("checkout_key") != evidence.get("checkout_key")
        or manifest.get("repo") != evidence.get("repo")
        or manifest.get("git_common_dir") != evidence.get("git_common_dir")
        or manifest.get("checkout_path") != evidence.get("checkout_path")
        or manifest.get("head") != evidence.get("expected_head")
        or manifest.get("branch") != expected_branch
        or manifest.get("branch_head") != branch_head
        or manifest.get("owner_id") != evidence.get("owner_id")
        or manifest.get("terminal_detached_transition") != terminal_transition
        or manifest.get("cleanup")
        != {"requires_dry_run": True, "tool": "grabowski_checkout_cleanup"}
    ):
        return {"state": "invalid", "reason": "archive-manifest-identity-mismatch"}
    head_ref = next(
        (
            item["ref"]
            for item in normalized_planned
            if item["ref"].endswith("/head")
        ),
        None,
    )
    if head_ref is None:
        return {"state": "invalid", "reason": "archive-head-ref-missing"}
    expected_rollback = {
        "available": True,
        "command": [
            "git",
            "-C",
            str(evidence["repo"]),
            "worktree",
            "add",
            str(evidence["checkout_path"]),
            head_ref,
        ],
        "branch_preserved": isinstance(expected_branch, str),
    }
    if manifest.get("rollback") != expected_rollback:
        return {"state": "invalid", "reason": "archive-manifest-rollback-mismatch"}
    return {
        "state": "valid",
        "manifest": manifest,
        "manifest_path": str(manifest_path),
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "created_at_unix": created_at_unix,
        "purpose": purpose,
        "retention_until_unix": retention_until,
        "terminal_detached_transition": terminal_transition,
        "metadata_binding": metadata_binding["binding"],
    }


def _archive_partial_completion_assessment(
    fence: dict[str, Any],
    *,
    ignored_lease_owner_ids: Iterable[str] = (),
) -> dict[str, Any]:
    evidence = fence["evidence"]
    repo = _resolve_repo(str(evidence["repo"]))
    checkout = Path(str(evidence["checkout_path"]))
    archive_id = _validate_archive_id(str(evidence["archive_id"]))
    planned_refs = list(evidence.get("planned_recovery_refs") or [])
    verified_refs = _verify_recovery_refs(repo, planned_refs)
    wrong_refs = [
        item for item in verified_refs
        if item.get("exists") is True and item.get("present") is not True
    ]
    if wrong_refs:
        return {
            "state": "contradictory",
            "reason": "archive-recovery-ref-target-mismatch",
            "verified_recovery_refs": verified_refs,
        }
    archive_dir = ARCHIVE_ROOT.expanduser() / archive_id
    archive_effect = archive_dir.exists() or archive_dir.is_symlink()
    exact_ref_count = sum(bool(item.get("present")) for item in verified_refs)
    if not archive_effect:
        if exact_ref_count:
            return {
                "state": "rollback_candidate",
                "reason": "operation-owned-recovery-refs-without-manifest",
                "verified_recovery_refs": verified_refs,
            }
        return {
            "state": "unknown",
            "reason": "partial-archive-effects-not-reproduced",
            "verified_recovery_refs": verified_refs,
        }
    if not verified_refs or exact_ref_count != len(verified_refs):
        return {
            "state": "contradictory",
            "reason": "archive-directory-with-incomplete-recovery-refs",
            "verified_recovery_refs": verified_refs,
        }
    manifest_info = _partial_archive_manifest(
        evidence,
        fence_created_at_unix=int(fence["created_at_unix"]),
    )
    if manifest_info.get("state") != "valid":
        return {
            "state": "foreign_or_ambiguous",
            "reason": str(manifest_info.get("reason", "archive-manifest-unproven")),
            "verified_recovery_refs": verified_refs,
        }
    if (
        "lifecycle_preimage" not in evidence
        or "retention_preimage" not in evidence
    ):
        return {
            "state": "foreign_or_ambiguous",
            "reason": "archive-fence-missing-database-preimages",
            "verified_recovery_refs": verified_refs,
        }
    lifecycle_preimage = evidence["lifecycle_preimage"]
    retention_preimage = evidence["retention_preimage"]
    if (
        lifecycle_preimage is not None
        and not isinstance(lifecycle_preimage, dict)
    ) or (
        retention_preimage is not None
        and not isinstance(retention_preimage, dict)
    ):
        return {
            "state": "foreign_or_ambiguous",
            "reason": "archive-fence-database-preimage-shape-mismatch",
            "verified_recovery_refs": verified_refs,
        }
    terminal_transition = manifest_info["terminal_detached_transition"]
    coordination_branch = evidence.get("expected_branch")
    if isinstance(lifecycle_preimage, dict):
        coordination_branch = lifecycle_preimage.get("expected_branch")
    if terminal_transition is not None:
        coordination_branch = terminal_transition["expected_branch"]
        branch_read = _git_read(
            repo,
            [
                "rev-parse",
                "--verify",
                f"refs/heads/{coordination_branch}^{{commit}}",
            ],
            check=False,
        )
        if (
            branch_read.returncode != 0
            or branch_read.stdout.strip() != terminal_transition["branch_head"]
        ):
            return {
                "state": "contradictory",
                "reason": "archive-terminal-detached-branch-drift",
                "verified_recovery_refs": verified_refs,
            }
    try:
        top_level, common_dir, record = _worktree_for_path(repo, checkout)
        status = _require_clean_linked(record)
        _require_expected(
            record,
            str(evidence["expected_head"]),
            evidence.get("expected_branch"),
        )
        if (
            record.get("checkout_key") != evidence.get("checkout_key")
            or str(top_level) != evidence.get("repo")
            or str(common_dir) != evidence.get("git_common_dir")
        ):
            raise RuntimeError("checkout archive identity changed")
        physical = evidence.get("expected_physical_identity")
        if isinstance(physical, dict):
            _verify_expected_physical_checkout_identity(checkout, physical)
    except Exception as exc:
        return {
            "state": "contradictory",
            "reason": f"archive-checkout-precondition-mismatch:{type(exc).__name__}",
            "verified_recovery_refs": verified_refs,
        }
    lifecycle = _strict_lifecycle_binding(str(evidence["checkout_key"]))
    if lifecycle != lifecycle_preimage:
        return {
            "state": "contradictory",
            "reason": "archive-lifecycle-preimage-mismatch",
            "verified_recovery_refs": verified_refs,
        }
    retention = _retention_records([str(evidence["checkout_key"])]).get(
        str(evidence["checkout_key"])
    )
    if retention != retention_preimage:
        return {
            "state": "contradictory",
            "reason": "archive-retention-preimage-mismatch",
            "verified_recovery_refs": verified_refs,
        }
    expected_followup_authority = evidence.get(
        "blocked_followup_archive_evidence"
    )
    try:
        current_followup_authority = (
            _require_completed_work_lane_archive_authority(
                lifecycle,
                str(evidence["checkout_key"]),
            )
        )
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
        return {
            "state": "foreign_or_ambiguous",
            "reason": (
                "archive-blocked-followup-authority-unavailable:"
                + type(exc).__name__
            ),
            "verified_recovery_refs": verified_refs,
        }
    if current_followup_authority != expected_followup_authority:
        return {
            "state": "foreign_or_ambiguous",
            "reason": "archive-blocked-followup-authority-drift",
            "verified_recovery_refs": verified_refs,
        }
    coordination = _linked_checkout_coordination(
        checkout,
        top_level,
        common_dir,
        branch=coordination_branch,
        owner_id=str(evidence["owner_id"]),
        include_processes=True,
        include_tasks=True,
        include_resources=True,
        ignored_lease_owner_ids=ignored_lease_owner_ids,
    )
    if coordination["blocking"]:
        return {
            "state": "foreign_or_ambiguous",
            "reason": "archive-recovery-coordination-blocked",
            "blocking_counts": coordination["blocking_counts"],
            "verified_recovery_refs": verified_refs,
        }
    core = {
        "state": "recoverable_complete",
        "fence_id": str(fence["fence_id"]),
        "evidence_sha256": str(fence["evidence_sha256"]),
        "archive_id": archive_id,
        "manifest_sha256": manifest_info["manifest_sha256"],
        "created_at_unix": manifest_info["created_at_unix"],
        "metadata_binding_sha256": _sha256_json(
            manifest_info["metadata_binding"]
        ),
        "verified_recovery_refs": verified_refs,
        "checkout_status": status,
        "physical_identity_sha256": (
            None
            if not isinstance(evidence.get("expected_physical_identity"), dict)
            else evidence["expected_physical_identity"].get("physical_identity_sha256")
        ),
        "lifecycle_preimage_sha256": (
            None if lifecycle_preimage is None else _sha256_json(lifecycle_preimage)
        ),
        "retention_preimage_sha256": (
            None if retention_preimage is None else _sha256_json(retention_preimage)
        ),
        "blocked_followup_archive_evidence_sha256": (
            None
            if current_followup_authority is None
            else current_followup_authority.get("authority_sha256")
        ),
    }
    return {
        **core,
        "assessment_sha256": _sha256_json(core),
        "manifest": manifest_info["manifest"],
        "manifest_path": manifest_info["manifest_path"],
        "purpose": manifest_info["purpose"],
        "retention_until_unix": manifest_info["retention_until_unix"],
        "metadata_binding": manifest_info["metadata_binding"],
        "lifecycle_preimage": lifecycle_preimage,
        "retention_preimage": retention_preimage,
        "blocked_followup_archive_evidence": current_followup_authority,
    }


def _complete_partial_archive(
    fence: dict[str, Any],
    *,
    expected_assessment_sha256: str,
) -> dict[str, Any]:
    lease: dict[str, Any] | None = None
    try:
        lease = _acquire_uncertainty_recovery_resources(fence)
        assessment = _archive_partial_completion_assessment(
            fence,
            ignored_lease_owner_ids=(str(lease["owner_id"]),),
        )
        if (
            assessment.get("state") != "recoverable_complete"
            or assessment.get("assessment_sha256") != expected_assessment_sha256
        ):
            return {
                "state": "still_fenced",
                "reason": "partial-archive-assessment-changed",
                "assessment": assessment,
            }
        evidence = fence["evidence"]
        manifest = assessment["manifest"]
        manifest_created = int(assessment["created_at_unix"])
        completed = _now()
        checkout_key = str(evidence["checkout_key"])
        with _operation_lock():
            with closing(_database()) as connection, connection:
                connection.execute("BEGIN IMMEDIATE")
                current_fence = connection.execute(
                    "SELECT * FROM operation_uncertainty WHERE fence_id=?",
                    (fence["fence_id"],),
                ).fetchone()
                if (
                    current_fence is None
                    or current_fence["cleared_at_unix"] is not None
                    or current_fence["evidence_sha256"] != fence["evidence_sha256"]
                ):
                    raise RuntimeError(
                        "Archive recovery fence changed during atomic completion"
                    )
                if connection.execute(
                    "SELECT 1 FROM archives WHERE archive_id=?",
                    (evidence["archive_id"],),
                ).fetchone() is not None:
                    raise RuntimeError(
                        "Archive recovery target appeared during atomic completion"
                    )
                lifecycle_row = connection.execute(
                    "SELECT * FROM lifecycle_bindings WHERE checkout_key=?",
                    (checkout_key,),
                ).fetchone()
                lifecycle_now = (
                    None if lifecycle_row is None else _lifecycle_public(lifecycle_row)
                )
                retention_row = connection.execute(
                    "SELECT * FROM retention WHERE checkout_key=?",
                    (checkout_key,),
                ).fetchone()
                retention_now = (
                    None if retention_row is None else _retention_public(retention_row)
                )
                if lifecycle_now != assessment["lifecycle_preimage"]:
                    raise RuntimeError(
                        "Archive lifecycle state changed during atomic completion"
                    )
                if retention_now != assessment["retention_preimage"]:
                    raise RuntimeError(
                        "Archive retention state changed during atomic completion"
                    )
                current_followup_authority = (
                    _require_completed_work_lane_archive_authority(
                        lifecycle_now,
                        checkout_key,
                    )
                )
                if (
                    current_followup_authority
                    != assessment.get("blocked_followup_archive_evidence")
                ):
                    raise RuntimeError(
                        "blocked durable followup archive authority changed "
                        "during recovery commit"
                    )
                retention_created = (
                    completed
                    if retention_row is None
                    else int(retention_row["created_at_unix"])
                )
                connection.execute(
                    """
                    INSERT INTO retention(
                        checkout_key, repo_common_dir, repo_path, checkout_path,
                        owner_id, purpose, retention_until_unix, expected_head,
                        expected_branch, created_at_unix, updated_at_unix
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(checkout_key) DO UPDATE SET
                        repo_common_dir=excluded.repo_common_dir,
                        repo_path=excluded.repo_path,
                        checkout_path=excluded.checkout_path,
                        owner_id=excluded.owner_id,
                        purpose=excluded.purpose,
                        retention_until_unix=excluded.retention_until_unix,
                        expected_head=excluded.expected_head,
                        expected_branch=excluded.expected_branch,
                        updated_at_unix=excluded.updated_at_unix
                    """,
                    (
                        checkout_key,
                        str(evidence["git_common_dir"]),
                        str(evidence["repo"]),
                        str(evidence["checkout_path"]),
                        str(evidence["owner_id"]),
                        str(assessment["purpose"]),
                        int(assessment["retention_until_unix"]),
                        str(evidence["expected_head"]),
                        evidence.get("expected_branch"),
                        retention_created,
                        completed,
                    ),
                )
                connection.execute(
                    """
                    INSERT INTO archives(
                        archive_id, checkout_key, repo_common_dir, repo_path,
                        checkout_path, head, branch, owner_id, purpose,
                        retention_until_unix, recovery_refs_json, manifest_path,
                        created_at_unix, cleaned_at_unix, cleanup_plan_id
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)
                    """,
                    (
                        str(evidence["archive_id"]),
                        checkout_key,
                        str(evidence["git_common_dir"]),
                        str(evidence["repo"]),
                        str(evidence["checkout_path"]),
                        str(evidence["expected_head"]),
                        evidence.get("expected_branch"),
                        str(evidence["owner_id"]),
                        str(assessment["purpose"]),
                        int(assessment["retention_until_unix"]),
                        _canonical_json(manifest["recovery_refs"]),
                        str(assessment["manifest_path"]),
                        completed,
                    ),
                )
                _mark_checkout_archived_in_connection(
                    connection,
                    checkout_key,
                    str(evidence["owner_id"]),
                    completed,
                    str(evidence["expected_head"]),
                    evidence.get("expected_branch"),
                )
                connection.commit()
        confirmed = _archive_uncertainty_readback(
            fence,
            ignored_lease_owner_ids=(str(lease["owner_id"]),),
        )
        if confirmed.get("state") != "confirmed_success":
            return {
                "state": "completion_committed_still_fenced",
                "reason": "partial-archive-completion-postcondition-failed",
                "archive_id": str(evidence["archive_id"]),
                "assessment_sha256": expected_assessment_sha256,
                "manifest_created_at_unix": manifest_created,
                "completed_at_unix": completed,
                "durable_completion_committed": True,
                "postcondition_confirmed": False,
                "fence_release_allowed": False,
                "readback": confirmed,
            }
        return {
            "state": "reconciled_success",
            "archive_id": str(evidence["archive_id"]),
            "assessment_sha256": expected_assessment_sha256,
            "manifest_created_at_unix": manifest_created,
            "completed_at_unix": completed,
            "verified_recovery_refs": confirmed["verified_recovery_refs"],
        }
    finally:
        if lease is not None:
            resources.release_resources(
                str(lease["owner_id"]),
                [item["resource_key"] for item in lease["leases"]],
                expected_leases=list(lease["leases"]),
            )



def _archive_uncertainty_readback(
    fence: dict[str, Any],
    *,
    ignored_lease_owner_ids: Iterable[str] = (),
) -> dict[str, Any]:
    evidence = fence["evidence"]
    repo = _resolve_repo(str(evidence["repo"]))
    checkout = Path(str(evidence["checkout_path"]))
    archive_id = _validate_archive_id(str(evidence["archive_id"]))
    planned_refs = list(evidence.get("planned_recovery_refs") or [])
    verified_refs = _verify_recovery_refs(repo, planned_refs)
    try:
        archive = _load_archive(archive_id)
    except ValueError:
        archive = None
    archive_dir = ARCHIVE_ROOT.expanduser() / archive_id
    if archive is not None:
        lifecycle = _strict_lifecycle_binding(str(evidence["checkout_key"]))
        if (
            verified_refs
            and all(bool(item["present"]) for item in verified_refs)
            and archive.get("checkout_key") == evidence["checkout_key"]
            and archive.get("repo_path") == evidence["repo"]
            and archive.get("checkout_path") == evidence["checkout_path"]
            and archive.get("head") == evidence["expected_head"]
            and archive.get("branch") == evidence["expected_branch"]
            and archive.get("owner_id") == evidence["owner_id"]
            and _archive_manifest_matches_uncertainty(archive, evidence)
            and (
                lifecycle is None
                or (
                    isinstance(lifecycle, dict)
                    and lifecycle.get("checkout_key") == evidence["checkout_key"]
                    and lifecycle.get("repo_common_dir") == evidence["git_common_dir"]
                    and lifecycle.get("repo_path") == evidence["repo"]
                    and lifecycle.get("checkout_path") == evidence["checkout_path"]
                    and lifecycle.get("phase") == "archived"
                    and lifecycle.get("owner_id") == evidence["owner_id"]
                    and lifecycle.get("expected_head") == evidence["expected_head"]
                    and lifecycle.get("expected_branch") == evidence["expected_branch"]
                )
            )
        ):
            return {
                "state": "confirmed_success",
                "archive_id": archive_id,
                "verified_recovery_refs": verified_refs,
            }
        return {
            "state": "still_fenced",
            "reason": "archive-readback-mismatch",
            "verified_recovery_refs": verified_refs,
        }
    if any(bool(item.get("exists")) for item in verified_refs) or archive_dir.exists() or archive_dir.is_symlink():
        partial = _archive_partial_completion_assessment(
            fence,
            ignored_lease_owner_ids=ignored_lease_owner_ids,
        )
        if partial.get("state") == "recoverable_complete":
            return partial
        return {
            "state": "still_fenced",
            "reason": "partial-archive-effects-observed",
            "partial_state": partial.get("state", "unknown"),
            "partial_reason": partial.get("reason", "partial-archive-effects-unclassified"),
            "verified_recovery_refs": partial.get(
                "verified_recovery_refs", verified_refs
            ),
            **(
                {"blocking_counts": partial["blocking_counts"]}
                if "blocking_counts" in partial
                else {}
            ),
        }
    try:
        _, _, record = _worktree_for_path(repo, checkout)
        _require_expected(
            record,
            str(evidence["expected_head"]),
            evidence.get("expected_branch"),
        )
        physical = evidence.get("expected_physical_identity")
        if isinstance(physical, dict):
            _verify_expected_physical_checkout_identity(checkout, physical)
    except Exception as exc:
        return {
            "state": "still_fenced",
            "reason": f"archive-no-effect-not-provable:{type(exc).__name__}",
            "verified_recovery_refs": verified_refs,
        }
    return {
        "state": "confirmed_no_effect",
        "archive_id": archive_id,
        "verified_recovery_refs": verified_refs,
    }


def _materialize_uncertainty_lifecycle(
    fence: dict[str, Any],
) -> dict[str, Any] | None:
    evidence = fence["evidence"]
    lifecycle = _strict_lifecycle_binding(str(evidence["checkout_key"]))
    if lifecycle is None:
        return None
    expected = {
        "checkout_key": evidence["checkout_key"],
        "repo_common_dir": evidence["git_common_dir"],
        "repo_path": evidence["repo"],
        "checkout_path": evidence["checkout_path"],
        "owner_id": evidence["owner_id"],
        "expected_head": evidence["expected_head"],
        "expected_branch": None,
    }
    if lifecycle.get("phase") != "active" or any(
        lifecycle.get(key) != value for key, value in expected.items()
    ):
        raise RuntimeError("Materialize uncertainty lifecycle binding mismatch")
    return lifecycle

def _materialize_uncertainty_retention(
    fence: dict[str, Any],
) -> dict[str, Any] | None:
    evidence = fence["evidence"]
    checkout_key = str(evidence["checkout_key"])
    connection = _readonly_connection(CHECKOUT_DB)
    if connection is None:
        raise RuntimeError("Materialize uncertainty retention store is unavailable")
    try:
        row = connection.execute(
            "SELECT * FROM retention WHERE checkout_key=?",
            (checkout_key,),
        ).fetchone()
    except sqlite3.OperationalError as exc:
        raise RuntimeError(
            "Materialize uncertainty retention readback failed"
        ) from exc
    finally:
        connection.close()
    if row is None:
        return None
    retention = _retention_public(row)
    expected = {
        "checkout_key": evidence["checkout_key"],
        "repo_common_dir": evidence["git_common_dir"],
        "repo_path": evidence["repo"],
        "checkout_path": evidence["checkout_path"],
        "owner_id": evidence["owner_id"],
        "expected_head": evidence["expected_head"],
        "expected_branch": None,
    }
    expected_purpose = (
        "detached runtime deploy source "
        + str(evidence["expected_head"])[:12]
    )
    if (
        any(retention.get(key) != value for key, value in expected.items())
        or retention.get("purpose") != expected_purpose
    ):
        raise RuntimeError("Materialize uncertainty retention binding mismatch")
    return retention


def _materialize_completed_obligation_matches_fence(
    fence: dict[str, Any],
    status: dict[str, Any],
) -> bool:
    evidence = fence["evidence"]
    if status.get("obligation_id") != evidence.get("obligation_id"):
        return False
    items = status.get("evidence")
    if not isinstance(items, list):
        return False
    expected_reference = (
        "runtime-deploy-source-materialized:"
        + str(evidence["expected_head"])
        + ":"
        + str(fence["operation_id"])
    )
    matches = [
        item
        for item in items
        if isinstance(item, dict)
        and item.get("acceptance_id") == "source-materialized"
        and item.get("status") == "passed"
        and item.get("source") == "receipt"
        and item.get("reference") == expected_reference
        and isinstance(item.get("sha256"), str)
        and SHA256_RE.fullmatch(str(item["sha256"])) is not None
    ]
    return len(matches) == 1


_MATERIALIZE_RECOVERY_REMOVAL_INTENT = (
    "checkout-operation-uncertainty-materialize-removal-intent"
)


def _checkout_operation_intent(
    fence_id: str,
    intent_kind: str,
) -> dict[str, Any] | None:
    if not isinstance(fence_id, str) or re.fullmatch(r"[0-9a-f]{32}", fence_id) is None:
        raise ValueError("fence_id must be a 32-character lowercase hex identifier")
    if not isinstance(intent_kind, str) or not intent_kind or len(intent_kind) > 128:
        raise ValueError("checkout operation intent kind is invalid")
    connection = _readonly_connection(CHECKOUT_DB)
    if connection is None:
        return None
    try:
        try:
            row = connection.execute(
                """
                SELECT intent_json, intent_sha256, created_at_unix
                FROM operation_uncertainty_intents
                WHERE fence_id=? AND intent_kind=?
                """,
                (fence_id, intent_kind),
            ).fetchone()
        except sqlite3.OperationalError as exc:
            if "no such table: operation_uncertainty_intents" in str(exc):
                return None
            raise
    finally:
        connection.close()
    if row is None:
        return None
    intent = json.loads(row["intent_json"])
    if _sha256_json(intent) != row["intent_sha256"]:
        raise RuntimeError("Checkout operation intent integrity failed")
    return {
        "intent": intent,
        "intent_sha256": row["intent_sha256"],
        "created_at_unix": row["created_at_unix"],
    }


def _persist_checkout_operation_intent(
    fence: dict[str, Any],
    intent_kind: str,
    *,
    evidence: dict[str, Any],
) -> dict[str, Any]:
    fence_id = str(fence["fence_id"])
    if re.fullmatch(r"[0-9a-f]{32}", fence_id) is None:
        raise ValueError("fence_id must be a 32-character lowercase hex identifier")
    if not isinstance(intent_kind, str) or not intent_kind or len(intent_kind) > 128:
        raise ValueError("checkout operation intent kind is invalid")
    intent = {
        "schema_version": 1,
        "kind": intent_kind,
        "fence_id": fence_id,
        "evidence": dict(evidence),
    }
    intent_sha256 = _sha256_json(intent)
    created_at_unix = _now()
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        fence_row = connection.execute(
            "SELECT * FROM operation_uncertainty WHERE fence_id=?",
            (fence_id,),
        ).fetchone()
        if fence_row is None:
            raise ValueError(f"Unknown checkout uncertainty fence: {fence_id}")
        current = _operation_uncertainty_public(fence_row)
        if current["cleared_at_unix"] is not None:
            raise RuntimeError("Checkout operation uncertainty is already cleared")
        if (
            current["evidence_sha256"] != fence.get("evidence_sha256")
            or current["operation"] != fence.get("operation")
            or current["operation_id"] != fence.get("operation_id")
        ):
            raise RuntimeError(
                "Checkout operation uncertainty changed before intent persistence"
            )
        existing = connection.execute(
            """
            SELECT intent_json, intent_sha256, created_at_unix
            FROM operation_uncertainty_intents
            WHERE fence_id=? AND intent_kind=?
            """,
            (fence_id, intent_kind),
        ).fetchone()
        if existing is not None:
            existing_intent = json.loads(existing["intent_json"])
            if (
                existing["intent_sha256"] != _sha256_json(existing_intent)
                or existing["intent_sha256"] != intent_sha256
                or existing_intent != intent
            ):
                raise RuntimeError(
                    "Checkout operation intent conflicts with existing record"
                )
            return {
                "intent": existing_intent,
                "intent_sha256": existing["intent_sha256"],
                "created_at_unix": existing["created_at_unix"],
            }
        connection.execute(
            """
            INSERT INTO operation_uncertainty_intents(
                fence_id, intent_kind, intent_json, intent_sha256, created_at_unix
            ) VALUES(?, ?, ?, ?, ?)
            """,
            (
                fence_id,
                intent_kind,
                _canonical_json(intent),
                intent_sha256,
                created_at_unix,
            ),
        )
        row = connection.execute(
            """
            SELECT intent_json, intent_sha256, created_at_unix
            FROM operation_uncertainty_intents
            WHERE fence_id=? AND intent_kind=?
            """,
            (fence_id, intent_kind),
        ).fetchone()
        if row is None:
            raise RuntimeError("Checkout operation intent insert readback is missing")
        persisted = json.loads(row["intent_json"])
        if row["intent_sha256"] != intent_sha256 or persisted != intent:
            raise RuntimeError("Checkout operation intent insert readback mismatch")
        connection.commit()
    return {
        "intent": persisted,
        "intent_sha256": intent_sha256,
        "created_at_unix": row["created_at_unix"],
    }


def _materialize_recovery_removal_intent(
    fence: dict[str, Any],
) -> dict[str, Any] | None:
    stored = _checkout_operation_intent(
        str(fence["fence_id"]),
        _MATERIALIZE_RECOVERY_REMOVAL_INTENT,
    )
    if stored is None:
        return None
    evidence = fence["evidence"]
    intent = stored["intent"]
    intent_evidence = intent.get("evidence")
    if (
        intent.get("kind") != _MATERIALIZE_RECOVERY_REMOVAL_INTENT
        or intent.get("fence_id") != fence["fence_id"]
        or not isinstance(intent_evidence, dict)
        or intent_evidence.get("path") != str(evidence["checkout_path"])
        or intent_evidence.get("repo") != str(evidence["repo"])
        or intent_evidence.get("head") != str(evidence["expected_head"])
    ):
        raise RuntimeError("Materialize recovery removal intent does not match fence")
    return stored


def _materialize_uncertainty_readback(
    fence: dict[str, Any],
) -> dict[str, Any]:
    evidence = fence["evidence"]
    repo = _resolve_repo(str(evidence["repo"]))
    checkout = Path(str(evidence["checkout_path"]))
    expected_head = _validate_git_object_id(
        str(evidence["expected_head"]), "expected_head"
    )
    if evidence.get("expected_branch") is not None:
        return {
            "state": "still_fenced",
            "reason": "materialize-expected-branch-must-be-detached",
        }
    _, common_dir, records = _worktree_records(repo)
    if str(common_dir) != str(evidence["git_common_dir"]):
        return {
            "state": "still_fenced",
            "reason": "materialize-common-dir-readback-mismatch",
        }
    matching = [record for record in records if record.get("path") == str(checkout)]
    if not matching and not os.path.lexists(checkout):
        try:
            _materialize_uncertainty_lifecycle(fence)
        except RuntimeError as exc:
            return {
                "state": "still_fenced",
                "reason": f"materialize-lifecycle-readback-mismatch:{type(exc).__name__}",
            }
        try:
            removal_intent = _materialize_recovery_removal_intent(fence)
        except Exception as exc:
            return {
                "state": "still_fenced",
                "reason": (
                    "materialize-recovery-removal-intent-readback-failed:"
                    f"{type(exc).__name__}"
                ),
            }
        if removal_intent is not None:
            return {
                "state": "recoverable_removed",
                "checkout_key": evidence["checkout_key"],
                "expected_head": expected_head,
                "recovery_removal_intent": removal_intent,
            }
        return {
            "state": "confirmed_no_effect",
            "checkout_key": evidence["checkout_key"],
            "expected_head": expected_head,
        }
    if len(matching) != 1 or not os.path.lexists(checkout):
        return {
            "state": "still_fenced",
            "reason": "materialize-outcome-remains-ambiguous",
            "matching_worktrees": len(matching),
            "path_present": os.path.lexists(checkout),
        }
    try:
        _require_expected(matching[0], expected_head, None)
        lifecycle = _materialize_uncertainty_lifecycle(fence)
        status = _worktree_status(matching[0])
    except Exception as exc:
        return {
            "state": "still_fenced",
            "reason": f"materialize-readback-mismatch:{type(exc).__name__}",
        }
    if (
        lifecycle is None
        or not matching[0].get("detached")
        or status.get("dirty") is not False
        or status.get("error") is not None
    ):
        return {
            "state": "still_fenced",
            "reason": "materialize-created-source-is-not-exact-and-clean",
        }
    return {
        "state": "recoverable_created",
        "checkout_key": evidence["checkout_key"],
        "expected_head": expected_head,
    }


def _resolve_materialize_recovery_obligation(
    fence: dict[str, Any],
    *,
    recovery_state: str,
) -> dict[str, Any]:
    import grabowski_operator_obligation as obligations

    evidence = fence["evidence"]
    obligation_id = str(evidence["obligation_id"])
    recovery_material = {
        "schema_version": 1,
        "kind": "grabowski_materialize_uncertainty_recovery",
        "fence_id": fence["fence_id"],
        "obligation_id": obligation_id,
        "checkout_key": evidence["checkout_key"],
        "expected_head": evidence["expected_head"],
        "recovery_class": "materialization_not_usable",
    }
    recovery_sha256 = _sha256_json(recovery_material)
    try:
        status = obligations.status_obligation(obligation_id)
    except FileNotFoundError:
        if recovery_state != "confirmed_no_effect":
            raise RuntimeError(
                "Materialize recovery obligation is missing while an effect may remain"
            )
        return {
            "obligation_id": obligation_id,
            "obligation_state": "absent_before_open",
            "recovery_sha256": recovery_sha256,
            "close_file_sha256": None,
            "resolution_file_sha256": None,
        }
    if status.get("state") == "completed":
        if status.get("continuation_required") is not False:
            raise RuntimeError(
                "Completed materialize recovery obligation still requires continuation"
            )
        if not _materialize_completed_obligation_matches_fence(fence, status):
            raise RuntimeError(
                "Completed materialize recovery obligation evidence does not match fence"
            )
        return {
            "obligation_id": obligation_id,
            "obligation_state": "completed_preserved",
            "recovery_sha256": recovery_sha256,
            "close_file_sha256": status.get("close_file_sha256"),
            "resolution_file_sha256": status.get("resolution_file_sha256"),
        }
    if (
        status.get("continuation_required") is False
        and status.get("resolution_disposition") in {"resolved", "superseded", "deferred"}
        and not (
            status.get("state") == "blocked"
            and status.get("resolution_disposition") in {"resolved", "superseded"}
        )
    ):
        return {
            "obligation_id": obligation_id,
            "obligation_state": f"{status.get('state')}_resolution_preserved",
            "recovery_sha256": recovery_sha256,
            "close_file_sha256": status.get("close_file_sha256"),
            "resolution_file_sha256": status.get("resolution_file_sha256"),
        }
    if status.get("state") == "open":
        close = obligations.close_obligation(
            {
                "obligation_id": obligation_id,
                "outcome": "blocked",
                "evidence": [],
                "blockers": [
                    {
                        "code": "materialization-recovered",
                        "detail": (
                            "Checkout uncertainty recovery proved that the original "
                            "deployment-source materialization did not remain usable."
                        ),
                        "reference": f"checkout-uncertainty:{fence['fence_id']}",
                        "sha256": recovery_sha256,
                    }
                ],
                "next_action": (
                    "No continuation is required for this recovered materialization; "
                    "a future deployment request may create a new obligation."
                ),
            }
        )
    elif status.get("state") == "blocked":
        if (
            status.get("resolution_disposition") in {"resolved", "superseded"}
            and status.get("continuation_required") is False
        ):
            return {
                "obligation_id": obligation_id,
                "obligation_state": "blocked_terminal_preserved",
                "recovery_sha256": recovery_sha256,
                "close_file_sha256": status.get("close_file_sha256"),
                "resolution_file_sha256": status.get("resolution_file_sha256"),
            }
        close = status
    else:
        raise RuntimeError(
            "Materialize recovery obligation is not open or blocked"
        )
    resolved = obligations.resolve_obligation(
        {
            "obligation_id": obligation_id,
            "disposition": "resolved",
            "evidence": [
                {
                    "source": "receipt",
                    "reference": f"checkout-uncertainty:{fence['fence_id']}",
                    "sha256": recovery_sha256,
                }
            ],
        }
    )
    if (
        close.get("state") != "blocked"
        or resolved.get("resolution_disposition") != "resolved"
        or resolved.get("continuation_required") is not False
    ):
        raise RuntimeError("Materialize recovery obligation did not settle terminally")
    return {
        "obligation_id": obligation_id,
        "recovery_sha256": recovery_sha256,
        "close_file_sha256": close.get("close_file_sha256"),
        "resolution_file_sha256": resolved.get("resolution_file_sha256"),
    }


def _completed_materialize_uncertainty_readback(
    fence: dict[str, Any],
    readback: dict[str, Any],
) -> dict[str, Any] | None:
    if readback.get("state") != "recoverable_created":
        return None
    evidence = fence["evidence"]
    try:
        retention = _materialize_uncertainty_retention(fence)
    except Exception as exc:
        return {
            "state": "still_fenced",
            "reason": (
                "materialize-retention-readback-failed:"
                f"{type(exc).__name__}"
            ),
            "readback": readback,
        }

    import grabowski_operator_obligation as obligations

    try:
        obligation_status = obligations.status_obligation(
            str(evidence["obligation_id"])
        )
    except FileNotFoundError:
        return None
    if obligation_status.get("state") != "completed":
        return None
    if obligation_status.get("continuation_required") is not False:
        return {
            "state": "still_fenced",
            "reason": "materialize-completed-obligation-still-requires-continuation",
            "readback": readback,
        }
    if retention is None:
        return {
            "state": "still_fenced",
            "reason": "materialize-completed-retention-missing",
            "readback": readback,
        }
    retention_until = retention.get("retention_until_unix")
    if (
        not isinstance(retention_until, int)
        or isinstance(retention_until, bool)
    ):
        return {
            "state": "still_fenced",
            "reason": "materialize-completed-retention-deadline-malformed",
            "readback": readback,
        }
    if retention_until <= _now():
        return None
    if not _materialize_completed_obligation_matches_fence(
        fence, obligation_status
    ):
        return {
            "state": "still_fenced",
            "reason": "materialize-completed-obligation-evidence-mismatch",
            "readback": readback,
        }
    return {
        "state": "confirmed_success",
        "checkout_key": evidence["checkout_key"],
        "expected_head": evidence["expected_head"],
        "completed_obligation": {
            "obligation_id": obligation_status.get("obligation_id"),
            "state": obligation_status.get("state"),
            "close_file_sha256": obligation_status.get("close_file_sha256"),
        },
        "retention": retention,
    }


def _reconcile_materialize_uncertainty(
    fence: dict[str, Any],
) -> dict[str, Any]:
    recovery = _acquire_uncertainty_recovery_resources(fence)
    try:
        readback = _materialize_uncertainty_readback(fence)
        state = str(readback.get("state"))
        if state == "confirmed_no_effect":
            try:
                retention = _materialize_uncertainty_retention(fence)
            except Exception as exc:
                return {
                    "state": "still_fenced",
                    "reason": (
                        "materialize-no-effect-retention-readback-failed:"
                        f"{type(exc).__name__}"
                    ),
                    "readback": readback,
                }
            if retention is not None:
                try:
                    if not _release_retention_exact(retention):
                        return {
                            "state": "still_fenced",
                            "reason": "materialize-no-effect-retention-release-failed",
                            "readback": readback,
                        }
                except Exception as exc:
                    return {
                        "state": "still_fenced",
                        "reason": (
                            "materialize-no-effect-retention-release-failed:"
                            f"{type(exc).__name__}"
                        ),
                        "readback": readback,
                    }
                try:
                    if _materialize_uncertainty_retention(fence) is not None:
                        return {
                            "state": "still_fenced",
                            "reason": "materialize-no-effect-retention-still-present",
                            "readback": readback,
                        }
                except Exception as exc:
                    return {
                        "state": "still_fenced",
                        "reason": (
                            "materialize-no-effect-retention-readback-failed:"
                            f"{type(exc).__name__}"
                        ),
                        "readback": readback,
                    }
            lifecycle = _materialize_uncertainty_lifecycle(fence)
            if lifecycle is not None and not _release_checkout_lifecycle_exact(lifecycle):
                return {
                    "state": "still_fenced",
                    "reason": "materialize-no-effect-lifecycle-release-failed",
                    "readback": readback,
                }
            try:
                obligation_recovery = _resolve_materialize_recovery_obligation(
                    fence,
                    recovery_state="confirmed_no_effect",
                )
            except Exception as exc:
                return {
                    "state": "still_fenced",
                    "reason": (
                        "materialize-no-effect-obligation-recovery-failed:"
                        f"{type(exc).__name__}"
                    ),
                    "readback": readback,
                }
            return {**readback, "obligation_recovery": obligation_recovery}
        if state not in {"recoverable_created", "recoverable_removed"}:
            return readback
        evidence = fence["evidence"]
        try:
            retention = _materialize_uncertainty_retention(fence)
        except Exception as exc:
            return {
                "state": "still_fenced",
                "reason": (
                    "materialize-retention-readback-failed:"
                    f"{type(exc).__name__}"
                ),
                "readback": readback,
            }
        import grabowski_operator_obligation as obligations

        obligation_status = obligations.status_obligation(
            str(evidence["obligation_id"])
        )
        completed_source_expired = False
        if obligation_status.get("state") == "completed":
            if obligation_status.get("continuation_required") is not False:
                return {
                    "state": "still_fenced",
                    "reason": "materialize-completed-obligation-still-requires-continuation",
                    "readback": readback,
                }
            if not _materialize_completed_obligation_matches_fence(
                fence, obligation_status
            ):
                return {
                    "state": "still_fenced",
                    "reason": "materialize-completed-obligation-evidence-mismatch",
                    "readback": readback,
                }
            if retention is None:
                if state != "recoverable_removed":
                    return {
                        "state": "still_fenced",
                        "reason": "materialize-completed-retention-missing",
                        "readback": readback,
                    }
                completed_source_expired = True
            else:
                retention_until_unix = retention.get("retention_until_unix")
                if (
                    not isinstance(retention_until_unix, int)
                    or isinstance(retention_until_unix, bool)
                ):
                    return {
                        "state": "still_fenced",
                        "reason": "materialize-completed-retention-deadline-invalid",
                        "readback": readback,
                    }
                if state == "recoverable_created" and retention_until_unix > _now():
                    return {
                        "state": "confirmed_success",
                        "checkout_key": evidence["checkout_key"],
                        "expected_head": evidence["expected_head"],
                        "completed_obligation": {
                            "obligation_id": obligation_status.get("obligation_id"),
                            "state": obligation_status.get("state"),
                            "close_file_sha256": obligation_status.get("close_file_sha256"),
                        },
                        "retention": retention,
                    }
                completed_source_expired = True
        repo = _resolve_repo(str(evidence["repo"]))
        checkout = Path(str(evidence["checkout_path"]))
        result: dict[str, Any] | None = None
        if state == "recoverable_created":
            operator._require_operator_mutation(
                "git_cli", path=str(checkout), repo=str(repo)
            )
            physical_identity = physical_checkout.capture_physical_checkout_identity(
                checkout
            )
            removal_intent = _persist_checkout_operation_intent(
                fence,
                _MATERIALIZE_RECOVERY_REMOVAL_INTENT,
                evidence={
                    "path": str(checkout),
                    "repo": str(evidence["repo"]),
                    "head": str(evidence["expected_head"]),
                },
            )
            base._append_audit(
                {
                    "timestamp_unix": _now(),
                    "operation": _MATERIALIZE_RECOVERY_REMOVAL_INTENT,
                    "transaction_id": fence["fence_id"],
                    "path": str(checkout),
                    "repo": str(evidence["repo"]),
                    "head": str(evidence["expected_head"]),
                    "intent_sha256": removal_intent["intent_sha256"],
                }
            )
            result = _git_mutate(
                repo,
                ["worktree", "remove", str(checkout)],
                timeout_seconds=120,
                expected_physical_identity=physical_identity,
                expected_physical_checkout=checkout,
            )
            after = _materialize_uncertainty_readback(fence)
        else:
            after = readback
        if after.get("state") != "recoverable_removed":
            return {
                "state": "still_fenced",
                "reason": "materialize-recovery-postcondition-failed",
                "readback": after,
            }
        git_returncode = result.get("returncode") if result is not None else None
        if retention is not None:
            try:
                if not _release_retention_exact(retention):
                    return {
                        "state": "still_fenced",
                        "reason": "materialize-recovery-retention-release-failed",
                        "readback": after,
                    }
            except Exception as exc:
                return {
                    "state": "still_fenced",
                    "reason": (
                        "materialize-recovery-retention-release-failed:"
                        f"{type(exc).__name__}"
                    ),
                    "readback": after,
                }
        try:
            if _materialize_uncertainty_retention(fence) is not None:
                return {
                    "state": "still_fenced",
                    "reason": "materialize-recovery-retention-still-present",
                    "readback": after,
                }
        except Exception as exc:
            return {
                "state": "still_fenced",
                "reason": (
                    "materialize-recovery-retention-readback-failed:"
                    f"{type(exc).__name__}"
                ),
                "readback": after,
            }
        lifecycle = _materialize_uncertainty_lifecycle(fence)
        if lifecycle is not None and not _release_checkout_lifecycle_exact(lifecycle):
            return {
                "state": "still_fenced",
                "reason": "materialize-recovery-lifecycle-release-failed",
                "readback": after,
            }
        if completed_source_expired:
            return {
                "state": "reconciled_success",
                "checkout_key": evidence["checkout_key"],
                "expected_head": evidence["expected_head"],
                "removed_recovery_worktree": True,
                "expired_completed_source_removed": True,
                "git_returncode": git_returncode,
                "recovery_removal_intent": after.get("recovery_removal_intent"),
                "completed_obligation": {
                    "obligation_id": obligation_status.get("obligation_id"),
                    "state": obligation_status.get("state"),
                    "close_file_sha256": obligation_status.get("close_file_sha256"),
                },
            }
        try:
            obligation_recovery = _resolve_materialize_recovery_obligation(
                fence,
                recovery_state="reconciled_success",
            )
        except Exception as exc:
            return {
                "state": "still_fenced",
                "reason": (
                    "materialize-recovery-obligation-recovery-failed:"
                    f"{type(exc).__name__}"
                ),
                "readback": after,
            }
        return {
            "state": "reconciled_success",
            "checkout_key": evidence["checkout_key"],
            "expected_head": evidence["expected_head"],
            "removed_recovery_worktree": True,
            "git_returncode": git_returncode,
            "recovery_removal_intent": after.get("recovery_removal_intent"),
            "obligation_recovery": obligation_recovery,
        }
    finally:
        resources.release_resources(
            str(recovery["owner_id"]),
            [item["resource_key"] for item in recovery["leases"]],
            expected_leases=list(recovery["leases"]),
        )


def _auto_source_cleanup_path_lease_readback(
    fence: dict[str, Any],
) -> dict[str, Any]:
    evidence = fence["evidence"]
    path_key = resources.normalize_resource_key(
        str(evidence["path_resource_key"])
    )
    expected = evidence.get("path_lease")
    if not isinstance(expected, dict):
        return {
            "state": "still_fenced",
            "reason": "auto-source-cleanup-path-lease-evidence-missing",
        }
    fields = (
        "resource_key",
        "owner_id",
        "acquired_at_unix",
        "updated_at_unix",
        "expires_at_unix",
        "metadata_sha256",
    )
    expected_snapshot = {field: expected.get(field) for field in fields}
    if (
        expected_snapshot["resource_key"] != path_key
        or expected_snapshot["owner_id"] != evidence.get("owner_id")
        or any(expected_snapshot[field] is None for field in fields)
    ):
        return {
            "state": "still_fenced",
            "reason": "auto-source-cleanup-path-lease-evidence-mismatch",
        }
    current = resources.inspect_resource(path_key)
    if current is None:
        return {
            "state": "absent",
            "resource_key": path_key,
            "expected_lease": expected_snapshot,
        }
    current_snapshot = {field: current.get(field) for field in fields}
    if current_snapshot != expected_snapshot:
        return {
            "state": "still_fenced",
            "reason": "auto-source-cleanup-path-lease-drift",
            "resource_key": path_key,
            "expected_lease": expected_snapshot,
            "observed_lease": current_snapshot,
        }
    return {
        "state": "expected",
        "resource_key": path_key,
        "expected_lease": expected_snapshot,
        "observed_lease": current_snapshot,
    }


def _auto_source_cleanup_uncertainty_readback(
    fence: dict[str, Any],
) -> dict[str, Any]:
    materialize = _materialize_uncertainty_readback(fence)
    state = materialize.get("state")
    if state == "confirmed_no_effect":
        return {
            "state": "confirmed_success",
            "checkout_key": materialize["checkout_key"],
            "expected_head": materialize["expected_head"],
            "source_absent": True,
            "materialize_readback": materialize,
        }
    if state == "recoverable_created":
        return {
            "state": "confirmed_no_effect",
            "checkout_key": materialize["checkout_key"],
            "expected_head": materialize["expected_head"],
            "source_absent": False,
            "materialize_readback": materialize,
        }
    return materialize


def _reconcile_auto_source_cleanup_uncertainty(
    fence: dict[str, Any],
    *,
    effect_leases_live: bool,
) -> dict[str, Any]:
    try:
        with _auto_source_cleanup_activity_guard(fence) as inactive:
            if not inactive:
                return {
                    "state": "still_fenced",
                    "reason": "auto-source-cleanup-owner-still-active",
                }
            if effect_leases_live:
                lease_state = _auto_source_cleanup_effect_leases_readback(fence)
                if lease_state["state"] != "expected":
                    return lease_state
            return _reconcile_auto_source_cleanup_uncertainty_guarded(
                fence,
                effect_leases_live=effect_leases_live,
            )
    except (OSError, PermissionError, RuntimeError) as exc:
        return {
            "state": "still_fenced",
            "reason": (
                "auto-source-cleanup-activity-readback-failed:"
                f"{type(exc).__name__}"
            ),
        }


def _reconcile_auto_source_cleanup_uncertainty_guarded(
    fence: dict[str, Any],
    *,
    effect_leases_live: bool,
) -> dict[str, Any]:
    recovery: dict[str, Any] | None = None
    if not effect_leases_live:
        recovery = _acquire_uncertainty_recovery_resources(fence)
    try:
        readback = _auto_source_cleanup_uncertainty_readback(fence)
        if readback.get("state") != "confirmed_success":
            return readback

        path_lease_state = _auto_source_cleanup_path_lease_readback(fence)
        if path_lease_state.get("state") == "still_fenced":
            return {
                "state": "still_fenced",
                "reason": path_lease_state["reason"],
                "readback": readback,
                "path_lease": path_lease_state,
            }

        try:
            retention = _materialize_uncertainty_retention(fence)
        except Exception as exc:
            return {
                "state": "still_fenced",
                "reason": (
                    "auto-source-cleanup-retention-readback-failed:"
                    f"{type(exc).__name__}"
                ),
                "readback": readback,
            }
        if retention is not None:
            try:
                if not _release_retention_exact(retention):
                    return {
                        "state": "still_fenced",
                        "reason": "auto-source-cleanup-retention-release-failed",
                        "readback": readback,
                    }
            except Exception as exc:
                return {
                    "state": "still_fenced",
                    "reason": (
                        "auto-source-cleanup-retention-release-failed:"
                        f"{type(exc).__name__}"
                    ),
                    "readback": readback,
                }
            if _materialize_uncertainty_retention(fence) is not None:
                return {
                    "state": "still_fenced",
                    "reason": "auto-source-cleanup-retention-still-present",
                    "readback": readback,
                }

        try:
            lifecycle = _materialize_uncertainty_lifecycle(fence)
        except Exception as exc:
            return {
                "state": "still_fenced",
                "reason": (
                    "auto-source-cleanup-lifecycle-readback-failed:"
                    f"{type(exc).__name__}"
                ),
                "readback": readback,
            }
        if lifecycle is not None:
            try:
                if not _release_checkout_lifecycle_exact(lifecycle):
                    return {
                        "state": "still_fenced",
                        "reason": "auto-source-cleanup-lifecycle-release-failed",
                        "readback": readback,
                    }
            except Exception as exc:
                return {
                    "state": "still_fenced",
                    "reason": (
                        "auto-source-cleanup-lifecycle-release-failed:"
                        f"{type(exc).__name__}"
                    ),
                    "readback": readback,
                }
            if _materialize_uncertainty_lifecycle(fence) is not None:
                return {
                    "state": "still_fenced",
                    "reason": "auto-source-cleanup-lifecycle-still-present",
                    "readback": readback,
                }

        if path_lease_state["state"] == "expected":
            expected_lease = path_lease_state["expected_lease"]
            try:
                resources.release_resources(
                    str(fence["evidence"]["owner_id"]),
                    [path_lease_state["resource_key"]],
                    expected_leases=[expected_lease],
                )
            except Exception as exc:
                return {
                    "state": "still_fenced",
                    "reason": (
                        "auto-source-cleanup-path-lease-release-failed:"
                        f"{type(exc).__name__}"
                    ),
                    "readback": readback,
                }
            if resources.inspect_resource(path_lease_state["resource_key"]) is not None:
                return {
                    "state": "still_fenced",
                    "reason": "auto-source-cleanup-path-lease-still-present",
                    "readback": readback,
                }

        return {
            **readback,
            "cleanup_state": {
                "retention_released": retention is not None,
                "lifecycle_released": lifecycle is not None,
                "path_lease_state": path_lease_state["state"],
            },
        }
    finally:
        if recovery is not None:
            resources.release_resources(
                str(recovery["owner_id"]),
                [item["resource_key"] for item in recovery["leases"]],
                expected_leases=list(recovery["leases"]),
            )


def _cleanup_uncertainty_readback(fence: dict[str, Any]) -> dict[str, Any]:
    evidence = fence["evidence"]
    repo = _resolve_repo(str(evidence["repo"]))
    checkout = Path(str(evidence["checkout_path"]))
    archive_id = _validate_archive_id(str(evidence["archive_id"]))
    plan_id = _validate_plan_id(str(evidence["plan_id"]))
    plan_sha256 = _validate_sha256(str(evidence["plan_sha256"]), "plan_sha256")
    stored = _load_dry_run(plan_id)
    archive = _load_archive(archive_id)
    if (
        stored.get("archive_id") != archive_id
        or stored.get("checkout_key") != evidence["checkout_key"]
        or stored.get("owner_id") != evidence["owner_id"]
        or stored.get("plan_sha256") != plan_sha256
    ):
        return {"state": "still_fenced", "reason": "cleanup-plan-readback-mismatch"}
    _, _, records = _worktree_records(repo)
    matching = [record for record in records if record.get("path") == str(checkout)]
    verified_refs = _verify_recovery_refs(
        repo, list(evidence.get("recovery_refs") or [])
    )
    refs_ok = bool(verified_refs) and all(bool(item["present"]) for item in verified_refs)
    if (
        not matching
        and stored.get("applied_at_unix") is not None
        and archive.get("cleaned_at_unix") is not None
        and archive.get("cleanup_plan_id") == plan_id
        and refs_ok
    ):
        return {
            "state": "confirmed_success",
            "archive_id": archive_id,
            "plan_id": plan_id,
            "verified_recovery_refs": verified_refs,
        }
    if (
        len(matching) == 1
        and stored.get("applied_at_unix") is None
        and archive.get("cleaned_at_unix") is None
        and refs_ok
    ):
        try:
            _require_expected(
                matching[0],
                str(evidence["expected_head"]),
                evidence.get("expected_branch"),
            )
            physical = evidence.get("expected_physical_identity")
            if isinstance(physical, dict):
                _verify_expected_physical_checkout_identity(checkout, physical)
        except Exception as exc:
            return {
                "state": "still_fenced",
                "reason": f"cleanup-no-effect-not-provable:{type(exc).__name__}",
            }
        return {
            "state": "confirmed_no_effect",
            "archive_id": archive_id,
            "plan_id": plan_id,
            "verified_recovery_refs": verified_refs,
        }
    if (
        not matching
        and stored.get("applied_at_unix") is None
        and archive.get("cleaned_at_unix") is None
        and refs_ok
    ):
        applied = _now()
        with _operation_lock():
            with closing(_database()) as connection, connection:
                connection.execute("BEGIN IMMEDIATE")
                current_dry = connection.execute(
                    "SELECT * FROM dry_runs WHERE plan_id=?", (plan_id,)
                ).fetchone()
                current_archive = connection.execute(
                    "SELECT * FROM archives WHERE archive_id=?", (archive_id,)
                ).fetchone()
                if (
                    current_dry is None
                    or current_archive is None
                    or current_dry["applied_at_unix"] is not None
                    or current_archive["cleaned_at_unix"] is not None
                    or current_archive["cleanup_plan_id"] is not None
                ):
                    raise RuntimeError(
                        "Cleanup reconciliation state changed during atomic readback"
                    )
                connection.execute(
                    "UPDATE dry_runs SET applied_at_unix=? WHERE plan_id=?",
                    (applied, plan_id),
                )
                connection.execute(
                    "UPDATE archives SET cleaned_at_unix=?, cleanup_plan_id=? WHERE archive_id=?",
                    (applied, plan_id, archive_id),
                )
                connection.commit()
        return {
            "state": "reconciled_success",
            "archive_id": archive_id,
            "plan_id": plan_id,
            "applied_at_unix": applied,
            "verified_recovery_refs": verified_refs,
        }
    return {
        "state": "still_fenced",
        "reason": "cleanup-outcome-remains-ambiguous",
        "verified_recovery_refs": verified_refs,
    }


@mcp.tool(name="grabowski_checkout_uncertainty_status", annotations=READ_ONLY)
def grabowski_checkout_uncertainty_status(fence_id: str = "") -> dict[str, Any]:
    """Read durable unknown-outcome fences for checkout lifecycle effects."""
    if not isinstance(fence_id, str) or (
        fence_id and re.fullmatch(r"[0-9a-f]{32}", fence_id) is None
    ):
        raise ValueError("fence_id must be a 32-character lowercase hex identifier")
    if CHECKOUT_DB.is_symlink() or not CHECKOUT_DB.is_file():
        raise RuntimeError("Checkout uncertainty store is unavailable")
    # A pinned WAL read transaction is consistent with concurrent writers;
    # neither normal WAL sidecars nor quiescent data are modified here.
    with sqlite_store.inventory_coherent_readonly_sqlite(
        CHECKOUT_DB,
        temporary_prefix="unused-checkout-uncertainty.",
        error_type=RuntimeError,
        message="Checkout uncertainty snapshot changed",
        wal_mutation_admission=lambda: operator._require_operator_mutation(
            "resource_lease"
        ),
    ) as connection:
        try:
            version = connection.execute(
                "SELECT value FROM metadata WHERE key='schema_version'"
            ).fetchone()
            if version is None or version[0] != "1":
                raise RuntimeError("Checkout uncertainty schema requires explicit migration")
            present = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' "
                "AND name='operation_uncertainty'"
            ).fetchone()
            if present is None:
                raise RuntimeError("Checkout uncertainty schema is not observable")
            if fence_id:
                rows = connection.execute(
                    "SELECT * FROM operation_uncertainty WHERE fence_id=?",
                    (fence_id,),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM operation_uncertainty "
                    "WHERE cleared_at_unix IS NULL "
                    "ORDER BY created_at_unix ASC, fence_id ASC"
                ).fetchall()
        except sqlite3.Error as exc:
            raise RuntimeError("Checkout uncertainty snapshot is unavailable") from exc
    fences = [_operation_uncertainty_public(row) for row in rows]
    if fence_id:
        if not fences:
            raise ValueError(f"Unknown checkout uncertainty fence: {fence_id}")
        return {"fences": fences, "count": 1}
    return {"fences": fences[:256], "count": len(fences), "truncated": len(fences) > 256}


def _finalize_checkout_uncertainty_reconcile(
    fence: dict[str, Any],
    readback: dict[str, Any],
    outcome: str,
) -> dict[str, Any]:
    lease_preparation = _prepare_uncertainty_fence_release(fence)
    audit = {
        "timestamp_unix": _now(),
        "operation": "checkout-operation-uncertainty-reconcile",
        "fence_id": fence["fence_id"],
        "checkout_key": fence["checkout_key"],
        "owner_id": fence["owner_id"],
        "effect_operation": fence["operation"],
        "effect_operation_id": fence["operation_id"],
        "outcome": outcome,
        "readback": readback,
        "lease_preparation": lease_preparation,
    }
    if lease_preparation["state"] != "ready":
        if outcome == "reconciled_success":
            base._append_audit(audit)
        return {
            "state": "still_fenced",
            "reason": lease_preparation["reason"],
            "fence": fence,
            "readback": readback,
            "lease_preparation": lease_preparation,
            **({"audit": audit} if outcome == "reconciled_success" else {}),
        }
    base._append_audit(audit)
    lease_release = _release_uncertainty_fence_resources(fence)
    cleared = _clear_checkout_operation_uncertainty(
        fence["fence_id"],
        outcome=outcome,
        evidence={"readback": readback, "audit_timestamp_unix": audit["timestamp_unix"]},
    )
    return {
        "state": "reconciled",
        "outcome": outcome,
        "fence": cleared,
        "lease_release": lease_release,
        "lease_preparation": lease_preparation,
        "readback": readback,
        "audit": audit,
    }


@mcp.tool(name="grabowski_checkout_uncertainty_reconcile", annotations=MUTATING)
def grabowski_checkout_uncertainty_reconcile(
    fence_id: str,
    confirmation: str,
) -> dict[str, Any]:
    """Read back one unknown checkout effect and release its fence only when proven."""
    operator._require_operator_mutation("resource_lease")
    operator._require_operator_capability("git_cli")
    if confirmation != "reconcile-checkout-operation-outcome":
        raise ValueError(
            "confirmation must be exactly 'reconcile-checkout-operation-outcome'"
        )
    fence = _load_checkout_operation_uncertainty(fence_id)
    if fence["cleared_at_unix"] is not None:
        return {"state": "already_reconciled", "fence": fence}
    wanted = set(fence["resource_keys"])
    live = [
        item
        for item in _read_resource_leases()
        if item.get("owner_id") == fence["lease_owner_id"]
        and item.get("resource_key") in wanted
    ]
    if live and fence["operation"] != "auto-source-cleanup":
        if fence["operation"] == "materialize":
            evidence = fence["evidence"]
            path_key = resources.normalize_resource_key(
                f"path:{evidence['checkout_path']}"
            )
            common_dir_key = resources.normalize_resource_key(
                f"path:{evidence['git_common_dir']}"
            )
            fence_keys = {
                resources.normalize_resource_key(str(item))
                for item in fence["resource_keys"]
            }
            live_keys = {
                resources.normalize_resource_key(str(item["resource_key"]))
                for item in live
            }
            if (
                fence_keys == {path_key, common_dir_key}
                and live_keys == {path_key}
                and len(live) == 1
            ):
                readback = _materialize_uncertainty_readback(fence)
                completed = _completed_materialize_uncertainty_readback(
                    fence, readback
                )
                if completed is not None:
                    if completed.get("state") == "still_fenced":
                        return {
                            "state": "still_fenced",
                            "fence": fence,
                            "readback": completed,
                        }
                    lease_preparation = _prepare_uncertainty_fence_release(fence)
                    if lease_preparation["state"] != "ready":
                        return {
                            "state": "still_fenced",
                            "reason": lease_preparation["reason"],
                            "fence": fence,
                            "readback": completed,
                            "lease_preparation": lease_preparation,
                        }
                    preserved_path_lease = dict(live[0])
                    audit = {
                        "timestamp_unix": _now(),
                        "operation": "checkout-operation-uncertainty-reconcile",
                        "fence_id": fence["fence_id"],
                        "checkout_key": fence["checkout_key"],
                        "owner_id": fence["owner_id"],
                        "effect_operation": fence["operation"],
                        "effect_operation_id": fence["operation_id"],
                        "outcome": "confirmed_success",
                        "readback": completed,
                        "lease_preparation": lease_preparation,
                        "source_path_lease_preserved": True,
                    }
                    base._append_audit(audit)
                    cleared = _clear_checkout_operation_uncertainty(
                        fence["fence_id"],
                        outcome="confirmed_success",
                        evidence={
                            "readback": completed,
                            "audit_timestamp_unix": audit["timestamp_unix"],
                            "preserved_path_lease": preserved_path_lease,
                        },
                    )
                    return {
                        "state": "reconciled",
                        "outcome": "confirmed_success",
                        "fence": cleared,
                        "lease_release": {
                            "released": [],
                            "preserved": [preserved_path_lease],
                        },
                        "lease_preparation": lease_preparation,
                        "readback": completed,
                        "audit": audit,
                    }
        return {
            "state": "still_fenced",
            "reason": "operation-lease-still-live",
            "fence": fence,
            "live_lease_count": len(live),
        }
    if fence["operation"] == "archive":
        readback = _archive_uncertainty_readback(fence)
    elif fence["operation"] == "cleanup":
        readback = _cleanup_uncertainty_readback(fence)
    elif fence["operation"] == "materialize":
        readback = _reconcile_materialize_uncertainty(fence)
    elif fence["operation"] == "auto-source-cleanup":
        readback = _reconcile_auto_source_cleanup_uncertainty(
            fence,
            effect_leases_live=bool(live),
        )
    else:
        raise RuntimeError("Checkout uncertainty operation is unsupported")
    outcome = str(readback.get("state"))
    if outcome == "recoverable_complete" and fence["operation"] == "archive":
        readback = _complete_partial_archive(
            fence,
            expected_assessment_sha256=str(readback["assessment_sha256"]),
        )
        outcome = str(readback.get("state"))
    if outcome == "completion_committed_still_fenced":
        audit = {
            "timestamp_unix": _now(),
            "operation": "checkout-operation-uncertainty-reconcile",
            "fence_id": fence["fence_id"],
            "checkout_key": fence["checkout_key"],
            "owner_id": fence["owner_id"],
            "effect_operation": fence["operation"],
            "effect_operation_id": fence["operation_id"],
            "outcome": outcome,
            "readback": readback,
            "durable_completion_committed": True,
            "postcondition_confirmed": False,
            "fence_release_attempted": False,
            "lease_preparation": {
                "state": "not_attempted",
                "reason": "partial-archive-completion-postcondition-failed",
            },
        }
        base._append_audit(audit)
        return {
            "state": "still_fenced",
            "reason": "partial-archive-completion-postcondition-failed",
            "fence": fence,
            "readback": readback,
            "audit": audit,
        }
    if outcome == "still_fenced":
        return {"state": "still_fenced", "fence": fence, "readback": readback}
    if outcome not in {"confirmed_success", "confirmed_no_effect", "reconciled_success"}:
        raise RuntimeError("Checkout uncertainty readback returned an invalid state")
    if fence["operation"] == "auto-source-cleanup":
        try:
            with _auto_source_cleanup_activity_guard(fence) as inactive:
                if not inactive:
                    return {
                        "state": "still_fenced",
                        "reason": "auto-source-cleanup-owner-became-active-before-fence-clear",
                        "fence": fence,
                        "readback": readback,
                    }
                return _finalize_checkout_uncertainty_reconcile(
                    fence,
                    readback,
                    outcome,
                )
        except (OSError, PermissionError, RuntimeError) as exc:
            return {
                "state": "still_fenced",
                "reason": (
                    "auto-source-cleanup-finalization-activity-readback-failed:"
                    f"{type(exc).__name__}"
                ),
                "fence": fence,
                "readback": readback,
            }
    return _finalize_checkout_uncertainty_reconcile(
        fence,
        readback,
        outcome,
    )


def _require_retention_owner(checkout_key: str, owner_id: str) -> None:
    owner = _owner(owner_id)
    existing = _retention_records([checkout_key]).get(checkout_key)
    if (
        existing is not None
        and existing["retention_until_unix"] > _now()
        and existing["owner_id"] != owner
    ):
        raise PermissionError("Active checkout retention is owned by another owner")


def _parse_worktree_list(output: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    current: dict[str, Any] = {}
    for line in output.splitlines() + [""]:
        if not line:
            if current:
                records.append(current)
                current = {}
            continue
        key, _, value = line.partition(" ")
        if key == "worktree":
            current["path"] = value
        elif key == "HEAD":
            current["head"] = value
        elif key == "branch":
            current["branch_ref"] = value
            current["branch"] = value.removeprefix("refs/heads/")
        elif key == "prunable":
            current["prunable"] = True
            current["prunable_reason"] = value
        elif key in {"bare", "detached"}:
            current[key] = True
    return records


def _worktree_records(
    repo: Path,
    *,
    timeout_seconds: int | float = DEFAULT_GIT_READ_TIMEOUT_SECONDS,
) -> tuple[Path, Path, list[dict[str, Any]]]:
    timeout_value = _git_timeout_seconds(timeout_seconds)
    top_level = _git_top_level(repo, timeout_seconds=timeout_value)
    common_dir = _git_common_dir(repo, timeout_seconds=timeout_value)
    completed = _git_read(
        repo,
        ["worktree", "list", "--porcelain"],
        timeout_seconds=timeout_value,
    )
    raw_records = _parse_worktree_list(completed.stdout)
    if not raw_records:
        raise RuntimeError("Git returned no worktree records")
    main_path = _safe_path(raw_records[0]["path"], must_exist=False)
    records: list[dict[str, Any]] = []
    for raw in raw_records:
        checkout_path = _safe_path(raw["path"], must_exist=False)
        key = _checkout_key(common_dir, checkout_path)
        record = {
            "checkout_key": key,
            "path": str(checkout_path),
            "repo_common_dir": str(common_dir),
            "repo_path": str(main_path),
            "head": raw.get("head"),
            "branch": raw.get("branch"),
            "branch_ref": raw.get("branch_ref"),
            "detached": bool(raw.get("detached")),
            "bare": bool(raw.get("bare")),
            "prunable": bool(raw.get("prunable")),
            "prunable_reason": raw.get("prunable_reason"),
            "is_main": checkout_path == main_path,
            "is_linked": checkout_path != main_path,
        }
        records.append(record)
    return top_level, common_dir, sorted(records, key=lambda item: item["path"])


def observe_worktree_records(
    repo: str | Path,
    *,
    timeout_seconds: int | float = DEFAULT_GIT_READ_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Expose canonical Git worktree records under one server-owned timeout."""
    repo_path = _resolve_repo(str(repo))
    top_level, common_dir, records = _worktree_records(
        repo_path,
        timeout_seconds=timeout_seconds,
    )
    return {
        "top_level": str(top_level),
        "repo_common_dir": str(common_dir),
        "worktrees": [dict(record) for record in records],
        "read_only": True,
    }


def _worktree_status(
    record: dict[str, Any],
    *,
    timeout_seconds: int | float = DEFAULT_GIT_READ_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    path = Path(record["path"])
    if record.get("prunable") or not path.exists():
        return {
            "returncode": None,
            "dirty": None,
            "entry_count": None,
            "untracked_count": None,
            "error": "worktree is missing or prunable",
        }
    try:
        completed = _git_read(
            path,
            ["status", "--porcelain=v1", "--untracked-files=all"],
            check=False,
            timeout_seconds=timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        return {
            "returncode": None,
            "dirty": None,
            "entry_count": None,
            "untracked_count": None,
            "error": "git status timed out",
        }
    entries = [line for line in completed.stdout.splitlines() if line]
    if completed.returncode != 0:
        return {
            "returncode": completed.returncode,
            "dirty": None,
            "entry_count": None,
            "untracked_count": None,
            "error": (completed.stderr or completed.stdout).strip(),
        }
    return {
        "returncode": completed.returncode,
        "dirty": bool(entries),
        "entry_count": len(entries),
        "untracked_count": sum(1 for line in entries if line.startswith("??")),
        "error": None,
    }


def _github_repository_slug_from_remote_url(value: str) -> str | None:
    """Return owner/repository only for one strict GitHub SSH/HTTPS URL."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or text != value.strip("\r\n") or "\x00" in text:
        return None
    if text.startswith("git@github.com:"):
        path = text.removeprefix("git@github.com:")
    else:
        try:
            parsed = urllib.parse.urlsplit(text)
            port = parsed.port
        except ValueError:
            return None
        if parsed.query or parsed.fragment or port not in {None, 22}:
            return None
        if parsed.scheme == "https":
            if (
                parsed.hostname != "github.com"
                or parsed.username is not None
                or parsed.password is not None
                or port is not None
            ):
                return None
        elif parsed.scheme == "ssh":
            if (
                parsed.hostname != "github.com"
                or parsed.username != "git"
                or parsed.password is not None
            ):
                return None
        else:
            return None
        path = parsed.path.lstrip("/")
    path = path.strip("/")
    if path.endswith(".git"):
        path = path[:-4]
    if not path or "%" in path or "\\" in path:
        return None
    parts = path.split("/")
    if len(parts) != 2:
        return None
    if any(
        part in {".", ".."}
        or re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", part) is None
        for part in parts
    ):
        return None
    return f"{parts[0]}/{parts[1]}"


def _github_pull_ref_secured_observation(
    repo: Path,
    *,
    branch: Any,
    head: str,
    timeout_seconds: int | float,
) -> dict[str, Any]:
    """Verify an exact merged GitHub PR head without trusting Git remote helpers."""
    if (
        not isinstance(branch, str)
        or not branch
        or branch != branch.strip()
        or branch.startswith("-")
        or len(branch.encode("utf-8")) > 1024
        or any(ord(character) < 32 or ord(character) == 127 for character in branch)
    ):
        return {
            "remote_secured": False,
            "remote_secured_refs": [],
            "error": None,
        }
    try:
        origin = _git_read(
            repo,
            ["config", "--get-all", "remote.origin.url"],
            check=False,
            timeout_seconds=timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        return {
            "remote_secured": False,
            "remote_secured_refs": [],
            "error": "origin identity query timed out",
        }
    if origin.returncode not in {0, 1}:
        return {
            "remote_secured": False,
            "remote_secured_refs": [],
            "error": (origin.stderr or origin.stdout).strip() or "origin identity query failed",
        }
    urls = [line.strip() for line in origin.stdout.splitlines() if line.strip()]
    if not urls:
        return {
            "remote_secured": False,
            "remote_secured_refs": [],
            "error": None,
        }
    if len(urls) != 1:
        return {
            "remote_secured": False,
            "remote_secured_refs": [],
            "error": "origin remote identity is ambiguous",
        }
    github_repo = _github_repository_slug_from_remote_url(urls[0])
    if github_repo is None:
        return {
            "remote_secured": False,
            "remote_secured_refs": [],
            "error": None,
        }

    timeout_value = _git_timeout_seconds(timeout_seconds)
    deadline = time.monotonic() + timeout_value

    def github_read(arguments: list[str]) -> dict[str, Any] | None:
        remaining = deadline - time.monotonic()
        if remaining < 1.0:
            return None
        return operator._run(
            ["gh", *arguments],
            cwd=repo,
            timeout_seconds=max(1, min(30, int(remaining))),
            max_output_bytes=64 * 1024,
        )

    listed = github_read(
        [
            "pr",
            "list",
            "--repo",
            f"github.com/{github_repo}",
            "--state",
            "merged",
            "--head",
            branch,
            "--limit",
            "20",
            "--json",
            "number,state,headRefName,headRefOid",
        ]
    )
    if listed is None or listed.get("timed_out") is True:
        return {
            "remote_secured": False,
            "remote_secured_refs": [],
            "error": "GitHub pull request query timed out",
        }
    if listed.get("returncode") != 0 or listed.get("stdout_truncated"):
        return {
            "remote_secured": False,
            "remote_secured_refs": [],
            "error": str(listed.get("stderr") or listed.get("stdout") or "GitHub pull request query failed")[:256],
        }
    try:
        payload = json.loads(str(listed.get("stdout") or ""))
    except json.JSONDecodeError:
        payload = None
    if not isinstance(payload, list):
        return {
            "remote_secured": False,
            "remote_secured_refs": [],
            "error": "GitHub pull request query returned invalid JSON",
        }
    matches = sorted(
        (
            item
            for item in payload
            if isinstance(item, dict)
            and item.get("state") == "MERGED"
            and item.get("headRefName") == branch
            and isinstance(item.get("headRefOid"), str)
            and GIT_OBJECT_RE.fullmatch(str(item["headRefOid"])) is not None
            and isinstance(item.get("number"), int)
            and not isinstance(item.get("number"), bool)
            and int(item["number"]) > 0
        ),
        key=lambda item: int(item["number"]),
        reverse=True,
    )
    if not matches:
        return {
            "remote_secured": False,
            "remote_secured_refs": [],
            "error": None,
        }
    # Branch names can be reused across many merged PRs. Preserve the bounded
    # verification budget while guaranteeing that exact head matches are tried
    # before ancestry-only candidates.
    exact_matches = [item for item in matches if item.get("headRefOid") == head]
    ancestor_candidates = [item for item in matches if item.get("headRefOid") != head]
    candidates = [*exact_matches, *ancestor_candidates][:4]

    last_error: str | None = None
    for item in candidates:
        number = int(item["number"])
        remote_ref = f"refs/pull/{number}/head"
        verified = github_read(
            [
                "api",
                "--hostname",
                "github.com",
                f"repos/{github_repo}/git/ref/pull/{number}/head",
                "--jq",
                ".object.sha",
            ]
        )
        if verified is None or verified.get("timed_out") is True:
            last_error = "GitHub pull head ref query timed out"
            break
        if verified.get("returncode") != 0 or verified.get("stdout_truncated"):
            last_error = str(
                verified.get("stderr")
                or verified.get("stdout")
                or "GitHub pull head ref query failed"
            )[:256]
            continue
        remote_head = str(verified.get("stdout") or "").strip()
        if remote_head != item.get("headRefOid"):
            last_error = "GitHub pull head ref differs from merged PR metadata"
            continue
        if remote_head == head:
            return {
                "remote_secured": True,
                "remote_secured_refs": [f"github:{github_repo}:{remote_ref}"],
                "remote_secured_relation": "exact_merged_pull_head",
                "remote_secured_head": remote_head,
                "error": None,
            }
        compared = github_read(
            [
                "api",
                "--hostname",
                "github.com",
                f"repos/{github_repo}/compare/{head}...{remote_head}",
                "--jq",
                "{status:.status,merge_base_sha:.merge_base_commit.sha}",
            ]
        )
        if compared is None or compared.get("timed_out") is True:
            last_error = "GitHub pull head ancestry query timed out"
            break
        if compared.get("returncode") != 0 or compared.get("stdout_truncated"):
            last_error = str(
                compared.get("stderr")
                or compared.get("stdout")
                or "GitHub pull head ancestry query failed"
            )[:256]
            continue
        try:
            ancestry = json.loads(str(compared.get("stdout") or ""))
        except json.JSONDecodeError:
            ancestry = None
        if (
            isinstance(ancestry, dict)
            and ancestry.get("status") == "ahead"
            and ancestry.get("merge_base_sha") == head
        ):
            return {
                "remote_secured": True,
                "remote_secured_refs": [f"github:{github_repo}:{remote_ref}"],
                "remote_secured_relation": "ancestor_of_merged_pull_head",
                "remote_secured_head": remote_head,
                "error": None,
            }
    return {
        "remote_secured": False,
        "remote_secured_refs": [],
        "error": last_error,
    }


def _remote_secured_observation(
    record: dict[str, Any],
    *,
    timeout_seconds: int | float = DEFAULT_GIT_READ_TIMEOUT_SECONDS,
    verify_github_pull_ref: bool = False,
) -> dict[str, Any]:
    """Observe durable remote evidence for the exact checkout head.

    Local remote-tracking refs remain the bounded fast path. Cleanup may opt in
    to a GitHub PR-head verification when a squash-merged source branch is no
    longer represented by a local remote-tracking ref. No fetch is performed.
    """
    path = Path(record["path"])
    head = record.get("head")
    if (
        record.get("prunable")
        or not path.exists()
        or not isinstance(head, str)
        or GIT_OBJECT_RE.fullmatch(head) is None
    ):
        return {
            "remote_secured": False,
            "remote_secured_refs": [],
            "error": "checkout head is missing or unobservable",
        }
    # Prefer the shared repository common directory for remote-tracking visibility.
    repo_for_refs = Path(record.get("repo_path") or path)
    try:
        completed = _git_read(
            repo_for_refs,
            [
                "for-each-ref",
                "--format=%(refname)",
                f"--contains={head}",
                "refs/remotes",
            ],
            check=False,
            timeout_seconds=timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        return {
            "remote_secured": False,
            "remote_secured_refs": [],
            "error": "remote ref query timed out",
        }
    if completed.returncode != 0:
        return {
            "remote_secured": False,
            "remote_secured_refs": [],
            "error": (completed.stderr or completed.stdout).strip() or "remote ref query failed",
        }
    refs = [
        line.strip()
        for line in completed.stdout.splitlines()
        if line.strip().startswith("refs/remotes/")
    ][:32]
    if refs or not verify_github_pull_ref:
        return {
            "remote_secured": bool(refs),
            "remote_secured_refs": sorted(refs),
            "error": None,
        }
    return _github_pull_ref_secured_observation(
        repo_for_refs,
        branch=record.get("branch"),
        head=head,
        timeout_seconds=timeout_seconds,
    )


def _read_resource_leases() -> list[dict[str, Any]]:
    connection = _readonly_connection(resources.RESOURCE_DB)
    if connection is None:
        return []
    try:
        resources._begin_resource_lease_projection_read(connection)
        rows = connection.execute(
            "SELECT * FROM leases WHERE expires_at_unix>? ORDER BY resource_key",
            (_now(),),
        ).fetchall()
    except sqlite3.OperationalError as exc:
        raise RuntimeError("Resource lease projection is unavailable") from exc
    finally:
        connection.close()
    return [
        {
            "resource_key": row["resource_key"],
            "owner_id": row["owner_id"],
            "purpose": row["purpose"],
            "expires_at_unix": row["expires_at_unix"],
            "metadata_sha256": row["metadata_sha256"],
        }
        for row in rows
    ]


def _resource_related(resource_key: str, paths: list[Path]) -> bool:
    if ":" not in resource_key:
        return False
    kind, value = resource_key.split(":", 1)
    if kind not in {"path", "repo"}:
        return False
    try:
        resource_path = _safe_path(value, must_exist=False)
    except (OSError, ValueError):
        return False
    return any(_paths_related(resource_path, path) for path in paths)


def _task_records(
    paths: list[Path],
    *,
    resource_paths: list[Path] | None = None,
    exact_resource_keys: Iterable[str] = (),
) -> list[dict[str, Any]]:
    """Match task CWDs narrowly while retaining explicit resource-scope overlap."""
    try:
        connection = _readonly_connection(tasks.TASK_DB)
    except sqlite3.Error as exc:
        raise RuntimeError("Task inventory projection is unavailable") from exc
    if connection is None:
        return []
    try:
        rows = connection.execute(
            """
            SELECT task_id, host, unit, state, cwd, resource_keys_json, lease_owner_id
            FROM tasks
            WHERE state IN ('launching', 'running')
            ORDER BY task_id
            """
        ).fetchall()
    except sqlite3.Error as exc:
        raise RuntimeError("Task inventory projection is unavailable") from exc
    finally:
        connection.close()
    effective_resource_paths = paths if resource_paths is None else resource_paths
    effective_exact_resource_keys = frozenset(
        str(item) for item in exact_resource_keys
    )
    results: list[dict[str, Any]] = []
    for row in rows:
        related = False
        cwd = row["cwd"]
        try:
            cwd_path = _safe_path(cwd, must_exist=False)
            related = _path_inside_any(cwd_path, paths)
        except (OSError, ValueError):
            pass
        resource_keys: list[str] = []
        try:
            raw_keys = json.loads(row["resource_keys_json"] or "[]")
            if isinstance(raw_keys, list):
                resource_keys = [str(item) for item in raw_keys if isinstance(item, str)]
                related = related or any(
                    (
                        _resource_related(key, effective_resource_paths)
                        or key in effective_exact_resource_keys
                    )
                    for key in resource_keys
                )
        except json.JSONDecodeError:
            resource_keys = []
        if related:
            results.append(
                {
                    "task_id": row["task_id"],
                    "host": row["host"],
                    "unit": row["unit"],
                    "state": row["state"],
                    "cwd": cwd,
                    "resource_keys": sorted(resource_keys),
                    "lease_owner_id": row["lease_owner_id"],
                }
            )
    return results


def _process_systemd_units(entry: Path) -> list[str]:
    try:
        content = (entry / "cgroup").read_text(
            encoding="utf-8", errors="strict"
        )
    except (OSError, UnicodeDecodeError):
        return []
    if len(content.encode("utf-8")) > 16 * 1024:
        return []
    units: set[str] = set()
    for line in content.splitlines():
        fields = line.split(":", 2)
        if len(fields) != 3:
            continue
        for segment in fields[2].split("/"):
            if (
                len(segment.encode("utf-8")) <= 256
                and re.fullmatch(r"[A-Za-z0-9_.@:-]+\.(?:service|scope)", segment)
                is not None
            ):
                units.add(segment)
    return sorted(units)


def _processes_under(paths: list[Path]) -> list[dict[str, Any]]:
    proc = Path("/proc")
    if not proc.is_dir():
        return []
    current_uid = os.getuid()
    records: list[dict[str, Any]] = []
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            if entry.stat().st_uid != current_uid:
                continue
            cwd_raw = os.readlink(entry / "cwd")
            cwd = _safe_path(cwd_raw.removesuffix(" (deleted)"), must_exist=False)
        except (FileNotFoundError, PermissionError, ProcessLookupError, OSError, ValueError):
            continue
        if not _path_inside_any(cwd, paths):
            continue
        command = ""
        try:
            command = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
        except (OSError, UnicodeDecodeError):
            pass
        record: dict[str, Any] = {
            "pid": int(entry.name),
            "cwd": str(cwd),
            "command": command,
        }
        systemd_units = _process_systemd_units(entry)
        if systemd_units:
            record["systemd_units"] = systemd_units
        records.append(record)
    return sorted(records, key=lambda item: item["pid"])


def _coordination_result(
    resource_blockers: list[dict[str, Any]],
    task_blockers: list[dict[str, Any]],
    process_blockers: list[dict[str, Any]],
) -> dict[str, Any]:
    blocking_resources = [item for item in resource_blockers if item["blocking"]]
    return {
        "resource_leases": resource_blockers,
        "tasks": task_blockers,
        "processes": process_blockers,
        "blocking": bool(blocking_resources or task_blockers or process_blockers),
        "blocking_counts": {
            "resource_leases": len(blocking_resources),
            "tasks": len(task_blockers),
            "processes": len(process_blockers),
        },
    }


def _coordination(
    paths: list[Path],
    *,
    owner_id: str | None = None,
    include_processes: bool = True,
    include_tasks: bool = True,
    include_resources: bool = True,
) -> dict[str, Any]:
    if owner_id is not None:
        _owner(owner_id)
    resource_blockers: list[dict[str, Any]] = []
    if include_resources:
        for lease in _read_resource_leases():
            if not _resource_related(lease["resource_key"], paths):
                continue
            lease = {**lease, "blocking": True}
            resource_blockers.append(lease)
    task_blockers = _task_records(paths) if include_tasks else []
    process_blockers = _processes_under(paths) if include_processes else []
    return _coordination_result(resource_blockers, task_blockers, process_blockers)


def _linked_checkout_coordination(
    checkout_path: Path,
    repo_path: Path,
    repo_common_dir: Path,
    *,
    branch: str | None = None,
    owner_id: str | None = None,
    include_processes: bool = True,
    include_tasks: bool = True,
    include_resources: bool = True,
    ignored_lease_owner_ids: Iterable[str] = (),
    resource_leases: list[dict[str, Any]] | None = None,
    inventory_processes: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if owner_id is not None:
        _owner(owner_id)
    ignored_owners = {_owner(item) for item in ignored_lease_owner_ids}
    branch_resource_key = (
        f"repo:{repo_path}:branch:{branch}" if isinstance(branch, str) and branch else None
    )
    resource_blockers: list[dict[str, Any]] = []
    if include_resources:
        for lease in (
            resource_leases if resource_leases is not None else _read_resource_leases()
        ):
            if lease["owner_id"] in ignored_owners:
                continue
            resource_key = lease["resource_key"]
            if not (
                _resource_related(resource_key, [checkout_path, repo_common_dir])
                or (branch_resource_key is not None and resource_key == branch_resource_key)
            ):
                continue
            lease = {**lease, "blocking": True}
            resource_blockers.append(lease)
    task_blockers = (
        _task_records(
            [checkout_path],
            resource_paths=[checkout_path, repo_common_dir],
            exact_resource_keys=(
                () if branch_resource_key is None else (branch_resource_key,)
            ),
        )
        if include_tasks
        else []
    )
    process_blockers = []
    if include_processes:
        if inventory_processes is None:
            process_blockers = _processes_under([checkout_path])
        else:
            process_blockers = [
                record for record in inventory_processes
                if _path_inside(Path(record["cwd"]), checkout_path)
            ]
    return _coordination_result(resource_blockers, task_blockers, process_blockers)


def _require_no_blockers(coordination: dict[str, Any]) -> None:
    if not coordination["blocking"]:
        return
    counts = coordination["blocking_counts"]
    raise RuntimeError(
        "Checkout is still coordinated by active work: "
        f"resources={counts['resource_leases']} "
        f"tasks={counts['tasks']} processes={counts['processes']}"
    )


def _retention_active(lifecycle: dict[str, Any], now: int) -> bool:
    retention = lifecycle.get("retention")
    return bool(
        isinstance(retention, dict)
        and isinstance(retention.get("retention_until_unix"), int)
        and retention["retention_until_unix"] > now
    )


def _archive_matches_checkout(
    record: dict[str, Any], lifecycle: dict[str, Any]
) -> bool:
    archive = lifecycle.get("latest_archive")
    return bool(
        isinstance(archive, dict)
        and archive.get("cleaned_at_unix") is None
        and archive.get("head") == record.get("head")
        and archive.get("branch") == record.get("branch")
    )


def _binding_consistency(
    record: dict[str, Any],
    lifecycle: dict[str, Any],
    *,
    exists: bool,
) -> dict[str, Any]:
    """Validate one durable managed binding without granting lifecycle effects."""
    binding = lifecycle.get("binding")
    retention = lifecycle.get("retention")
    archive = lifecycle.get("latest_archive")
    if not isinstance(binding, dict):
        return {
            "present": False,
            "phase": None,
            "consistent": True,
            "drift_reasons": [],
        }

    reasons: list[str] = []
    phase = binding.get("phase")
    if phase not in LIFECYCLE_PHASES:
        reasons.append("binding-phase-unsupported")
    expected_identity = {
        "checkout_key": record.get("checkout_key"),
        "repo_common_dir": record.get("repo_common_dir"),
        "repo_path": record.get("repo_path"),
        "checkout_path": record.get("path"),
        "expected_branch": record.get("branch"),
    }
    for field, expected in expected_identity.items():
        if binding.get(field) != expected:
            reasons.append(f"binding-{field.replace('_', '-')}-mismatch")
    if (record.get("prunable") or not exists) and phase != "externally_terminal_missing":
        reasons.append("bound-checkout-missing-or-prunable")

    if not isinstance(retention, dict):
        reasons.append("binding-retention-missing")
    else:
        retention_identity = {
            "checkout_key": record.get("checkout_key"),
            "repo_common_dir": record.get("repo_common_dir"),
            "repo_path": record.get("repo_path"),
            "checkout_path": record.get("path"),
            "expected_branch": record.get("branch"),
        }
        for field, expected in retention_identity.items():
            if retention.get(field) != expected:
                reasons.append(f"retention-{field.replace('_', '-')}-mismatch")
        if retention.get("owner_id") != binding.get("owner_id"):
            reasons.append("binding-retention-owner-mismatch")
        if retention.get("expected_head") != binding.get("expected_head"):
            reasons.append("binding-retention-head-mismatch")

    if phase == "active":
        if binding.get("terminal_at_unix") is not None:
            reasons.append("active-binding-has-terminal-timestamp")
        if binding.get("archived_at_unix") is not None:
            reasons.append("active-binding-has-archive-timestamp")
        if isinstance(archive, dict) and archive.get("cleaned_at_unix") is None:
            reasons.append("active-binding-has-open-archive")
    elif phase == "completed_retained":
        if binding.get("expected_head") != record.get("head"):
            reasons.append("terminal-binding-head-mismatch")
        if not isinstance(binding.get("terminal_at_unix"), int):
            reasons.append("completed-retained-terminal-timestamp-missing")
        if binding.get("archived_at_unix") is not None:
            reasons.append("completed-retained-has-archive-timestamp")
        if isinstance(archive, dict) and archive.get("cleaned_at_unix") is None:
            reasons.append("completed-retained-has-open-archive")
    elif phase == "archived":
        if binding.get("expected_head") != record.get("head"):
            reasons.append("terminal-binding-head-mismatch")
        if not isinstance(binding.get("archived_at_unix"), int):
            reasons.append("archived-timestamp-missing")
        if not _archive_matches_checkout(record, lifecycle):
            reasons.append("archived-binding-without-matching-open-archive")
        elif archive.get("owner_id") != binding.get("owner_id"):
            reasons.append("binding-archive-owner-mismatch")
    elif phase == "externally_terminal_missing":
        if not isinstance(binding.get("expected_head"), str):
            reasons.append("external-terminal-head-missing")
        if not isinstance(binding.get("terminal_at_unix"), int):
            reasons.append("external-terminal-timestamp-missing")
        if binding.get("archived_at_unix") is not None:
            reasons.append("external-terminal-has-archive-timestamp")
        if exists and not record.get("prunable"):
            reasons.append("external-terminal-checkout-reappeared")
        if isinstance(archive, dict) and archive.get("cleaned_at_unix") is None:
            reasons.append("external-terminal-has-open-archive")

    return {
        "present": True,
        "phase": phase if isinstance(phase, str) else None,
        "consistent": not reasons,
        "drift_reasons": sorted(set(reasons)),
    }


def _checkout_lifecycle_decision(
    record: dict[str, Any],
    status: dict[str, Any],
    lifecycle: dict[str, Any],
    coordination: dict[str, Any],
    *,
    exists: bool,
    now: int,
    remote_secured: bool | None = None,
) -> dict[str, Any]:
    """Classify one checkout without authorizing cleanup by classification alone."""
    retention = lifecycle.get("retention")
    archive = lifecycle.get("latest_archive")
    binding = _binding_consistency(record, lifecycle, exists=exists)
    binding_present = bool(binding["present"])
    binding_phase = binding["phase"]
    binding_consistent = bool(binding["consistent"])
    retention_is_active = _retention_active(lifecycle, now)
    archive_present = isinstance(archive, dict)
    archive_open = archive_present and archive.get("cleaned_at_unix") is None
    archive_matches = _archive_matches_checkout(record, lifecycle)
    archive_age_seconds = (
        max(0, now - int(archive["created_at_unix"]))
        if archive_present and isinstance(archive.get("created_at_unix"), int)
        else None
    )
    archive_grace_elapsed = bool(
        archive_age_seconds is not None
        and archive_age_seconds >= CHECKOUT_CLEANUP_GRACE_SECONDS
    )
    blocking = bool(coordination.get("blocking"))
    process_count = 0
    processes = coordination.get("processes")
    if isinstance(processes, list):
        process_count = len(processes)
    reasons: list[str] = []
    cleanup_candidate = False
    requires_cleanup_dry_run = False
    remote_is_secured = bool(remote_secured)

    if record["is_main"]:
        state = "main"
        hygiene_mark = "primary"
        next_step = "no_cleanup"
        reasons.append("main worktree is never a temporary checkout cleanup target")
    elif record["bare"]:
        state = "unobservable"
        hygiene_mark = "unknown"
        next_step = "inspect_bare_worktree_before_lifecycle_action"
        reasons.append("bare worktree cannot be classified as a normal linked checkout")
    elif record["prunable"] or not exists:
        if binding_phase == "externally_terminal_missing" and binding_consistent:
            state = "externally_terminal_missing"
            hygiene_mark = "terminal"
            next_step = "no_archive_or_cleanup_without_separate_recovery_contract"
            reasons.append(
                "missing managed checkout is terminal only by a receipt-bound external source decision"
            )
        else:
            state = "prunable_or_missing"
            hygiene_mark = "obsolete"
            next_step = "review_git_worktree_prune_separately"
            reasons.append("git reports the worktree as prunable or the path is missing")
    elif status["dirty"] is True:
        state = "dirty"
        hygiene_mark = "dirty"
        next_step = "review_or_retain_dirty_checkout_before_archive"
        reasons.append("checkout has staged, unstaged or untracked entries")
        if retention_is_active:
            reasons.append("active retention exists but does not make dirty state clean")
        if blocking:
            reasons.append(
                "dirty checkout has real resource coordination overlap and is coordination-blocking"
            )
        else:
            reasons.append(
                "dirty checkout is visible hygiene; dirty state is never deleted or cleaned"
            )
    elif status["dirty"] is not False:
        state = "unobservable"
        hygiene_mark = "unknown"
        next_step = "repair_status_observability_before_lifecycle_action"
        reasons.append("git status could not prove whether the checkout is clean")
    elif binding_present and not binding_consistent:
        state = "managed_lifecycle_drift"
        hygiene_mark = "unknown"
        next_step = "reconcile_managed_lifecycle_binding_before_archive_or_cleanup"
        reasons.extend(binding["drift_reasons"])
    elif binding_phase == "active":
        if retention_is_active:
            state = "retained"
            hygiene_mark = "retained"
            next_step = "wait_for_retention_or_owner_review_before_archive"
            reasons.append("consistent active managed binding has effective retention")
        else:
            state = "managed_active_attention"
            hygiene_mark = "unknown"
            next_step = "reconcile_active_binding_retention_or_terminal_truth"
            reasons.append("active managed binding has no effective retention")
    elif binding_phase == "completed_retained":
        if blocking:
            state = "completed_retained_blocked"
            hygiene_mark = "retained"
            next_step = "resolve_coordination_blockers_before_archive"
            reasons.append("terminal-retained checkout still has active coordination")
        else:
            state = "completed_retained"
            hygiene_mark = "retained"
            next_step = "archive_completed_retained_checkout_after_external_revalidation"
            reasons.append("terminal managed checkout is retained and not yet archived")
    elif binding_phase == "archived":
        if archive_present and blocking:
            state = "archived_blocked"
            hygiene_mark = "archived"
            next_step = "resolve_coordination_blockers_before_cleanup_dry_run"
            reasons.append("checkout is archived but active coordination blocks cleanup")
        elif retention_is_active:
            state = "archived_retained"
            hygiene_mark = "archived"
            next_step = "wait_for_retention_before_cleanup_dry_run"
            reasons.append("archived checkout remains protected by active retention")
        elif not archive_grace_elapsed:
            state = "archived_grace"
            hygiene_mark = "archived"
            next_step = "wait_for_archive_grace_before_cleanup_dry_run"
            reasons.append("archived checkout is still inside the recovery grace period")
        else:
            state = "cleanup_candidate"
            hygiene_mark = "obsolete"
            cleanup_candidate = True
            requires_cleanup_dry_run = True
            next_step = "run_checkout_cleanup_dry_run_before_apply"
            reasons.append(
                "terminal clean checkout has an exact recovery archive and is lease/process/retention-free"
            )
    elif archive_present and not archive_open:
        state = "archive_closed"
        hygiene_mark = "unknown"
        next_step = "inspect_restored_or_recreated_checkout_before_cleanup"
        reasons.append("latest archive record is already marked cleaned")
    elif archive_present and not archive_matches:
        state = "archive_drifted"
        hygiene_mark = "unknown"
        next_step = "refresh_archive_or_retain_before_cleanup"
        reasons.append("latest archive does not match current checkout head or branch")
    elif archive_present and blocking:
        state = "archived_blocked"
        hygiene_mark = "archived"
        next_step = "resolve_coordination_blockers_before_cleanup_dry_run"
        reasons.append("checkout is archived but active coordination blocks cleanup")
    elif archive_present and retention_is_active:
        state = "archived_retained"
        hygiene_mark = "archived"
        next_step = "wait_for_retention_before_cleanup_dry_run"
        reasons.append("archived checkout remains protected by active retention")
    elif archive_present and not archive_grace_elapsed:
        state = "archived_grace"
        hygiene_mark = "archived"
        next_step = "wait_for_archive_grace_before_cleanup_dry_run"
        reasons.append("archived checkout is still inside the recovery grace period")
    elif archive_present:
        state = "cleanup_candidate"
        hygiene_mark = "obsolete"
        cleanup_candidate = True
        requires_cleanup_dry_run = True
        next_step = "run_checkout_cleanup_dry_run_before_apply"
        reasons.append(
            "terminal clean checkout has an exact recovery archive and is lease/process/retention-free"
        )
    elif retention_is_active:
        state = "retained"
        hygiene_mark = "retained"
        next_step = "wait_for_retention_or_owner_review_before_archive"
        reasons.append("active retention owner protects this checkout")
    elif blocking:
        state = "blocked_unarchived"
        hygiene_mark = "unknown"
        next_step = "resolve_coordination_blockers_before_archive"
        reasons.append("active coordination exists and no recovery archive is present")
    else:
        state = "unclassified_clean"
        hygiene_mark = "unknown"
        next_step = "decide_retain_or_archive_using_external_truth"
        reasons.append(
            "clean linked checkout has no retention or archive; local inventory does not prove it is obsolete"
        )

    # Cleanup is never authorized for dirty checkouts or while coordination remains.
    if cleanup_candidate and (
        status.get("dirty") is not False
        or blocking
        or retention_is_active
        or process_count > 0
    ):
        cleanup_candidate = False
        requires_cleanup_dry_run = False

    return {
        "state": state,
        "hygiene_mark": hygiene_mark,
        "binding_present": binding_present,
        "binding_phase": binding_phase,
        "binding_consistent": binding_consistent,
        "binding_drift_reasons": binding["drift_reasons"],
        "retention_active": retention_is_active,
        "retention_owner_id": retention.get("owner_id") if isinstance(retention, dict) else None,
        "archive_present": archive_present,
        "archive_open": bool(archive_open),
        "archive_matches_checkout": bool(archive_matches),
        "archive_age_seconds": archive_age_seconds,
        "archive_grace_seconds": CHECKOUT_CLEANUP_GRACE_SECONDS,
        "archive_grace_elapsed": archive_grace_elapsed,
        "remote_secured": remote_is_secured,
        "coordination_blocking": blocking,
        "cleanup_candidate": cleanup_candidate,
        "requires_cleanup_dry_run": requires_cleanup_dry_run,
        "recommended_next_step": next_step,
        "reasons": reasons,
        "does_not_establish": [
            "permission_to_cleanup",
            "branch_is_obsolete",
            "safe_to_delete_branch",
            "terminal_external_work_truth_from_binding_alone",
            "permission_to_delete_dirty_state",
        ],
    }


def checkout_inventory(
    repo: str | Path,
    *,
    include_processes: bool = True,
    include_tasks: bool = True,
    include_resources: bool = True,
    git_timeout_seconds: int | float = DEFAULT_GIT_READ_TIMEOUT_SECONDS,
    observation_budget_seconds: int | float | None = None,
    max_worktrees: int | None = None,
) -> dict[str, Any]:
    git_timeout = _git_timeout_seconds(git_timeout_seconds)
    observation_budget = _observation_budget_seconds(
        observation_budget_seconds
    )
    worktree_limit = _max_inventory_worktrees(max_worktrees)
    bounded_observation = (
        observation_budget is not None or worktree_limit is not None
    )
    started_monotonic = time.monotonic()
    deadline_monotonic = (
        None
        if observation_budget is None
        else started_monotonic + observation_budget
    )

    repo_path = _resolve_repo(repo)
    top_level, common_dir, records = _worktree_records(
        repo_path,
        timeout_seconds=git_timeout,
    )
    keys = [record["checkout_key"] for record in records]
    now = _now()
    # One SQLite transaction for checkout metadata, retaining strict WAL/SHM
    # admission and source identity. Release before slow Git status probes.
    metadata_connection = _readonly_connection(CHECKOUT_DB)
    try:
        if metadata_connection is not None and not metadata_connection.in_transaction:
            metadata_connection.execute("BEGIN")
        retention = _retention_records(keys, connection=metadata_connection)
        bindings = _lifecycle_bindings(keys, connection=metadata_connection)
        archives = _latest_archives(keys, connection=metadata_connection)
        active_capacity = _active_capacity_projection(
            common_dir,
            now=now,
            max_path_observations=(
                0 if bounded_observation else MAX_ACTIVE_CAPACITY_PATH_OBSERVATIONS
            ),
            deadline_monotonic=deadline_monotonic,
            connection=metadata_connection,
        )
    finally:
        if metadata_connection is not None:
            metadata_connection.close()

    def observation_priority(record: dict[str, Any]) -> tuple[int, str]:
        key = str(record["checkout_key"])
        if record.get("is_main"):
            rank = 0
        elif key in bindings:
            rank = 1
        elif key in retention:
            rank = 2
        elif key in archives:
            rank = 3
        else:
            rank = 4
        return rank, str(record["path"])

    ordered_records = sorted(records, key=observation_priority)
    # All lifecycle and lease evidence is now in Python records. Reuse the
    # same lease observation for every checkout instead of opening a new SQLite
    # snapshot per worktree while Git status and remote-ref probes are running.
    resource_leases = _read_resource_leases() if include_resources and records else []
    _finish_inventory_readonly_snapshot()

    def remaining_git_timeout() -> float | None:
        if deadline_monotonic is None:
            return git_timeout
        remaining = deadline_monotonic - time.monotonic()
        if remaining < MIN_GIT_READ_TIMEOUT_SECONDS:
            return None
        return min(git_timeout, remaining)

    worktrees: list[dict[str, Any]] = []
    probe_errors: list[dict[str, Any]] = []
    omitted_worktree_count = 0
    attempted_worktree_count = 0
    # Advisory evidence is shared only within this inventory. Effect paths
    # must continue to call coordination without an inventory snapshot.
    inventory_processes: list[dict[str, Any]] | None = None
    for index, record in enumerate(ordered_records):
        if (
            worktree_limit is not None
            and attempted_worktree_count >= worktree_limit
        ) or (
            deadline_monotonic is not None
            and time.monotonic() >= deadline_monotonic
        ):
            omitted_worktree_count += len(ordered_records) - index
            break
        attempted_worktree_count += 1
        checkout_path = Path(record["path"])
        status_timeout = remaining_git_timeout()
        if status_timeout is None:
            omitted_worktree_count += len(ordered_records) - index
            break
        status = _worktree_status(
            record,
            timeout_seconds=status_timeout,
        )
        if bounded_observation and status.get("dirty") not in {True, False}:
            omitted_worktree_count += 1
            if len(probe_errors) < MAX_INVENTORY_PROBE_ERRORS:
                probe_errors.append(
                    {
                        "path": str(checkout_path),
                        "stage": "status",
                        "error": str(status.get("error") or "status unobservable")[:256],
                    }
                )
            continue
        if (
            deadline_monotonic is not None
            and time.monotonic() >= deadline_monotonic
        ):
            omitted_worktree_count += len(ordered_records) - index
            if len(probe_errors) < MAX_INVENTORY_PROBE_ERRORS:
                probe_errors.append(
                    {
                        "path": str(checkout_path),
                        "stage": "budget",
                        "error": "observation budget exhausted after status",
                    }
                )
            break
        if include_processes and inventory_processes is None:
            inventory_processes = _processes_under([
                Path(item["path"])
                for item in ordered_records[:worktree_limit]
            ])
        coordination = _linked_checkout_coordination(
            checkout_path,
            top_level,
            common_dir,
            branch=record.get("branch"),
            include_processes=include_processes,
            include_tasks=include_tasks,
            include_resources=include_resources,
            resource_leases=resource_leases,
            inventory_processes=inventory_processes,
        )
        lifecycle = {
            "retention": retention.get(record["checkout_key"]),
            "binding": bindings.get(record["checkout_key"]),
            "latest_archive": archives.get(record["checkout_key"]),
        }
        exists = checkout_path.exists()
        remote_timeout = remaining_git_timeout()
        remote = (
            {
                "remote_secured": False,
                "remote_secured_refs": [],
                "error": "observation budget exhausted before remote ref query",
            }
            if remote_timeout is None
            else _remote_secured_observation(
                record,
                timeout_seconds=remote_timeout,
            )
        )
        if remote.get("error") and len(probe_errors) < MAX_INVENTORY_PROBE_ERRORS:
            probe_errors.append(
                {
                    "path": str(checkout_path),
                    "stage": "remote",
                    "error": str(remote["error"])[:256],
                }
            )
        decision = _checkout_lifecycle_decision(
            record,
            status,
            lifecycle,
            coordination,
            exists=exists,
            now=now,
            remote_secured=bool(remote.get("remote_secured")),
        )
        worktrees.append(
            {
                **record,
                "exists": exists,
                "status": status,
                "coordination": coordination,
                "lifecycle": lifecycle,
                "lifecycle_state": decision["state"],
                "hygiene_mark": decision["hygiene_mark"],
                "lifecycle_decision": decision,
                "cleanup_candidate": decision["cleanup_candidate"],
                "remote_secured": bool(remote.get("remote_secured")),
                "remote_secured_refs": list(remote.get("remote_secured_refs") or []),
            }
        )
    total_worktree_count = len(ordered_records)
    observed_worktree_count = len(worktrees)
    truncated = omitted_worktree_count > 0
    body = {
        "schema_version": 1,
        "repository": str(top_level),
        "requested_repo": str(repo_path),
        "git_common_dir": str(common_dir),
        "active_capacity": active_capacity,
        "worktrees": sorted(worktrees, key=lambda item: item["path"]),
        "truncated": truncated,
        "total_worktree_count": total_worktree_count,
        "observed_worktree_count": observed_worktree_count,
        "omitted_worktree_count": omitted_worktree_count,
        "probe_errors": probe_errors,
        "probe_errors_truncated": (
            omitted_worktree_count > len(probe_errors)
            and len(probe_errors) >= MAX_INVENTORY_PROBE_ERRORS
        ),
        "observation_contract": {
            "bounded": bounded_observation,
            "git_timeout_seconds": git_timeout,
            "observation_budget_seconds": observation_budget,
            "max_worktrees": worktree_limit,
            "attempted_worktree_count": attempted_worktree_count,
            "unobserved_worktrees_are_not_reported_clean": True,
        },
    }
    return {
        **body,
        "generated_at_unix": _now(),
        "inventory_sha256": _sha256_json(body),
    }


def _worktree_for_path(repo_path: Path, checkout_path: Path) -> tuple[Path, Path, dict[str, Any]]:
    _top_level, common_dir, records = _worktree_records(repo_path)
    target = checkout_path.resolve(strict=True)
    for record in records:
        if Path(record["path"]).resolve(strict=False) == target:
            canonical_repo = _safe_path(str(record["repo_path"]), must_exist=True)
            return canonical_repo, common_dir, record
    raise ValueError(f"Path is not a linked Git worktree for this repository: {target}")


def _expected_branch(value: str | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value or value.startswith("-") or "\x00" in value:
        raise ValueError("expected_branch is invalid")
    return value


def _require_expected(record: dict[str, Any], expected_head: str, expected_branch: str | None) -> None:
    head = _validate_git_object_id(expected_head, "expected_head")
    branch = _expected_branch(expected_branch)
    if record.get("head") != head:
        raise RuntimeError(
            f"Checkout HEAD precondition failed: expected {head}, current {record.get('head')}"
        )
    if branch is not None and record.get("branch") != branch:
        raise RuntimeError(
            f"Checkout branch precondition failed: expected {branch}, current {record.get('branch')}"
        )


def _require_linked(record: dict[str, Any]) -> Path:
    if not record["is_linked"]:
        raise PermissionError("The main worktree is not a temporary linked checkout")
    if record["bare"] or record["prunable"]:
        raise RuntimeError("Checkout is bare or prunable and cannot be managed safely")
    path = Path(record["path"])
    if not path.is_dir():
        raise FileNotFoundError(f"Checkout path is missing: {path}")
    if (path / ".git").is_symlink():
        raise PermissionError("Symlinked checkout metadata is not allowed")
    return path


def _require_clean_linked(record: dict[str, Any]) -> dict[str, Any]:
    _require_linked(record)
    status = _worktree_status(record)
    if status["dirty"] is not False:
        raise RuntimeError("Checkout must be clean before archival or cleanup")
    return status


def _new_archive_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{uuid.uuid4().hex[:12]}"


def _archive_directory(archive_id: str) -> Path:
    root = ARCHIVE_ROOT
    if root.is_symlink():
        raise PermissionError(f"Checkout archive root may not be a symlink: {root}")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    resolved = root.resolve(strict=True)
    path = resolved / _validate_archive_id(archive_id)
    path.mkdir(mode=0o700)
    return path


def _write_json_evidence(path: Path, payload: dict[str, Any]) -> None:
    data = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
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


def _check_ref_format(repo: Path, ref: str) -> None:
    _git_read(repo, ["check-ref-format", ref])


def _create_recovery_ref(
    repo: Path,
    ref: str,
    target: str,
    *,
    expected_physical_identity: dict[str, Any] | None = None,
    expected_physical_checkout: Path | None = None,
) -> dict[str, Any]:
    _check_ref_format(repo, ref)
    result = _git_mutate(
        repo,
        ["update-ref", "--create-reflog", ref, target],
        expected_physical_identity=expected_physical_identity,
        expected_physical_checkout=expected_physical_checkout,
    )
    verified = _git_read(repo, ["rev-parse", "--verify", f"{ref}^{{commit}}"]).stdout.strip()
    if verified != target:
        raise RuntimeError(f"Recovery ref verification failed: {ref}")
    return {"ref": ref, "target": target, "result": result}


def _verify_recovery_refs(repo: Path, recovery_refs: list[dict[str, str]]) -> list[dict[str, Any]]:
    verified: list[dict[str, Any]] = []
    for item in recovery_refs:
        ref = item["ref"]
        target = item["target"]
        symbolic = _git_read(
            repo,
            ["symbolic-ref", "-q", ref],
            check=False,
        )
        direct = symbolic.returncode != 0
        raw = _git_read(
            repo,
            ["rev-parse", "--verify", ref],
            check=False,
        )
        current = _git_read(
            repo,
            ["rev-parse", "--verify", f"{ref}^{{commit}}"],
            check=False,
        )
        exists = raw.returncode == 0
        observed_target = raw.stdout.strip() if exists else None
        verified.append(
            {
                "ref": ref,
                "target": target,
                "exists": exists,
                "observed_target": observed_target,
                "direct": direct,
                "symbolic_target": symbolic.stdout.strip() if not direct else None,
                "present": (
                    direct
                    and exists
                    and observed_target == target
                    and current.returncode == 0
                    and current.stdout.strip() == target
                ),
            }
        )
    return verified


@mcp.tool(name="grabowski_checkout_binding_terminal_preview", annotations=MUTATING)
def grabowski_checkout_binding_terminal_preview(checkout_key: str) -> dict[str, Any]:
    """Preview an evidence-bound terminal transition; SQLite WAL observation needs mutation admission."""
    operator._require_operator_mutation("resource_lease")
    operator._require_operator_capability("git_cli")
    operator._require_operator_capability("github_cli")
    from grabowski_checkout_terminal_reconciliation import preview

    return preview(checkout_key)


@mcp.tool(name="grabowski_checkout_binding_terminal_apply", annotations=MUTATING)
def grabowski_checkout_binding_terminal_apply(
    checkout_key: str,
    owner_id: str,
    expected_preview_sha256: str,
    preview_created_at_unix: int,
    confirmation: str,
) -> dict[str, Any]:
    """CAS-apply one source-bound terminal state without archive or cleanup effects."""
    operator._require_operator_mutation("resource_lease")
    operator._require_operator_capability("git_cli")
    operator._require_operator_capability("github_cli")
    from grabowski_checkout_terminal_reconciliation import apply

    return apply(
        checkout_key,
        owner_id,
        expected_preview_sha256,
        preview_created_at_unix,
        confirmation,
    )



def _expired_same_lane_catchup_evidence(
    *,
    record: dict[str, Any],
    lifecycle: dict[str, Any],
    retention: dict[str, Any],
    owner_id: str,
    observed_at_unix: int,
    ignored_lease_owner_ids: Iterable[str] = (),
) -> dict[str, Any]:
    """Prove a uniquely bound, clean, unpublished same-lane catchup after expiry.

    Expiry never establishes terminality or transferable ownership. The original
    Work Lane, its original physical checkout and its exact resource manifest
    are mandatory evidence, not hints reconstructed from a Git branch name.
    """
    source = lifecycle.get("source")
    lane_id = source.get("id") if isinstance(source, dict) else None
    if (
        not isinstance(source, dict)
        or source.get("kind") != "work_lane"
        or not isinstance(lane_id, str)
        or re.fullmatch(r"[0-9a-f]{32}", lane_id) is None
        or owner_id != f"lane:{lane_id}"
        or retention.get("owner_id") != owner_id
        or retention.get("expected_head") != record.get("head")
        or lifecycle.get("expected_head") == record.get("head")
        or lifecycle.get("expected_branch") != record.get("branch")
        or retention.get("expected_branch") != record.get("branch")
        or lifecycle.get("retention_until_unix", 0) > observed_at_unix
        or retention.get("retention_until_unix", 0) > observed_at_unix
    ):
        raise RuntimeError("expired catchup requires exact same-owner Work Lane ancestry")

    import grabowski_work_acquire as work_acquire
    import grabowski_physical_checkout as physical_checkout

    inputs = work_acquire._stored_lane_inputs(lane_id)
    with work_acquire._lane_lock(lane_id) as receipt_path:
        lane = work_acquire._read_state(receipt_path)
    if (
        not isinstance(lane, dict)
        or lane.get("state") != "ready"
        or lane.get("decision") not in {"ISOLATE_AND_EXECUTE", "CONTINUE_EXISTING"}
        or lane.get("terminal_closeout") is not None
        or lane.get("terminal_closeout_pending") is not None
        or lane.get("writer_job") is not None
        or lane.get("writer_start") is not None
        or lane.get("inputs_sha256") != work_acquire._sha(inputs)
        or inputs.get("lease_owner_id") != owner_id
        or inputs.get("repo") != record.get("repo_path")
        or inputs.get("target_path") != record.get("path")
        or inputs.get("branch") != record.get("branch")
        or inputs.get("base_head") != lifecycle.get("expected_head")
        or work_acquire._lifecycle_source(inputs) != source
    ):
        raise RuntimeError("expired catchup has no exact active source-lane authority")

    worktree_receipt = lane.get("worktree_receipt")
    original_lifecycle = (
        worktree_receipt.get("lifecycle")
        if isinstance(worktree_receipt, dict) else None
    )
    original_physical = (
        original_lifecycle.get("physical_checkout")
        if isinstance(original_lifecycle, dict) else None
    )
    if (
        not isinstance(worktree_receipt, dict)
        or worktree_receipt.get("result_state") not in {"CREATED", "ALREADY_CORRECT"}
        or not isinstance(original_lifecycle, dict)
        or original_lifecycle.get("checkout_key") != record.get("checkout_key")
        or original_lifecycle.get("owner_id") != owner_id
        or original_lifecycle.get("checkout_path") != record.get("path")
        or original_lifecycle.get("expected_head") != lifecycle.get("expected_head")
        or original_lifecycle.get("expected_branch") != record.get("branch")
        or not isinstance(original_physical, dict)
    ):
        raise RuntimeError("expired catchup original checkout receipt is incomplete")
    try:
        physical = physical_checkout.verify_physical_checkout_identity(
            original_physical, allow_historical_device_remap=True
        )
    except physical_checkout.PhysicalCheckoutIdentityError as exc:
        raise RuntimeError("expired catchup physical checkout identity drifted") from exc
    if physical["physical_identity_sha256"] == original_physical["physical_identity_sha256"]:
        physical_transition = "exact"
    else:
        physical_transition = "uniform_device_renumber"

    keys = resources.normalize_resource_keys(inputs.get("resource_keys", []))
    expected_keys = {
        resources.normalize_resource_key(f"path:{record['path']}"),
        resources.normalize_resource_key(
            f"repo:{record['repo_path']}:branch:{record['branch']}"
        ),
    }
    if not expected_keys.issubset(keys):
        raise RuntimeError("expired catchup lane has no exact checkout and branch claims")
    if _active_checkout_operation_uncertainties(
        [*keys, resources.normalize_resource_key(f"path:{record['repo_common_dir']}")]
    ):
        raise RuntimeError("expired catchup has unresolved checkout-effect fences")
    ignored = set(ignored_lease_owner_ids)
    for key in keys:
        active = resources.inspect_resource(key)
        if active is not None and (
            active.get("owner_id") != owner_id or owner_id not in ignored
        ):
            raise RuntimeError("expired catchup lease is active or owned by another writer")

    return {
        "lane_id": lane_id,
        "lane_receipt_sha256": lane["receipt_sha256"],
        "worktree_receipt_sha256": worktree_receipt.get("durable_receipt_sha256"),
        "physical_identity_sha256": physical["physical_identity_sha256"],
        "original_physical_identity_sha256": original_physical["physical_identity_sha256"],
        "physical_identity_transition": physical_transition,
        "resource_keys": keys,
        "lease_purpose": inputs["purpose"],
        "lease_ttl_seconds": inputs["ttl_seconds"],
        "lease_metadata": {
            "schema_version": 1,
            "kind": work_acquire.LANE_KIND,
            "lane_id": lane_id,
            "controller_actor": inputs["controller"]["actor"],
            "controller_role": "controller",
            "scoped_writer_actor": None,
            "source": inputs["source"],
            "lifecycle_source": source,
            "repo": inputs["repo"],
            "branch": inputs["branch"],
            "target_path": inputs["target_path"],
        },
        "retention_until_unix": observed_at_unix + 12 * 3600,
    }

def _binding_identity_rebind_state(
    *,
    repo: str,
    checkout_path: str,
    owner_id: str,
    expected_head: str,
    expected_branch: str,
    observed_at_unix: int,
    ignored_lease_owner_ids: Iterable[str] = (),
) -> dict[str, Any]:
    owner = _owner(owner_id)
    head = _validate_git_object_id(expected_head, "expected_head")
    branch = _expected_branch(expected_branch)
    if branch is None:
        raise ValueError("checkout identity rebind requires a named branch")
    repo_path = _resolve_repo(repo)
    checkout = _safe_path(checkout_path, must_exist=True)
    _reject_evidence_checkout(checkout)
    _, common_dir, record = _worktree_for_path(repo_path, checkout)
    canonical_repo = _safe_path(str(record["repo_path"]), must_exist=True)
    if _git_common_dir(canonical_repo) != common_dir:
        raise RuntimeError(
            "Checkout canonical repository path does not match the Git common-dir"
        )
    status = _require_clean_linked(record)
    _require_expected(record, head, branch)
    coordination = _linked_checkout_coordination(
        checkout,
        canonical_repo,
        common_dir,
        branch=record.get("branch"),
        owner_id=owner,
        include_processes=True,
        include_tasks=True,
        include_resources=True,
        ignored_lease_owner_ids=ignored_lease_owner_ids,
    )
    _require_no_blockers(coordination)

    connection = _readonly_connection(CHECKOUT_DB)
    if connection is None:
        raise RuntimeError("Checkout lifecycle database is missing")
    try:
        lifecycle_row = connection.execute(
            "SELECT * FROM lifecycle_bindings WHERE checkout_key=?",
            (record["checkout_key"],),
        ).fetchone()
        retention_row = connection.execute(
            "SELECT * FROM retention WHERE checkout_key=?",
            (record["checkout_key"],),
        ).fetchone()
        archive_rows = connection.execute(
            """
            SELECT * FROM archives
            WHERE checkout_key=? AND cleaned_at_unix IS NULL
            ORDER BY created_at_unix DESC, archive_id DESC
            """,
            (record["checkout_key"],),
        ).fetchall()
        superseded_archive_ids = _archive_supersession_ids(connection)
        archive_row = next(
            (
                candidate
                for candidate in archive_rows
                if candidate["archive_id"] not in superseded_archive_ids
            ),
            None,
        )
    finally:
        connection.close()
    if lifecycle_row is None or retention_row is None:
        raise RuntimeError(
            "Checkout identity rebind requires lifecycle and retention rows"
        )
    lifecycle = _lifecycle_public(lifecycle_row)
    retention = _retention_public(retention_row)
    if lifecycle["owner_id"] != owner or retention["owner_id"] != owner:
        raise PermissionError(
            "Checkout identity rebind requires one unchanged owner"
        )
    if lifecycle["phase"] != "active":
        raise RuntimeError(
            "Checkout identity rebind is limited to active lifecycle bindings"
        )
    if archive_row is not None:
        raise RuntimeError(
            "Checkout identity rebind is unavailable after archive creation"
        )
    expired_retention = retention["retention_until_unix"] <= observed_at_unix
    static_identity = {
        "checkout_key": record["checkout_key"],
        "repo_common_dir": str(common_dir),
        "checkout_path": str(checkout),
    }
    for row_name, row in (("lifecycle", lifecycle), ("retention", retention)):
        for field, expected in static_identity.items():
            if row[field] != expected:
                raise RuntimeError(
                    f"Checkout {row_name} {field} changed before identity rebind"
                )

    consistency = _binding_consistency(
        record,
        {"binding": lifecycle, "retention": retention, "latest_archive": None},
        exists=True,
    )
    drift_reasons = consistency["drift_reasons"]
    branch_drift_reasons = [
        "binding-expected-branch-mismatch",
        "retention-expected-branch-mismatch",
    ]
    lifecycle_catchup_drift_reasons = {
        "binding-expected-branch-mismatch",
        "binding-retention-head-mismatch",
    }
    repo_path_drift_reasons = {
        "binding-repo-path-mismatch",
        "retention-repo-path-mismatch",
    }
    recorded_head = _validate_git_object_id(
        lifecycle["expected_head"], "recorded expected_head"
    )
    recorded_branch = lifecycle["expected_branch"]

    if drift_reasons == branch_drift_reasons:
        rebind_mode = "branch_rename"
        if recorded_branch == branch:
            raise RuntimeError(
                "Checkout identity rebind requires an observed branch rename"
            )
        lineage = _git_read(
            canonical_repo,
            ["merge-base", "--is-ancestor", recorded_head, head],
            check=False,
        )
        if lineage.returncode != 0:
            raise RuntimeError(
                "Checkout identity rebind current head does not descend from recorded head"
            )
        head_lineage = {
            "recorded_head": recorded_head,
            "current_head": head,
            "recorded_head_is_ancestor": True,
        }
    elif (
        drift_reasons
        and set(drift_reasons).issubset(lifecycle_catchup_drift_reasons)
        and retention["expected_head"] == head
        and retention["expected_branch"] == branch
        and (
            lifecycle["expected_head"] != retention["expected_head"]
            or lifecycle["expected_branch"] != retention["expected_branch"]
        )
    ):
        rebind_mode = "lifecycle_catchup"
        lineage = _git_read(
            canonical_repo,
            ["merge-base", "--is-ancestor", recorded_head, head],
            check=False,
        )
        if lineage.returncode != 0:
            raise RuntimeError(
                "Checkout identity rebind current head does not descend from recorded head"
            )
        head_lineage = {
            "recorded_head": recorded_head,
            "current_head": head,
            "recorded_head_is_ancestor": True,
        }
    elif drift_reasons and set(drift_reasons).issubset(repo_path_drift_reasons):
        rebind_mode = "repo_path_canonicalization"
        if recorded_head != head or retention["expected_head"] != head:
            raise RuntimeError(
                "Checkout repo-path rebind requires unchanged recorded and current heads"
            )
        if recorded_branch != branch or retention["expected_branch"] != branch:
            raise RuntimeError(
                "Checkout repo-path rebind requires unchanged recorded and current branches"
            )
        for row_name, row in (("lifecycle", lifecycle), ("retention", retention)):
            stored_repo_path = row.get("repo_path")
            if not isinstance(stored_repo_path, str) or not stored_repo_path:
                raise RuntimeError(
                    f"Checkout {row_name} repo_path is invalid before identity rebind"
                )
            stored_repo = _resolve_repo(stored_repo_path)
            if _git_common_dir(stored_repo) != common_dir:
                raise RuntimeError(
                    f"Checkout {row_name} repo_path belongs to another Git common-dir"
                )
        head_lineage = {
            "recorded_head": recorded_head,
            "current_head": head,
            "recorded_head_is_ancestor": True,
        }
    else:
        raise RuntimeError(
            "Checkout identity rebind requires exactly one supported identity drift mode"
        )

    expired_lane_recovery = None
    if expired_retention:
        if (
            rebind_mode != "lifecycle_catchup"
            or drift_reasons != ["binding-retention-head-mismatch"]
        ):
            raise RuntimeError("Checkout retention expired before identity rebind")
        expired_lane_recovery = _expired_same_lane_catchup_evidence(
            record=record,
            lifecycle=lifecycle,
            retention=retention,
            owner_id=owner,
            observed_at_unix=observed_at_unix,
            ignored_lease_owner_ids=ignored_lease_owner_ids,
        )
        rebind_mode = "expired_same_lane_lifecycle_catchup"

    remote = _remote_secured_observation(
        record, verify_github_pull_ref=True
    )
    if remote.get("remote_secured") is not True and expired_lane_recovery is None:
        raise RuntimeError(
            "Checkout identity rebind requires the current head to be remote-secured"
        )
    material = {
        "schema_version": 1,
        "kind": "checkout_binding_identity_rebind_preview",
        "observed_at_unix": observed_at_unix,
        "expires_at_unix": observed_at_unix + BINDING_IDENTITY_REBIND_PREVIEW_TTL_SECONDS,
        "rebind_mode": rebind_mode,
        "checkout": {
            "checkout_key": record["checkout_key"],
            "repo_common_dir": str(common_dir),
            "repo_path": str(canonical_repo),
            "checkout_path": str(checkout),
            "head": head,
            "branch": branch,
            "dirty": status["dirty"],
            "entry_count": status["entry_count"],
        },
        "owner_id": owner,
        "lifecycle": lifecycle,
        "lifecycle_sha256": _sha256_json(lifecycle),
        "retention": retention,
        "retention_sha256": _sha256_json(retention),
        "allowed_drift_reasons": drift_reasons,
        "head_lineage": head_lineage,
        **({"expired_lane_recovery": expired_lane_recovery} if expired_lane_recovery is not None else {}),
        "remote": remote,
        "coordination": coordination,
        "target_identity": {
            "repo_path": str(canonical_repo),
            "expected_head": head,
            "expected_branch": branch,
        },
        "does_not_establish": [
            "permission_to_archive",
            "permission_to_cleanup",
            "permission_to_delete_checkout",
            "permission_to_delete_branch",
            "permission_to_change_checkout_branch",
            "permission_to_adopt_dirty_work",
            "permission_to_change_checkout_owner",
            "permission_to_change_git_history",
            "permission_to_move_checkout",
        ],
    }
    digest = _sha256_json(material)
    return {
        **material,
        "snapshot_sha256": digest,
        "confirmation": (
            f"{BINDING_IDENTITY_REBIND_CONFIRMATION}:{record['checkout_key']}:{digest}"
        ),
    }


def _binding_identity_rebind_state_for_key(
    checkout_key: str,
    *,
    observed_at_unix: int,
    ignored_lease_owner_ids: Iterable[str] = (),
) -> dict[str, Any]:
    key = _validate_sha256(checkout_key, "checkout_key")
    lifecycle = _lifecycle_bindings([key]).get(key)
    if not isinstance(lifecycle, dict):
        raise RuntimeError("Checkout identity rebind requires an active lifecycle binding")
    checkout_path = _safe_path(str(lifecycle["checkout_path"]), must_exist=True)
    repo_path = _resolve_repo(checkout_path)
    _, common_dir, record = _worktree_for_path(repo_path, checkout_path)
    if record["checkout_key"] != key:
        raise RuntimeError("Checkout identity rebind key no longer matches Git worktree")
    if lifecycle["repo_common_dir"] != str(common_dir):
        raise RuntimeError(
            "Checkout lifecycle common-dir no longer matches the observed worktree"
        )
    branch = record.get("branch")
    if not isinstance(branch, str) or not branch:
        raise RuntimeError("Checkout identity rebind requires a named current branch")
    head = record.get("head")
    if not isinstance(head, str):
        raise RuntimeError("Checkout identity rebind requires a current head")
    return _binding_identity_rebind_state(
        repo=str(checkout_path),
        checkout_path=str(checkout_path),
        owner_id=str(lifecycle["owner_id"]),
        expected_head=head,
        expected_branch=branch,
        observed_at_unix=observed_at_unix,
        ignored_lease_owner_ids=ignored_lease_owner_ids,
    )


@mcp.tool(name="grabowski_checkout_binding_identity_rebind_preview", annotations=MUTATING)
def grabowski_checkout_binding_identity_rebind_preview(
    checkout_key: str,
) -> dict[str, Any]:
    """Preview identity repair through mutation admission before SQLite WAL observation."""
    operator._require_operator_mutation("resource_lease")
    operator._require_operator_capability("git_cli")
    operator._require_operator_capability("github_cli")
    return _binding_identity_rebind_state_for_key(
        checkout_key, observed_at_unix=_now()
    )


def _apply_expired_same_lane_rebind(
    planned: dict[str, Any], *, owner_id: str
) -> dict[str, Any]:
    """One same-owner, CAS-protected recovery; preserve the original writer lane.

    Reacquire only the original lane's exact path and branch claims. Database
    preimages and original source receipt are checked again while those claims
    are held. A post-commit audit error retains the owner leases for readback.
    """
    import grabowski_work_acquire as work_acquire

    recovery = planned["expired_lane_recovery"]
    owner = _owner(owner_id)
    checkout_key = planned["checkout"]["checkout_key"]
    keys = resources.normalize_resource_keys(recovery["resource_keys"])
    new_until = int(recovery["retention_until_unix"])
    if new_until <= _now() + 600:
        raise RuntimeError("expired same-lane recovery retention window is no longer sufficient")

    acquired = resources.acquire_resources(
        owner,
        keys,
        purpose=recovery["lease_purpose"],
        ttl_seconds=int(recovery["lease_ttl_seconds"]),
        metadata=recovery["lease_metadata"],
    )
    lease_snapshots = [
        {field: item[field] for field in resources.LEASE_SNAPSHOT_KEYS}
        for item in acquired["leases"]
    ]
    committed = False
    try:
        if sorted(item["resource_key"] for item in acquired["leases"]) != keys:
            raise RuntimeError("expired same-lane recovery did not acquire exact lane claims")
        current = _binding_identity_rebind_state_for_key(
            checkout_key,
            observed_at_unix=planned["observed_at_unix"],
            ignored_lease_owner_ids=[owner],
        )
        if current["snapshot_sha256"] != planned["snapshot_sha256"]:
            raise RuntimeError("expired same-lane recovery snapshot changed after lease acquisition")
        if current.get("rebind_mode") != "expired_same_lane_lifecycle_catchup":
            raise RuntimeError("expired same-lane recovery mode changed")
        with work_acquire._lane_lock(recovery["lane_id"]) as receipt_path:
            lane = work_acquire._read_state(receipt_path)
            if (
                not isinstance(lane, dict)
                or lane.get("receipt_sha256") != recovery["lane_receipt_sha256"]
                or lane.get("state") != "ready"
                or lane.get("terminal_closeout") is not None
                or lane.get("terminal_closeout_pending") is not None
            ):
                raise RuntimeError("expired same-lane source receipt changed before commit")
            applied_at = _now()
            with _operation_lock(), closing(_database()) as connection, connection:
                connection.execute("BEGIN IMMEDIATE")
                lifecycle_row = connection.execute(
                    "SELECT * FROM lifecycle_bindings WHERE checkout_key=?",
                    (checkout_key,),
                ).fetchone()
                retention_row = connection.execute(
                    "SELECT * FROM retention WHERE checkout_key=?",
                    (checkout_key,),
                ).fetchone()
                if lifecycle_row is None or retention_row is None:
                    raise RuntimeError("expired same-lane recovery preimages disappeared")
                lifecycle_before = _lifecycle_public(lifecycle_row)
                retention_before = _retention_public(retention_row)
                if (
                    _sha256_json(lifecycle_before) != planned["lifecycle_sha256"]
                    or _sha256_json(retention_before) != planned["retention_sha256"]
                    or lifecycle_before["owner_id"] != owner
                    or retention_before["owner_id"] != owner
                    or lifecycle_before["phase"] != "active"
                ):
                    raise RuntimeError("expired same-lane recovery database preimage drifted")
                lifecycle_stamp = max(applied_at, lifecycle_before["updated_at_unix"] + 1)
                retention_stamp = max(applied_at, retention_before["updated_at_unix"] + 1)
                new_head = planned["target_identity"]["expected_head"]
                new_branch = planned["target_identity"]["expected_branch"]
                changed_lifecycle = connection.execute(
                    "UPDATE lifecycle_bindings SET expected_head=?, retention_until_unix=?, "
                    "updated_at_unix=? WHERE checkout_key=? AND owner_id=? AND phase='active' "
                    "AND expected_head=? AND expected_branch=? AND updated_at_unix=?",
                    (
                        new_head, new_until, lifecycle_stamp, checkout_key, owner,
                        lifecycle_before["expected_head"], new_branch,
                        lifecycle_before["updated_at_unix"],
                    ),
                )
                changed_retention = connection.execute(
                    "UPDATE retention SET retention_until_unix=?, updated_at_unix=? "
                    "WHERE checkout_key=? AND owner_id=? AND expected_head=? "
                    "AND expected_branch=? AND updated_at_unix=?",
                    (
                        new_until, retention_stamp, checkout_key, owner,
                        retention_before["expected_head"], new_branch,
                        retention_before["updated_at_unix"],
                    ),
                )
                if changed_lifecycle.rowcount != 1 or changed_retention.rowcount != 1:
                    raise RuntimeError("expired same-lane recovery lost exact database CAS")
                connection.commit()
                # From this point the owner claims must survive any readback,
                # audit, or connection-close failure until exact reconciliation.
                committed = True
                after_lifecycle_row = connection.execute(
                    "SELECT * FROM lifecycle_bindings WHERE checkout_key=?",
                    (checkout_key,),
                ).fetchone()
                after_retention_row = connection.execute(
                    "SELECT * FROM retention WHERE checkout_key=?",
                    (checkout_key,),
                ).fetchone()
        if after_lifecycle_row is None or after_retention_row is None:
            raise RuntimeError("expired same-lane recovery post-state is missing")
        after_lifecycle = _lifecycle_public(after_lifecycle_row)
        after_retention = _retention_public(after_retention_row)
        for item in (after_lifecycle, after_retention):
            if (
                item["owner_id"] != owner
                or item["expected_head"] != planned["checkout"]["head"]
                or item["expected_branch"] != planned["checkout"]["branch"]
                or item["retention_until_unix"] != new_until
            ):
                raise RuntimeError("expired same-lane recovery post-state did not converge")

        _, _, checkout = _worktree_for_path(
            Path(planned["checkout"]["repo_path"]),
            Path(planned["checkout"]["checkout_path"]),
        )
        _require_clean_linked(checkout)
        _require_expected(
            checkout,
            planned["checkout"]["head"],
            planned["checkout"]["branch"],
        )
        audit = {
            "schema_version": 1,
            "kind": "checkout-binding-identity-rebind",
            "operation": "checkout-binding-identity-rebind",
            "timestamp_unix": _now(),
            "checkout_key": checkout_key,
            "owner_id": owner,
            "rebind_mode": "expired_same_lane_lifecycle_catchup",
            "lane_id": recovery["lane_id"],
            "lane_receipt_sha256": recovery["lane_receipt_sha256"],
            "physical_identity_sha256": recovery["physical_identity_sha256"],
            "original_physical_identity_sha256": recovery["original_physical_identity_sha256"],
            "physical_identity_transition": recovery["physical_identity_transition"],
            "snapshot_sha256": planned["snapshot_sha256"],
            "before_head": lifecycle_before["expected_head"],
            "after_head": after_lifecycle["expected_head"],
            "before_retention_until_unix": retention_before["retention_until_unix"],
            "after_retention_until_unix": new_until,
            "effects": [
                "lifecycle_expected_identity_update",
                "lifecycle_retention_extension",
                "retention_extension",
                "original_lane_resource_reacquisition",
            ],
            "remote_secured_refs": planned["remote"]["remote_secured_refs"],
            "checkout_preserved": True,
            "owner_preserved": True,
        }
        try:
            base._append_audit(audit)
        except Exception as exc:
            raise RuntimeError(
                "expired same-lane recovery committed without audit; authoritative readback required"
            ) from exc
        return {
            "schema_version": 1,
            "kind": "checkout_binding_identity_rebind_result",
            "status": "applied",
            "rebind_mode": "expired_same_lane_lifecycle_catchup",
            "snapshot_sha256": planned["snapshot_sha256"],
            "target_identity": planned["target_identity"],
            "before": {
                "lifecycle": lifecycle_before,
                "retention": retention_before,
            },
            "after": {
                "lifecycle": after_lifecycle,
                "retention": after_retention,
            },
            "audit": audit,
            "lease": acquired,
            "lease_release": {
                "owner_id": owner,
                "released": [],
                "preserved_original_lane_leases": True,
            },
            "does_not_establish": planned["does_not_establish"],
        }
    except Exception:
        if not committed:
            try:
                resources.release_resources(
                    owner, keys, force=False, expected_leases=lease_snapshots
                )
            except Exception as exc:
                raise RuntimeError(
                    "expired same-lane recovery precommit lease compensation unknown; readback required"
                ) from exc
        raise

def _binding_identity_rebind_apply(
    *,
    checkout_key: str,
    owner_id: str,
    expected_snapshot_sha256: str,
    preview_created_at_unix: int,
    confirmation: str,
) -> dict[str, Any]:
    operator._require_operator_mutation("git_cli")
    owner = _owner(owner_id)
    snapshot_sha256 = _validate_sha256(
        expected_snapshot_sha256, "expected_snapshot_sha256"
    )
    if isinstance(preview_created_at_unix, bool) or not isinstance(
        preview_created_at_unix, int
    ):
        raise ValueError("preview_created_at_unix must be an integer")
    now = _now()
    if not (
        preview_created_at_unix
        <= now
        <= preview_created_at_unix + BINDING_IDENTITY_REBIND_PREVIEW_TTL_SECONDS
    ):
        raise RuntimeError("Checkout identity rebind preview expired or is future-dated")
    planned = _binding_identity_rebind_state_for_key(
        checkout_key, observed_at_unix=preview_created_at_unix
    )
    if planned["owner_id"] != owner:
        raise PermissionError("Checkout identity rebind owner mismatch")
    if planned["snapshot_sha256"] != snapshot_sha256:
        raise RuntimeError("Checkout identity rebind snapshot changed")
    if confirmation != planned["confirmation"]:
        raise PermissionError("Checkout identity rebind confirmation mismatch")
    if planned["rebind_mode"] == "expired_same_lane_lifecycle_catchup":
        return _apply_expired_same_lane_rebind(planned, owner_id=owner)
    if int(planned["retention"]["retention_until_unix"]) <= _now():
        raise RuntimeError("Checkout retention expired before identity rebind apply")

    checkout = Path(planned["checkout"]["checkout_path"])
    canonical_repo = Path(planned["checkout"]["repo_path"])
    common_dir = Path(planned["checkout"]["repo_common_dir"])
    lease = _acquire_checkout_resources(
        owner_id=owner,
        repo_common_dir=common_dir,
        checkout_path=checkout,
        purpose="atomically rebind checkout lifecycle identity",
        retention_until_unix=int(planned["retention"]["retention_until_unix"]),
        repo_path=canonical_repo,
        branch=planned["checkout"]["branch"],
        metadata={
            "checkout_key": planned["checkout"]["checkout_key"],
            "snapshot_sha256": snapshot_sha256,
            "rebind_mode": planned["rebind_mode"],
        },
    )
    result: dict[str, Any] | None = None
    try:
        current = _binding_identity_rebind_state_for_key(
            checkout_key,
            observed_at_unix=preview_created_at_unix,
            ignored_lease_owner_ids=[lease["owner_id"]],
        )
        if current["snapshot_sha256"] != snapshot_sha256:
            raise RuntimeError(
                "Checkout identity rebind snapshot changed after lease acquisition"
            )
        if current["rebind_mode"] != planned["rebind_mode"]:
            raise RuntimeError(
                "Checkout identity rebind mode changed after lease acquisition"
            )
        if int(current["retention"]["retention_until_unix"]) <= _now():
            raise RuntimeError(
                "Checkout retention expired after identity rebind lease acquisition"
            )
        applied_at = _now()
        target_repo_path = planned["target_identity"]["repo_path"]
        target_head = planned["target_identity"]["expected_head"]
        target_branch = planned["target_identity"]["expected_branch"]
        with _operation_lock(), closing(_database()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            lifecycle_row = connection.execute(
                "SELECT * FROM lifecycle_bindings WHERE checkout_key=?",
                (planned["checkout"]["checkout_key"],),
            ).fetchone()
            retention_row = connection.execute(
                "SELECT * FROM retention WHERE checkout_key=?",
                (planned["checkout"]["checkout_key"],),
            ).fetchone()
            if lifecycle_row is None or retention_row is None:
                raise RuntimeError("Checkout identity rebind state disappeared")
            lifecycle_before = _lifecycle_public(lifecycle_row)
            retention_before = _retention_public(retention_row)
            if (
                _sha256_json(lifecycle_before) != planned["lifecycle_sha256"]
                or _sha256_json(retention_before) != planned["retention_sha256"]
            ):
                raise RuntimeError(
                    "Checkout identity rebind database preimage changed"
                )
            if retention_before["retention_until_unix"] <= applied_at:
                raise RuntimeError(
                    "Checkout retention expired before identity rebind apply"
                )
            lifecycle_updated_at = max(
                applied_at, int(lifecycle_before["updated_at_unix"]) + 1
            )
            retention_updated_at = max(
                applied_at, int(retention_before["updated_at_unix"]) + 1
            )
            lifecycle_needs_update = (
                lifecycle_before["repo_path"] != target_repo_path
                or lifecycle_before["expected_head"] != target_head
                or lifecycle_before["expected_branch"] != target_branch
            )
            retention_needs_update = (
                retention_before["repo_path"] != target_repo_path
                or retention_before["expected_head"] != target_head
                or retention_before["expected_branch"] != target_branch
            )
            if lifecycle_needs_update:
                lifecycle_update = connection.execute(
                    "UPDATE lifecycle_bindings SET repo_path=?, expected_head=?, expected_branch=?, updated_at_unix=? "
                    "WHERE checkout_key=? AND owner_id=? AND phase='active' AND repo_path=? AND expected_head=? "
                    "AND expected_branch=? AND updated_at_unix=?",
                    (
                        target_repo_path,
                        target_head,
                        target_branch,
                        lifecycle_updated_at,
                        planned["checkout"]["checkout_key"],
                        owner,
                        lifecycle_before["repo_path"],
                        lifecycle_before["expected_head"],
                        lifecycle_before["expected_branch"],
                        lifecycle_before["updated_at_unix"],
                    ),
                )
                if lifecycle_update.rowcount != 1:
                    raise RuntimeError(
                        "Checkout lifecycle identity rebind lost its exact database binding"
                    )
            if retention_needs_update:
                retention_update = connection.execute(
                    "UPDATE retention SET repo_path=?, expected_head=?, expected_branch=?, updated_at_unix=? "
                    "WHERE checkout_key=? AND owner_id=? AND repo_path=? AND expected_head=? "
                    "AND expected_branch=? AND updated_at_unix=?",
                    (
                        target_repo_path,
                        target_head,
                        target_branch,
                        retention_updated_at,
                        planned["checkout"]["checkout_key"],
                        owner,
                        retention_before["repo_path"],
                        retention_before["expected_head"],
                        retention_before["expected_branch"],
                        retention_before["updated_at_unix"],
                    ),
                )
                if retention_update.rowcount != 1:
                    raise RuntimeError(
                        "Checkout retention identity rebind lost its exact database binding"
                    )
            connection.commit()
            lifecycle_after_row = connection.execute(
                "SELECT * FROM lifecycle_bindings WHERE checkout_key=?",
                (planned["checkout"]["checkout_key"],),
            ).fetchone()
            retention_after_row = connection.execute(
                "SELECT * FROM retention WHERE checkout_key=?",
                (planned["checkout"]["checkout_key"],),
            ).fetchone()
        if lifecycle_after_row is None or retention_after_row is None:
            raise RuntimeError("Checkout identity rebind post-state disappeared")
        lifecycle_after = _lifecycle_public(lifecycle_after_row)
        retention_after = _retention_public(retention_after_row)
        for row_name, row in (("lifecycle", lifecycle_after), ("retention", retention_after)):
            if (
                row["owner_id"] != owner
                or row["repo_path"] != target_repo_path
                or row["expected_head"] != target_head
                or row["expected_branch"] != target_branch
            ):
                raise RuntimeError(
                    f"Checkout {row_name} identity did not converge after rebind"
                )
        if lifecycle_after["phase"] != lifecycle_before["phase"]:
            raise RuntimeError("Checkout identity rebind changed lifecycle phase")
        if planned["rebind_mode"] in {"branch_rename", "lifecycle_catchup"}:
            effects = []
            if lifecycle_needs_update:
                effects.append("lifecycle_expected_identity_update")
            if retention_needs_update:
                effects.append("retention_expected_identity_update")
            if not effects:
                raise RuntimeError("Checkout identity rebind had no bounded effect")
        elif planned["rebind_mode"] == "repo_path_canonicalization":
            effects = []
            if lifecycle_before["repo_path"] != target_repo_path:
                effects.append("lifecycle_repo_path_update")
            if retention_before["repo_path"] != target_repo_path:
                effects.append("retention_repo_path_update")
            if not effects:
                raise RuntimeError("Checkout repo-path identity rebind had no bounded effect")
        else:
            raise RuntimeError("Checkout identity rebind mode is unsupported")
        audit = {
            "schema_version": 1,
            "kind": "checkout-binding-identity-rebind",
            "timestamp_unix": applied_at,
            "operation": "checkout-binding-identity-rebind",
            "checkout_key": planned["checkout"]["checkout_key"],
            "owner_id": owner,
            "rebind_mode": planned["rebind_mode"],
            "repo_common_dir": str(common_dir),
            "repo": str(canonical_repo),
            "repo_path": str(canonical_repo),
            "checkout_path": str(checkout),
            "before_repo_path": (
                retention_before["repo_path"]
                if effects == ["retention_repo_path_update"]
                else lifecycle_before["repo_path"]
            ),
            "after_repo_path": target_repo_path,
            "before_lifecycle_repo_path": lifecycle_before["repo_path"],
            "after_lifecycle_repo_path": lifecycle_after["repo_path"],
            "before_retention_repo_path": retention_before["repo_path"],
            "after_retention_repo_path": retention_after["repo_path"],
            "before_head": lifecycle_before["expected_head"],
            "before_branch": lifecycle_before["expected_branch"],
            "after_head": target_head,
            "after_branch": target_branch,
            "snapshot_sha256": snapshot_sha256,
            "remote_secured_refs": planned["remote"]["remote_secured_refs"],
            "effects": effects,
        }
        try:
            base._append_audit(audit)
        except Exception as exc:
            raise RuntimeError(
                "Checkout identity rebind audit failed after database update; readback required"
            ) from exc
        result = {
            "schema_version": 1,
            "kind": "checkout_binding_identity_rebind_result",
            "status": "applied",
            "snapshot_sha256": snapshot_sha256,
            "rebind_mode": planned["rebind_mode"],
            "target_identity": planned["target_identity"],
            "before": {
                "lifecycle": lifecycle_before,
                "retention": retention_before,
            },
            "after": {
                "lifecycle": lifecycle_after,
                "retention": retention_after,
            },
            "audit": audit,
            "lease": lease,
            "does_not_establish": planned["does_not_establish"],
        }
    finally:
        lease_release = _release_checkout_resources(lease)
    if result is None:
        raise RuntimeError("Checkout identity rebind produced no result")
    result["lease_release"] = lease_release
    return result


@mcp.tool(name="grabowski_checkout_binding_identity_rebind_apply", annotations=MUTATING)
def grabowski_checkout_binding_identity_rebind_apply(
    checkout_key: str,
    owner_id: str,
    expected_snapshot_sha256: str,
    preview_created_at_unix: int,
    confirmation: str,
) -> dict[str, Any]:
    """CAS-converge stale lifecycle/retention identity after an exact supported preview."""
    operator._require_operator_mutation("resource_lease")
    operator._require_operator_capability("git_cli")
    operator._require_operator_capability("github_cli")
    return _binding_identity_rebind_apply(
        checkout_key=checkout_key,
        owner_id=owner_id,
        expected_snapshot_sha256=expected_snapshot_sha256,
        preview_created_at_unix=preview_created_at_unix,
        confirmation=confirmation,
    )


def _owner_handoff_state(
    *,
    repo: str,
    checkout_path: str,
    source_lifecycle_owner_id: str,
    source_retention_owner_id: str,
    target_owner_id: str,
    expected_head: str,
    expected_branch: str | None,
    observed_at_unix: int,
    ignored_lease_owner_ids: Iterable[str] = (),
) -> dict[str, Any]:
    lifecycle_owner = _owner(source_lifecycle_owner_id)
    retention_owner = _owner(source_retention_owner_id)
    target_owner = _owner(target_owner_id)
    if lifecycle_owner == retention_owner:
        raise RuntimeError("checkout owner handoff requires an existing owner mismatch")
    if target_owner != retention_owner:
        raise PermissionError("target owner must equal the current retention owner")
    head = _validate_git_object_id(expected_head, "expected_head")
    branch = _expected_branch(expected_branch)
    repo_path = _resolve_repo(repo)
    checkout = _safe_path(checkout_path, must_exist=True)
    _reject_evidence_checkout(checkout)
    top_level, common_dir, record = _worktree_for_path(repo_path, checkout)
    status = _require_clean_linked(record)
    _require_expected(record, head, branch)
    coordination = _linked_checkout_coordination(
        checkout,
        top_level,
        common_dir,
        branch=record.get("branch"),
        include_processes=True,
        include_tasks=True,
        include_resources=True,
        ignored_lease_owner_ids=ignored_lease_owner_ids,
    )
    _require_no_blockers(coordination)
    connection = _readonly_connection(CHECKOUT_DB)
    if connection is None:
        raise RuntimeError("Checkout lifecycle database is missing")
    try:
        lifecycle_row = connection.execute(
            "SELECT * FROM lifecycle_bindings WHERE checkout_key=?",
            (record["checkout_key"],),
        ).fetchone()
        retention_row = connection.execute(
            "SELECT * FROM retention WHERE checkout_key=?",
            (record["checkout_key"],),
        ).fetchone()
        archive_row = connection.execute(
            "SELECT archive_id FROM archives WHERE checkout_key=? LIMIT 1",
            (record["checkout_key"],),
        ).fetchone()
    finally:
        connection.close()
    if lifecycle_row is None or retention_row is None:
        raise RuntimeError("Checkout owner handoff requires lifecycle and retention rows")
    lifecycle = _lifecycle_public(lifecycle_row)
    retention = _retention_public(retention_row)
    if lifecycle["owner_id"] != lifecycle_owner:
        raise PermissionError("Checkout lifecycle source owner changed")
    if retention["owner_id"] != retention_owner:
        raise PermissionError("Checkout retention source owner changed")
    if lifecycle["phase"] != "completed_retained":
        raise RuntimeError("Checkout owner handoff is limited to completed-retained bindings")
    if archive_row is not None:
        raise RuntimeError("Checkout owner handoff is unavailable after archive creation")
    expected_identity = {
        "repo_common_dir": str(common_dir),
        "repo_path": str(top_level),
        "checkout_path": str(checkout),
        "expected_head": head,
        "expected_branch": branch,
    }
    for row_name, row in (("lifecycle", lifecycle), ("retention", retention)):
        for field, expected in expected_identity.items():
            if row[field] != expected:
                raise RuntimeError(f"Checkout {row_name} {field} changed before owner handoff")
    if retention["retention_until_unix"] <= observed_at_unix:
        raise RuntimeError("Checkout retention expired before owner handoff")
    consistency = _binding_consistency(
        record,
        {"binding": lifecycle, "retention": retention, "latest_archive": None},
        exists=True,
    )
    if consistency["drift_reasons"] != ["binding-retention-owner-mismatch"]:
        raise RuntimeError(
            "Checkout owner handoff requires exactly binding-retention-owner-mismatch drift"
        )
    material = {
        "schema_version": 1,
        "kind": "checkout_owner_handoff_preview",
        "observed_at_unix": observed_at_unix,
        "expires_at_unix": observed_at_unix + OWNER_HANDOFF_PREVIEW_TTL_SECONDS,
        "checkout": {
            "checkout_key": record["checkout_key"],
            "repo_common_dir": str(common_dir),
            "repo_path": str(top_level),
            "checkout_path": str(checkout),
            "head": record["head"],
            "branch": record.get("branch"),
            "dirty": status["dirty"],
            "entry_count": status["entry_count"],
        },
        "owners": {
            "source_lifecycle_owner_id": lifecycle_owner,
            "source_retention_owner_id": retention_owner,
            "target_owner_id": target_owner,
        },
        "lifecycle": lifecycle,
        "lifecycle_sha256": _sha256_json(lifecycle),
        "retention": retention,
        "retention_sha256": _sha256_json(retention),
        "allowed_drift_reasons": consistency["drift_reasons"],
        "coordination": coordination,
        "does_not_establish": [
            "permission_to_archive",
            "permission_to_cleanup",
            "permission_to_delete_checkout",
            "permission_to_delete_branch",
            "permission_to_adopt_dirty_work",
        ],
    }
    digest = _sha256_json(material)
    return {
        **material,
        "snapshot_sha256": digest,
        "confirmation": f"{OWNER_HANDOFF_CONFIRMATION}:{record['checkout_key']}:{digest}",
    }


def checkout_owner_handoff_preview(
    repo: str,
    checkout_path: str,
    source_lifecycle_owner_id: str,
    source_retention_owner_id: str,
    target_owner_id: str,
    expected_head: str,
    expected_branch: str | None = None,
) -> dict[str, Any]:
    operator._require_operator_mutation("resource_lease")
    operator._require_operator_capability("git_cli")
    return _owner_handoff_state(
        repo=repo,
        checkout_path=checkout_path,
        source_lifecycle_owner_id=source_lifecycle_owner_id,
        source_retention_owner_id=source_retention_owner_id,
        target_owner_id=target_owner_id,
        expected_head=expected_head,
        expected_branch=expected_branch,
        observed_at_unix=_now(),
    )


def checkout_owner_handoff_apply(
    repo: str,
    checkout_path: str,
    source_lifecycle_owner_id: str,
    source_retention_owner_id: str,
    target_owner_id: str,
    expected_head: str,
    expected_branch: str | None,
    expected_snapshot_sha256: str,
    preview_created_at_unix: int,
    confirmation: str,
) -> dict[str, Any]:
    operator._require_operator_mutation("git_cli")
    operator._require_operator_mutation("resource_lease")
    snapshot_sha256 = _validate_sha256(expected_snapshot_sha256, "expected_snapshot_sha256")
    if isinstance(preview_created_at_unix, bool) or not isinstance(preview_created_at_unix, int):
        raise ValueError("preview_created_at_unix must be an integer")
    now = _now()
    if not preview_created_at_unix <= now <= preview_created_at_unix + OWNER_HANDOFF_PREVIEW_TTL_SECONDS:
        raise RuntimeError("Checkout owner handoff preview expired or is future-dated")
    planned = _owner_handoff_state(
        repo=repo,
        checkout_path=checkout_path,
        source_lifecycle_owner_id=source_lifecycle_owner_id,
        source_retention_owner_id=source_retention_owner_id,
        target_owner_id=target_owner_id,
        expected_head=expected_head,
        expected_branch=expected_branch,
        observed_at_unix=preview_created_at_unix,
    )
    if planned["snapshot_sha256"] != snapshot_sha256:
        raise RuntimeError("Checkout owner handoff snapshot changed")
    if confirmation != planned["confirmation"]:
        raise PermissionError("Checkout owner handoff confirmation mismatch")
    checkout = Path(planned["checkout"]["checkout_path"])
    top_level = Path(planned["checkout"]["repo_path"])
    common_dir = Path(planned["checkout"]["repo_common_dir"])
    target_owner = planned["owners"]["target_owner_id"]
    lease = _acquire_checkout_resources(
        owner_id=target_owner,
        repo_common_dir=common_dir,
        checkout_path=checkout,
        purpose="atomically align checkout lifecycle ownership",
        retention_until_unix=int(planned["retention"]["retention_until_unix"]),
        repo_path=top_level,
        branch=planned["checkout"]["branch"],
        metadata={
            "checkout_key": planned["checkout"]["checkout_key"],
            "snapshot_sha256": snapshot_sha256,
        },
    )
    result: dict[str, Any] | None = None
    try:
        current = _owner_handoff_state(
            repo=repo,
            checkout_path=checkout_path,
            source_lifecycle_owner_id=source_lifecycle_owner_id,
            source_retention_owner_id=source_retention_owner_id,
            target_owner_id=target_owner_id,
            expected_head=expected_head,
            expected_branch=expected_branch,
            observed_at_unix=preview_created_at_unix,
            ignored_lease_owner_ids=[lease["owner_id"]],
        )
        if current["snapshot_sha256"] != snapshot_sha256:
            raise RuntimeError("Checkout owner handoff snapshot changed after lease acquisition")
        applied_at = _now()
        with _operation_lock(), closing(_database()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            lifecycle_row = connection.execute(
                "SELECT * FROM lifecycle_bindings WHERE checkout_key=?",
                (planned["checkout"]["checkout_key"],),
            ).fetchone()
            retention_row = connection.execute(
                "SELECT * FROM retention WHERE checkout_key=?",
                (planned["checkout"]["checkout_key"],),
            ).fetchone()
            if lifecycle_row is None or retention_row is None:
                raise RuntimeError("Checkout owner handoff state disappeared")
            lifecycle_before = _lifecycle_public(lifecycle_row)
            retention_before = _retention_public(retention_row)
            if (
                _sha256_json(lifecycle_before) != planned["lifecycle_sha256"]
                or _sha256_json(retention_before) != planned["retention_sha256"]
            ):
                raise RuntimeError("Checkout owner handoff database preimage changed")
            if retention_before["owner_id"] != target_owner:
                raise RuntimeError("Checkout retention owner changed before lifecycle owner handoff")
            lifecycle_updated_at = max(applied_at, int(lifecycle_before["updated_at_unix"]) + 1)
            lifecycle_update = connection.execute(
                "UPDATE lifecycle_bindings SET owner_id=?, updated_at_unix=? "
                "WHERE checkout_key=? AND owner_id=? AND updated_at_unix=?",
                (target_owner, lifecycle_updated_at, planned["checkout"]["checkout_key"], lifecycle_before["owner_id"], lifecycle_before["updated_at_unix"]),
            )
            if lifecycle_update.rowcount != 1:
                raise RuntimeError("Checkout lifecycle owner handoff lost its exact database binding")
            effects = ["lifecycle_owner_update"]
            connection.commit()
        lifecycle_after = _lifecycle_bindings([planned["checkout"]["checkout_key"]])[planned["checkout"]["checkout_key"]]
        retention_after = _retention_records([planned["checkout"]["checkout_key"]])[planned["checkout"]["checkout_key"]]
        if lifecycle_after["owner_id"] != target_owner or retention_after["owner_id"] != target_owner:
            raise RuntimeError("Checkout owner handoff post-state owner mismatch")
        audit = {
            "timestamp_unix": applied_at,
            "operation": "checkout-owner-handoff",
            "checkout_key": planned["checkout"]["checkout_key"],
            "repo": planned["checkout"]["repo_path"],
            "checkout_path": planned["checkout"]["checkout_path"],
            "head": planned["checkout"]["head"],
            "branch": planned["checkout"]["branch"],
            "source_lifecycle_owner_id": planned["owners"]["source_lifecycle_owner_id"],
            "source_retention_owner_id": planned["owners"]["source_retention_owner_id"],
            "target_owner_id": target_owner,
            "snapshot_sha256": snapshot_sha256,
            "effects": effects,
        }
        try:
            base._append_audit(audit)
        except Exception as exc:
            raise RuntimeError(
                "Checkout owner handoff audit failed after database update; readback required"
            ) from exc
        result = {
            "schema_version": 1,
            "kind": "checkout_owner_handoff_result",
            "status": "applied",
            "snapshot_sha256": snapshot_sha256,
            "before": {"lifecycle": lifecycle_before, "retention": retention_before},
            "after": {"lifecycle": lifecycle_after, "retention": retention_after},
            "audit": audit,
            "lease": lease,
            "does_not_establish": planned["does_not_establish"],
        }
    finally:
        lease_release = _release_checkout_resources(lease)
    if result is None:
        raise RuntimeError("Checkout owner handoff produced no result")
    result["lease_release"] = lease_release
    return result


@mcp.tool(name="grabowski_checkout_inventory", annotations=READ_ONLY)
def grabowski_checkout_inventory(
    repo: str,
    include_processes: bool = True,
    include_tasks: bool = True,
    include_resources: bool = True,
) -> dict[str, Any]:
    """Return a deterministic inventory of linked Git checkouts and lifecycle state."""
    operator._require_operator_capability("git_cli")
    with _strict_inventory_readonly_scope():
        return checkout_inventory(
            repo,
            include_processes=include_processes,
            include_tasks=include_tasks,
            include_resources=include_resources,
        )


@mcp.tool(name="grabowski_checkout_retain", annotations=MUTATING)
def grabowski_checkout_retain(
    repo: str,
    checkout_path: str,
    owner_id: str,
    purpose: str,
    retention_until_unix: int,
    expected_head: str,
    expected_branch: str | None = None,
) -> dict[str, Any]:
    """Assign explicit retention ownership to one temporary linked Git checkout."""
    operator._require_operator_mutation("git_cli")
    operator._require_operator_mutation("resource_lease")
    repo_path = _resolve_repo(repo)
    checkout = _safe_path(checkout_path, must_exist=True)
    _reject_evidence_checkout(checkout)
    top_level, common_dir, record = _worktree_for_path(repo_path, checkout)
    _require_linked(record)
    _require_expected(record, expected_head, expected_branch)
    owner = _owner(owner_id)
    until = _retention_until(retention_until_unix)
    retain_purpose = _purpose(purpose)
    _require_retention_owner(record["checkout_key"], owner)
    # A Work Lane already holds the checkout and branch leases. The generic
    # short-lived checkout-op owner must not steal or require releasing them.
    # Extend only the same active lifecycle under its exact source and owner;
    # never turn a stale lease, foreign checkout or completed binding into work.
    lane_binding = (
        _strict_lifecycle_binding(record["checkout_key"])
        if re.fullmatch(r"lane:[0-9a-f]{32}", owner) else None
    )
    same_lane_renewal = lane_binding is not None and lane_binding.get("owner_id") == owner
    renewed_lifecycle = None
    if same_lane_renewal:
        assert lane_binding is not None
        previous = _retention_records([record["checkout_key"]]).get(record["checkout_key"])
        if (
            lane_binding.get("phase") != "active"
            or lane_binding.get("repo_common_dir") != str(common_dir)
            or lane_binding.get("repo_path") != str(top_level)
            or lane_binding.get("checkout_path") != str(checkout)
            or lane_binding.get("expected_head") != expected_head
            or lane_binding.get("expected_branch") != expected_branch
            or lane_binding.get("purpose") != retain_purpose
            or not isinstance(previous, dict)
            or previous.get("owner_id") != owner
            or previous.get("checkout_path") != str(checkout)
            or previous.get("expected_head") != expected_head
            or previous.get("expected_branch") != expected_branch
            or until <= max(
                int(previous.get("retention_until_unix") or 0),
                int(lane_binding.get("retention_until_unix") or 0),
            )
        ):
            raise PermissionError("same-lane checkout retention identity or monotonicity invalid")
        keys = [
            resources.normalize_resource_key(f"path:{checkout}"),
            resources.normalize_resource_key(f"repo:{top_level}:branch:{record['branch']}"),
        ]
        held = []
        for key in keys:
            current = resources.inspect_resource(key)
            if (
                not isinstance(current, dict)
                or current.get("owner_id") != owner
                or type(current.get("expires_at_unix")) is not int
                or current["expires_at_unix"] <= _now()
            ):
                raise PermissionError("same-lane checkout renewal requires live exact owner leases")
            held.append(current)
        renewed_lifecycle = _reserve_checkout_lifecycle(
            repo_common_dir=common_dir,
            repo_path=top_level,
            checkout_path=checkout,
            owner_id=owner,
            purpose=retain_purpose,
            source_kind=lane_binding["source"]["kind"],
            source_id=lane_binding["source"]["id"],
            artifact_class=lane_binding["artifact_class"],
            retention_until_unix=until,
            expected_head=expected_head,
            expected_branch=expected_branch,
        )
        lease = {"owner_id": owner, "leases": held, "reused_lane_owner": True}
    else:
        lease = _acquire_checkout_resources(
            owner_id=owner,
            repo_common_dir=common_dir,
            checkout_path=checkout,
            purpose=f"retain linked checkout: {retain_purpose}",
            retention_until_unix=until,
            metadata={
                "checkout_path": str(checkout),
                "repo": str(top_level),
                "head": expected_head,
                "branch": expected_branch,
            },
        )
    try:
        retention = _upsert_retention(
            checkout_key=record["checkout_key"],
            repo_common_dir=common_dir,
            repo_path=top_level,
            checkout_path=checkout,
            owner_id=owner,
            purpose=retain_purpose,
            retention_until_unix=until,
            expected_head=expected_head,
            expected_branch=expected_branch,
        )
    finally:
        lease_release = (
            {"released": [], "owner_id": owner, "preserved_lane_leases": True}
            if same_lane_renewal else _release_checkout_resources(lease)
        )
    audit = {
        "timestamp_unix": _now(),
        "operation": "checkout-retain",
        "checkout_key": record["checkout_key"],
        "repo": str(top_level),
        "checkout_path": str(checkout),
        "owner_id": owner,
        "retention_until_unix": until,
        "head": expected_head,
        "branch": expected_branch,
        "resource_keys": [item["resource_key"] for item in lease["leases"]],
    }
    base._append_audit(audit)
    return {
        "retention": retention, "lease": lease, "lease_release": lease_release,
        "audit": audit,
        **({"lifecycle": renewed_lifecycle} if renewed_lifecycle is not None else {}),
    }


def _terminal_detached_archive_transition(
    repo: Path,
    record: dict[str, Any],
    lifecycle: dict[str, Any],
) -> dict[str, Any]:
    expected_branch = lifecycle.get("expected_branch")
    if record.get("branch") is not None or not isinstance(expected_branch, str):
        raise RuntimeError("Checkout lifecycle branch changed before archive")
    if lifecycle.get("phase") not in {"active", "completed_retained"}:
        raise RuntimeError(
            "Detached checkout archive requires active or completed-retained lifecycle"
        )
    expected_head = _validate_git_object_id(
        lifecycle.get("expected_head"), "lifecycle expected_head"
    )
    current_head = _validate_git_object_id(record.get("head"), "checkout head")

    # Lazy import avoids a module cycle: terminal source readers use checkout helpers.
    import grabowski_checkout_terminal_sources as terminal_sources

    source_evidence = terminal_sources.source_terminal_evidence(lifecycle)
    branch_ref = f"refs/heads/{expected_branch}"
    branch_read = _git_read(
        repo,
        ["rev-parse", "--verify", f"{branch_ref}^{{commit}}"],
        check=False,
    )
    if branch_read.returncode != 0:
        raise RuntimeError(
            "Detached checkout archive requires the bound lifecycle branch ref"
        )
    branch_head = _validate_git_object_id(
        branch_read.stdout.strip(), "lifecycle branch head"
    )

    bound_ancestry = _git_read(
        repo,
        ["merge-base", "--is-ancestor", expected_head, branch_head],
        check=False,
    )
    if bound_ancestry.returncode != 0:
        raise RuntimeError(
            "Lifecycle branch head does not descend from the bound checkout head"
        )
    detached_ancestry = _git_read(
        repo,
        ["merge-base", "--is-ancestor", branch_head, current_head],
        check=False,
    )
    if detached_ancestry.returncode != 0:
        raise RuntimeError(
            "Detached checkout head does not descend from the lifecycle branch head"
        )

    current_remote = _remote_secured_observation(
        record, verify_github_pull_ref=True
    )
    branch_remote = _remote_secured_observation(
        {**record, "head": branch_head, "branch": expected_branch},
        verify_github_pull_ref=True,
    )
    if current_remote.get("remote_secured") is not True:
        raise RuntimeError("Detached checkout head is not remotely secured")
    if branch_remote.get("remote_secured") is not True:
        raise RuntimeError("Lifecycle branch head is not remotely secured")

    core = {
        "schema_version": 1,
        "kind": "checkout_terminal_detached_archive_transition",
        "source_evidence": source_evidence,
        "expected_head": expected_head,
        "expected_branch": expected_branch,
        "branch_head": branch_head,
        "detached_head": current_head,
        "current_remote_secured_refs": current_remote.get(
            "remote_secured_refs", []
        ),
        "branch_remote_secured_refs": branch_remote.get(
            "remote_secured_refs", []
        ),
    }
    return {**core, "evidence_sha256": _sha256_json(core)}


def _blocked_followup_archive_reconciliation_source(
    lifecycle: dict[str, Any] | None,
    checkout_key: str,
) -> dict[str, Any] | None:
    if (
        not isinstance(lifecycle, dict)
        or lifecycle.get("phase") != "completed_retained"
    ):
        return None
    source = lifecycle.get("source")
    if not isinstance(source, dict) or source.get("kind") != "work_lane":
        return None

    # The stronger archive authority is required only when completed_retained
    # was reached through the blocked-followup present-capacity exception.
    # That decision is already durably bound by terminal reconciliation; do
    # not force ordinary Work Lane archives to reread historical lane state.
    import grabowski_checkout_terminal_reconciliation as terminal_reconciliation

    record = terminal_reconciliation._record(checkout_key)
    if record is None:
        return None
    receipt = record.get("receipt")
    persisted_source = record.get("source_evidence")
    if not isinstance(receipt, dict) or not isinstance(persisted_source, dict):
        raise RuntimeError("terminal reconciliation archive evidence is invalid")
    if terminal_reconciliation._reconciliation_mode(receipt) != "present_retained":
        return None
    receipt_source = receipt.get("source_evidence")
    if receipt_source != persisted_source:
        raise RuntimeError("terminal reconciliation source evidence differs")
    if receipt.get("checkout_key") != checkout_key:
        raise RuntimeError("terminal reconciliation checkout binding differs")
    if persisted_source.get("terminal_state") != "blocked_with_durable_followup":
        return None
    evidence_sha256 = persisted_source.get("evidence_sha256")
    evidence_core = {
        key: value
        for key, value in persisted_source.items()
        if key != "evidence_sha256"
    }
    if (
        not isinstance(evidence_sha256, str)
        or SHA256_RE.fullmatch(evidence_sha256) is None
        or _sha256_json(evidence_core) != evidence_sha256
        or persisted_source.get("kind") != "work_lane"
        or persisted_source.get("source_id") != source.get("id")
        or persisted_source.get("checkout_key") != checkout_key
        or persisted_source.get("lease_release_ready") is not False
    ):
        raise RuntimeError(
            "blocked durable followup reconciliation evidence is invalid"
        )
    return persisted_source


def _require_completed_work_lane_archive_authority(
    lifecycle: dict[str, Any] | None,
    checkout_key: str,
) -> dict[str, Any] | None:
    persisted_source = _blocked_followup_archive_reconciliation_source(
        lifecycle,
        checkout_key,
    )
    if persisted_source is None:
        return None

    import grabowski_checkout_terminal_sources as terminal_sources

    evidence = terminal_sources.source_terminal_evidence(lifecycle)
    if evidence.get("terminal_state") != "blocked_with_durable_followup":
        raise RuntimeError(
            "blocked durable followup terminal evidence changed before checkout archive"
        )
    followup_authority = terminal_sources.blocked_followup_binding_authority(
        evidence,
        checkout_key,
        require_terminal_task=True,
    )
    if followup_authority is None:
        raise RuntimeError(
            "blocked durable followup capacity release does not authorize checkout archive"
        )
    core = {
        "source_evidence": evidence,
        "followup_authority": followup_authority,
    }
    return {
        **core,
        "authority_sha256": _sha256_json(core),
    }


@mcp.tool(name="grabowski_checkout_archive", annotations=MUTATING)
def grabowski_checkout_archive(
    repo: str,
    checkout_path: str,
    owner_id: str,
    purpose: str,
    retention_until_unix: int,
    expected_head: str,
    expected_branch: str | None = None,
    expected_physical_identity: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Archive one clean temporary linked checkout by creating durable recovery refs."""
    operator._require_operator_mutation("git_cli")
    operator._require_operator_mutation("resource_lease")
    repo_path = _resolve_repo(repo)
    checkout = _safe_path(checkout_path, must_exist=True)
    _reject_evidence_checkout(checkout)
    top_level, common_dir, record = _worktree_for_path(repo_path, checkout)
    status = _require_clean_linked(record)
    _require_expected(record, expected_head, expected_branch)
    owner = _owner(owner_id)
    archive_intent_validated_at_unix = _now()
    until = _retention_until_at(
        retention_until_unix, archive_intent_validated_at_unix
    )
    archive_purpose = _purpose(purpose)
    _require_retention_owner(record["checkout_key"], owner)
    if expected_physical_identity is None:
        archive_physical_identity = physical_checkout.capture_physical_checkout_identity(checkout)
    else:
        archive_physical_identity = _verify_expected_physical_checkout_identity(
            checkout, expected_physical_identity
        )
    lifecycle_before = _lifecycle_bindings([record["checkout_key"]]).get(
        record["checkout_key"]
    )
    retention_before = _retention_records([record["checkout_key"]]).get(
        record["checkout_key"]
    )
    if lifecycle_before is not None and lifecycle_before["owner_id"] != owner:
        raise PermissionError("Checkout lifecycle binding is owned by another owner")
    blocked_followup_archive_evidence = _require_completed_work_lane_archive_authority(
        lifecycle_before,
        record["checkout_key"],
    )
    lease_branch = record.get("branch")
    if lease_branch is None and lifecycle_before is not None:
        lease_branch = lifecycle_before.get("expected_branch")
    coordination = _linked_checkout_coordination(
        checkout,
        top_level,
        common_dir,
        branch=lease_branch,
        owner_id=owner,
        include_processes=True,
        include_tasks=True,
        include_resources=True,
    )
    _require_no_blockers(coordination)
    lease = _acquire_checkout_resources(
        owner_id=owner,
        repo_common_dir=common_dir,
        checkout_path=checkout,
        purpose=f"archive linked checkout: {archive_purpose}",
        retention_until_unix=until,
        repo_path=top_level,
        branch=lease_branch,
        metadata={
            "checkout_path": str(checkout),
            "repo": str(top_level),
            "head": expected_head,
            "branch": expected_branch,
        },
    )
    result: dict[str, Any] | None = None
    uncertainty_fence: dict[str, Any] | None = None
    try:
        lifecycle = _lifecycle_bindings([record["checkout_key"]]).get(
            record["checkout_key"]
        )
        if lifecycle != lifecycle_before:
            raise RuntimeError("Checkout lifecycle binding changed during archive preflight")
        retention_now = _retention_records([record["checkout_key"]]).get(
            record["checkout_key"]
        )
        if retention_now != retention_before:
            raise RuntimeError("Checkout retention changed during archive preflight")
        blocked_followup_archive_evidence_after_lease = (
            _require_completed_work_lane_archive_authority(
                lifecycle,
                record["checkout_key"],
            )
        )
        if (
            blocked_followup_archive_evidence_after_lease
            != blocked_followup_archive_evidence
        ):
            raise RuntimeError(
                "blocked durable followup archive authority changed during archive preflight"
            )
        blocked_followup_archive_evidence = (
            blocked_followup_archive_evidence_after_lease
        )
        terminal_detached_transition = None
        if lifecycle is not None:
            if lifecycle["expected_branch"] != record.get("branch"):
                terminal_detached_transition = _terminal_detached_archive_transition(
                    top_level, record, lifecycle
                )

        archive_id = _new_archive_id()
        path_hash = record["checkout_key"][:16]
        ref_base = f"{ARCHIVE_REF_ROOT}/{path_hash}/{archive_id}"
        branch_head = None
        planned_refs = [{"ref": f"{ref_base}/head", "target": expected_head}]
        if record.get("branch"):
            branch_ref = f"refs/heads/{record['branch']}"
            branch_head = _git_read(
                top_level,
                ["rev-parse", "--verify", f"{branch_ref}^{{commit}}"],
            ).stdout.strip()
            planned_refs.append(
                {"ref": f"{ref_base}/branch-head", "target": branch_head}
            )
        uncertainty_fence = _persist_checkout_operation_uncertainty(
            lease=lease,
            checkout_key=record["checkout_key"],
            owner_id=owner,
            operation="archive",
            operation_id=archive_id,
            evidence={
                "repo": str(top_level),
                "git_common_dir": str(common_dir),
                "checkout_path": str(checkout),
                "checkout_key": record["checkout_key"],
                "owner_id": owner,
                "archive_id": archive_id,
                "expected_head": expected_head,
                "expected_branch": record.get("branch"),
                "expected_physical_identity": archive_physical_identity,
                "terminal_detached_transition": terminal_detached_transition,
                "archive_purpose": archive_purpose,
                "archive_retention_until_unix": until,
                "archive_intent_validated_at_unix": archive_intent_validated_at_unix,
                "lifecycle_preimage": lifecycle_before,
                "retention_preimage": retention_before,
                "blocked_followup_archive_evidence": blocked_followup_archive_evidence,
                "planned_recovery_refs": planned_refs,
            },
        )
        recovery_refs: list[dict[str, Any]] = []
        for item in planned_refs:
            try:
                created_ref = _create_recovery_ref(
                    top_level,
                    item["ref"],
                    item["target"],
                    expected_physical_identity=archive_physical_identity,
                    expected_physical_checkout=checkout,
                )
            except CheckoutPhysicalIdentityPreconditionError:
                if recovery_refs:
                    # At least one recovery ref exists, so archive effects are partial
                    # and the durable fence must remain until reconciliation.
                    raise
                _clear_checkout_operation_uncertainty(
                    uncertainty_fence["fence_id"],
                    outcome="confirmed_no_effect",
                    evidence={
                        "reason": (
                            "physical-identity-precondition-failed-before-first-archive-git-mutation"
                        ),
                        "archive_id": archive_id,
                    },
                )
                _release_checkout_resources(lease)
                raise
            recovery_refs.append(created_ref)
        manifest_dir = _archive_directory(archive_id)
        public_refs = [
            {
                "role": (
                    "head" if item["ref"].endswith("/head") else "branch-head"
                ),
                "ref": item["ref"],
                "target": item["target"],
            }
            for item in recovery_refs
        ]
        manifest = {
            "schema_version": 1,
            "archive_id": archive_id,
            "checkout_key": record["checkout_key"],
            "repo": str(top_level),
            "git_common_dir": str(common_dir),
            "checkout_path": str(checkout),
            "head": expected_head,
            "branch": record.get("branch"),
            "branch_head": branch_head,
            "owner_id": owner,
            "purpose": archive_purpose,
            "retention_until_unix": until,
            "created_at": _utc_timestamp(),
            "terminal_detached_transition": terminal_detached_transition,
            "recovery_refs": public_refs,
            "cleanup": {
                "requires_dry_run": True,
                "tool": "grabowski_checkout_cleanup",
            },
            "rollback": {
                "available": True,
                "command": [
                    "git",
                    "-C",
                    str(top_level),
                    "worktree",
                    "add",
                    str(checkout),
                    public_refs[0]["ref"],
                ],
                "branch_preserved": bool(record.get("branch")),
            },
        }
        manifest_path = manifest_dir / "manifest.json"
        _write_json_evidence(manifest_path, manifest)
        created = _now()
        with closing(_database()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            lifecycle_row = connection.execute(
                "SELECT * FROM lifecycle_bindings WHERE checkout_key=?",
                (record["checkout_key"],),
            ).fetchone()
            lifecycle_at_commit = (
                None if lifecycle_row is None else _lifecycle_public(lifecycle_row)
            )
            if lifecycle_at_commit != lifecycle_before:
                raise RuntimeError(
                    "Checkout lifecycle binding changed at archive commit boundary"
                )
            blocked_followup_archive_evidence_at_commit = (
                _require_completed_work_lane_archive_authority(
                    lifecycle_at_commit,
                    record["checkout_key"],
                )
            )
            if (
                blocked_followup_archive_evidence_at_commit
                != blocked_followup_archive_evidence
            ):
                raise RuntimeError(
                    "blocked durable followup archive authority changed "
                    "at archive commit boundary"
                )
            blocked_followup_archive_evidence = (
                blocked_followup_archive_evidence_at_commit
            )
            retention = _upsert_retention_in_connection(
                connection,
                checkout_key=record["checkout_key"],
                repo_common_dir=common_dir,
                repo_path=top_level,
                checkout_path=checkout,
                owner_id=owner,
                purpose=archive_purpose,
                retention_until_unix=until,
                expected_head=expected_head,
                expected_branch=expected_branch,
                now=created,
            )
            connection.execute(
                """
                INSERT INTO archives(
                    archive_id, checkout_key, repo_common_dir, repo_path,
                    checkout_path, head, branch, owner_id, purpose,
                    retention_until_unix, recovery_refs_json, manifest_path,
                    created_at_unix, cleaned_at_unix, cleanup_plan_id
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)
                """,
                (
                    archive_id,
                    record["checkout_key"],
                    str(common_dir),
                    str(top_level),
                    str(checkout),
                    expected_head,
                    record.get("branch"),
                    owner,
                    archive_purpose,
                    until,
                    _canonical_json(public_refs),
                    str(manifest_path),
                    created,
                ),
            )
            lifecycle_binding = _mark_checkout_archived_in_connection(
                connection,
                record["checkout_key"],
                owner,
                created,
                expected_head,
                record.get("branch"),
            )
            connection.commit()
        archive = _load_archive(archive_id)
        audit = {
            "timestamp_unix": created,
            "operation": "checkout-archive",
            "archive_id": archive_id,
            "checkout_key": record["checkout_key"],
            "repo": str(top_level),
            "checkout_path": str(checkout),
            "owner_id": owner,
            "head": expected_head,
            "branch": record.get("branch"),
            "recovery_refs": public_refs,
            "branch_preserved": bool(record.get("branch")),
            "status": status,
            "coordination_checked": coordination["blocking_counts"],
            "terminal_detached_transition": terminal_detached_transition,
            "blocked_followup_archive_evidence": blocked_followup_archive_evidence,
            "resource_keys": [
                item["resource_key"] for item in lease["leases"]
            ],
            "rollback": manifest["rollback"],
        }
        base._append_audit(audit)
        result = {
            "archive": archive,
            "retention": retention,
            "lifecycle_binding": lifecycle_binding,
            "lease": lease,
            "manifest": manifest,
            "audit": audit,
            "terminal_detached_transition": terminal_detached_transition,
        }
    except Exception:
        if uncertainty_fence is None:
            _release_checkout_resources(lease)
        raise
    if result is None or uncertainty_fence is None:
        raise RuntimeError("Checkout archive did not produce a result")
    lease_release = _release_checkout_resources(lease)
    fence_clearance = _clear_checkout_operation_uncertainty(
        uncertainty_fence["fence_id"],
        outcome="confirmed_success",
        evidence={
            "archive_id": result["archive"]["archive_id"],
            "audit_timestamp_unix": result["audit"]["timestamp_unix"],
        },
    )
    result["lease_release"] = lease_release
    result["uncertainty_fence"] = fence_clearance
    return result


def _cleanup_plan_sha256(body: dict[str, Any]) -> str:
    excluded = body.get("plan_hash_excludes")
    expected_excluded = list(CLEANUP_PLAN_HASH_EXCLUDED_FIELDS)
    if excluded != expected_excluded:
        raise RuntimeError("Checkout cleanup plan hash exclusions are invalid")
    if any(field not in body for field in CLEANUP_PLAN_HASH_EXCLUDED_FIELDS):
        raise RuntimeError("Checkout cleanup plan is missing an excluded observation field")
    authorization_material = {
        key: value
        for key, value in body.items()
        if key not in CLEANUP_PLAN_HASH_EXCLUDED_FIELDS
    }
    return _sha256_json(authorization_material)


def _review_source_paths(
    state_root: Path | None = None, *, checkout_path: Path | None = None,
    repo: Path | None = None, expected_head: str | None = None,
    verified_recovery_refs: list[dict[str, Any]] | None = None,
) -> set[str]:
    """Observe review dependencies; prove independence only for one candidate.

    The default inventory remains cheap and conservative. Only an expired,
    fully verified committed PR review may release its physical source, and
    only if the checkout head whose recovery ref is preserved contains the
    exact reviewed base and head. Active, frozen and legacy sources remain
    protected. This is retention evidence, not review or cleanup authority.
    """
    root = state_root if state_root is not None else Path.home() / ".local/state/grabowski"

    def entries(directory: Path) -> list[Path]:
        try:
            return list(directory.iterdir())
        except FileNotFoundError:
            return []

    def record(path: Path, limit: int) -> dict[str, Any] | None:
        try:
            with path.open("rb") as stream:
                raw = stream.read(limit + 1)
        except FileNotFoundError:
            # No committed record at this observation (e.g. session creation).
            return None
        if len(raw) > limit:
            raise RuntimeError("Review source dependency record exceeds bound")
        try:
            value = json.loads(raw)
        except (ValueError, UnicodeError) as exc:
            raise RuntimeError("Review source dependency record unreadable") from exc
        if not isinstance(value, dict):
            raise RuntimeError("Review source dependency record invalid")
        if value.get("kind") == "grabowski_signed_record_envelope_v1":
            value = value.get("record")
            if not isinstance(value, dict):
                raise RuntimeError("Review source dependency envelope invalid")
        return value

    result: set[str] = set()
    target = str(checkout_path) if checkout_path is not None else None
    precise = (
        target is not None and repo is not None
        and isinstance(expected_head, str)
        and re.fullmatch(r"[0-9a-f]{40}", expected_head) is not None
    )
    # Only the native cleanup plan/effect supplies verified archive refs.
    # An object ID alone (including a detached HEAD) is not durable retention.
    precise = precise and any(
        item.get("present") is True
        and item.get("target") == expected_head
        and item.get("observed_target") == expected_head
        and isinstance(item.get("ref"), str)
        and item["ref"].startswith(ARCHIVE_REF_ROOT + "/")
        and item["ref"].endswith("/head")
        for item in (verified_recovery_refs or [])
    )
    now = _now() if precise else 0
    matching_sessions: list[tuple[str, dict[str, Any]]] = []

    def source_path(value: dict[str, Any]) -> str:
        path = value.get("worktree")
        if not isinstance(path, str) or not Path(path).is_absolute() or ".." in Path(path).parts:
            raise RuntimeError("Review source dependency path invalid")
        return str(Path(path))

    def add_source(value: dict[str, Any]) -> None:
        path = source_path(value)
        if target is None or path == target:
            result.add(path)

    def independent(session_id: str, value: dict[str, Any]) -> bool:
        # Keep the cheap exclusions ahead of cryptographic/Git work. Never
        # infer independence merely from the stored PASS or from expiry.
        if type(value.get("expires_at_unix")) is not int or value["expires_at_unix"] >= now:
            return False
        binding = value.get("binding")
        if not isinstance(binding, dict) or binding.get("review_purpose") != "pull_request":
            return False
        batch_id = binding.get("review_batch_id")
        if not isinstance(batch_id, str) or re.fullmatch(r"[0-9a-f]{32}", batch_id) is None:
            return False
        import grabowski_self_review_execution as review
        try:
            audit = record(root / "self-review-executions" / "batches" / (batch_id + ".json"),
                           1024 * 1024)
            if (
                audit is None or audit.get("kind") != "grabowski_self_review_audit"
                or audit.get("review_origin") != review.FIRST_PARTY_AUDIT_ORIGIN
                or audit.get("gate_verdict") != "PASS"
                or any(audit.get(key) != binding.get(key) for key in (
                    "repo", "pr", "base_sha", "head_sha", "diff_sha256",
                    "review_batch_id", "review_purpose",
                ))
            ):
                return False
            refs = audit.get("review_pass_receipts")
            if (
                not isinstance(refs, list) or len(refs) != len(review.REQUIRED_AXES)
                or any(not isinstance(ref, dict) or ref.get("session_id") != session_id
                       for ref in refs)
            ):
                return False
            # The normal archive/cleanup contract preserves an exact ref to
            # expected_head. Prove that this ref also retains both review
            # commits, rather than relying on loose objects or reflog grace.
            for key in ("base_sha", "head_sha"):
                commit = binding.get(key)
                if (
                    not isinstance(commit, str) or re.fullmatch(r"[0-9a-f]{40}", commit) is None
                    or _git_read(repo, ["--no-replace-objects", "merge-base", "--is-ancestor",
                                       commit, expected_head], check=False).returncode != 0
                ):
                    return False
            signed, _ = review._load_first_party_session_record(
                session_id, root=root / "first-party-self-reviews",
                signers=review.TRUSTED_SIGNERS, root_owned_signers=True,
                now_unix=now, require_fresh=False,
            )
            if signed != value:
                return False
            # The existing public verifier selects historical_objects for a
            # first-party PR audit and reads the canonical repository, not
            # the signed worktree path (which may already be absent).
            return not review.review_receipt_errors(
                audit, _receipts=root / "self-review-executions",
                _first_party_root=root / "first-party-self-reviews",
                _repository=repo, _now_unix=now,
            )
        except (RuntimeError, ValueError, TypeError, KeyError, OSError, subprocess.TimeoutExpired):
            return False

    # Collect only the target's sessions for the expensive proof. The
    # inventory mode still reports all potential protection paths.
    for directory in entries(root / "first-party-self-reviews" / "sessions"):
        if re.fullmatch(r"[0-9a-f]{32}", directory.name) is None:
            continue
        value = record(directory / "session.json", 1024 * 1024)
        if value is not None:
            if value.get("kind") != "grabowski_first_party_semantic_review_session_v1":
                raise RuntimeError("Review source dependency session kind invalid")
            if precise and source_path(value) == target:
                matching_sessions.append((directory.name, value))
            else:
                add_source(value)

    # Older role/task-based reviews use the stored execution plan during sealing
    # and verification. Do not pin a source for a first-party plan alone.
    for path in entries(root / "self-review-executions" / "plans"):
        if re.fullmatch(r"[0-9a-f]{32}\.json", path.name) is None:
            continue
        value = record(path, 128 * 1024)
        if value is not None:
            if value.get("kind") == "grabowski_self_review_execution_plan":
                add_source(value)
            elif value.get("kind") != "grabowski_first_party_review_plan":
                raise RuntimeError("Review source dependency plan kind invalid")
    # Any legacy or non-independent session protects the entire source.
    if precise and target not in result and matching_sessions:
        if not all(independent(session_id, value) for session_id, value in matching_sessions):
            result.add(target)
    return result


def _cleanup_plan(
    *,
    repo_path: Path,
    checkout: Path,
    owner_id: str,
    archive_id: str | None,
    expected_head: str | None,
    expected_branch: str | None,
    expected_physical_identity: dict[str, Any] | None = None,
) -> dict[str, Any]:
    top_level, common_dir, record = _worktree_for_path(repo_path, checkout)
    status = _require_clean_linked(record)
    if expected_head is not None or expected_branch is not None:
        _require_expected(record, expected_head or str(record.get("head")), expected_branch)
    verified_physical_identity = None
    if expected_physical_identity is not None:
        verified_physical_identity = _verify_expected_physical_checkout_identity(
            checkout, expected_physical_identity
        )
    archive = _load_archive(archive_id) if archive_id is not None else _latest_archive_for_key(record["checkout_key"])
    if archive is None:
        raise RuntimeError("Cleanup requires a prior checkout archive")
    if archive["checkout_key"] != record["checkout_key"]:
        raise RuntimeError("Archive does not belong to this checkout")
    if archive["cleaned_at_unix"] is not None:
        raise RuntimeError("Checkout archive has already been cleaned")
    if archive["head"] != record.get("head") or archive["branch"] != record.get("branch"):
        raise RuntimeError("Checkout no longer matches its archived recovery refs")
    now = _now()
    archive_created_at_unix = int(archive["created_at_unix"])
    archive_age_seconds = max(0, now - archive_created_at_unix)
    owner = _owner(owner_id)
    retention = _retention_records([record["checkout_key"]]).get(record["checkout_key"])
    retention_active = bool(retention and retention["retention_until_unix"] > now)
    retention_owner_matches = bool(retention and retention.get("owner_id") == owner)
    archive_grace_elapsed = archive_age_seconds >= CHECKOUT_CLEANUP_GRACE_SECONDS
    verified_refs = _verify_recovery_refs(top_level, archive["recovery_refs"])
    if not all(item["present"] for item in verified_refs):
        raise RuntimeError("Checkout recovery refs are missing or mismatched")
    coordination = _linked_checkout_coordination(
        checkout,
        top_level,
        common_dir,
        branch=record.get("branch"),
        owner_id=owner,
        include_processes=True,
        include_tasks=True,
        include_resources=True,
    )
    # Cleanup safety comes from the exact verified recovery archive. Remote
    # reachability remains diagnostic only and must not trigger network fallback.
    remote = _remote_secured_observation(record, verify_github_pull_ref=False)
    remote_secured = bool(remote.get("remote_secured"))
    dirty = status.get("dirty") is not False
    review_source_required = str(checkout) in _review_source_paths(
        checkout_path=checkout, repo=top_level, expected_head=record.get("head"),
        verified_recovery_refs=verified_refs,
    )
    command = ["git", "-C", str(top_level), "worktree", "remove", str(checkout)]
    body = {
        "schema_version": CLEANUP_PLAN_SCHEMA_VERSION,
        "operation": "checkout-cleanup",
        "repo": str(top_level),
        "git_common_dir": str(common_dir),
        "checkout_path": str(checkout),
        "checkout_key": record["checkout_key"],
        "archive_id": archive["archive_id"],
        "owner_id": owner,
        "head": record.get("head"),
        "branch": record.get("branch"),
        "expected_physical_identity": verified_physical_identity,
        "status": status,
        "retention": retention,
        "retention_active": retention_active,
        "retention_owner_matches": retention_owner_matches,
        "archive_created_at_unix": archive_created_at_unix,
        "archive_age_seconds": archive_age_seconds,
        "archive_grace_seconds": CHECKOUT_CLEANUP_GRACE_SECONDS,
        "archive_grace_elapsed": archive_grace_elapsed,
        "remote_secured": remote_secured,
        "remote_secured_refs": list(remote.get("remote_secured_refs") or []),
        "cleanup_blockers": [
            reason
            for reason, blocked in (
                ("active_retention_not_elapsed", retention_active),
                ("archive_grace_not_elapsed", not archive_grace_elapsed),
                ("active_coordination", coordination["blocking"]),
                ("dirty_checkout", dirty),
                ("review_source_dependency", review_source_required),
            )
            if blocked
        ],
        "plan_hash_excludes": list(CLEANUP_PLAN_HASH_EXCLUDED_FIELDS),
        "recovery_refs": verified_refs,
        "coordination": coordination,
        "command": command,
        "safe_to_apply": bool(
            not retention_active
            and archive_grace_elapsed
            and not coordination["blocking"]
            and not dirty
            and not review_source_required
        ),
        "rollback": {
            "available": True,
            "command": ["git", "-C", str(top_level), "worktree", "add", str(checkout), archive["recovery_refs"][0]["ref"]],
            "branch_preserved": archive["branch"] is not None,
        },
    }
    return {**body, "plan_sha256": _cleanup_plan_sha256(body)}


def _persist_dry_run(plan: dict[str, Any]) -> dict[str, Any]:
    plan_id = uuid.uuid4().hex[:24]
    created = _now()
    expires = created + DRY_RUN_TTL_SECONDS
    with closing(_database()) as connection, connection:
        connection.execute(
            """
            INSERT INTO dry_runs(
                plan_id, archive_id, checkout_key, owner_id, plan_sha256,
                plan_json, created_at_unix, expires_at_unix, applied_at_unix
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, NULL)
            """,
            (
                plan_id,
                plan["archive_id"],
                plan["checkout_key"],
                plan["owner_id"],
                plan["plan_sha256"],
                _canonical_json(plan),
                created,
                expires,
            ),
        )
        connection.commit()
    return {"plan_id": plan_id, "created_at_unix": created, "expires_at_unix": expires}


def _load_dry_run(plan_id: str) -> dict[str, Any]:
    identifier = _validate_plan_id(plan_id)
    with closing(_database()) as connection, connection:
        row = connection.execute(
            "SELECT * FROM dry_runs WHERE plan_id=?",
            (identifier,),
        ).fetchone()
    if row is None:
        raise ValueError(f"Unknown checkout cleanup dry-run: {identifier}")
    return dict(row)


@mcp.tool(name="grabowski_checkout_cleanup", annotations=MUTATING)
def grabowski_checkout_cleanup(
    repo: str,
    checkout_path: str,
    owner_id: str,
    dry_run: bool = True,
    archive_id: str | None = None,
    expected_head: str | None = None,
    expected_branch: str | None = None,
    expected_physical_identity: dict[str, Any] | None = None,
    plan_id: str | None = None,
    expected_plan_sha256: str | None = None,
    confirmation: str = "",
) -> dict[str, Any]:
    """Plan or apply cleanup for one archived linked checkout; apply requires a prior dry run."""
    operator._require_operator_mutation("git_cli")
    operator._require_operator_mutation("resource_lease")
    if not isinstance(dry_run, bool):
        raise ValueError("dry_run must be boolean")
    repo_path = _resolve_repo(repo)
    checkout = _safe_path(checkout_path, must_exist=True)
    _reject_evidence_checkout(checkout)
    owner = _owner(owner_id)
    archive = _validate_archive_id(archive_id) if archive_id is not None else None
    if dry_run:
        plan = _cleanup_plan(
            repo_path=repo_path,
            checkout=checkout,
            owner_id=owner,
            archive_id=archive,
            expected_head=expected_head,
            expected_branch=expected_branch,
            expected_physical_identity=expected_physical_identity,
        )
        persisted = _persist_dry_run(plan)
        audit = {
            "timestamp_unix": _now(),
            "operation": "checkout-cleanup-dry-run",
            "plan_id": persisted["plan_id"],
            "plan_sha256": plan["plan_sha256"],
            "archive_id": plan["archive_id"],
            "checkout_key": plan["checkout_key"],
            "repo": plan["repo"],
            "checkout_path": plan["checkout_path"],
            "owner_id": owner,
            "safe_to_apply": plan["safe_to_apply"],
            "blocking_counts": plan["coordination"]["blocking_counts"],
        }
        base._append_audit(audit)
        return {"dry_run": True, "plan": plan, "dry_run_record": persisted, "audit": audit}

    if confirmation != "remove-linked-checkout":
        raise ValueError("confirmation must be exactly 'remove-linked-checkout'")
    if plan_id is None or expected_plan_sha256 is None:
        raise ValueError("plan_id and expected_plan_sha256 are required when dry_run is false")
    stored = _load_dry_run(plan_id)
    expected_hash = _validate_sha256(expected_plan_sha256, "expected_plan_sha256")
    if stored["owner_id"] != owner:
        raise PermissionError("Cleanup dry-run is owned by another owner")
    if stored["plan_sha256"] != expected_hash:
        raise RuntimeError("Cleanup dry-run hash precondition failed")
    if stored["applied_at_unix"] is not None:
        raise RuntimeError("Cleanup dry-run was already applied")
    if stored["expires_at_unix"] <= _now():
        raise RuntimeError("Cleanup dry-run has expired")
    stored_plan = json.loads(stored["plan_json"])
    stored_physical_identity = stored_plan.get("expected_physical_identity")
    if stored_physical_identity is None:
        if expected_physical_identity is not None:
            raise RuntimeError(
                "Cleanup dry-run was not bound to a physical checkout identity"
            )
    else:
        if expected_physical_identity is None:
            raise RuntimeError(
                "Cleanup apply requires the physical checkout identity from dry-run"
            )
        if _canonical_json(expected_physical_identity) != _canonical_json(
            stored_physical_identity
        ):
            raise RuntimeError(
                "Cleanup physical identity differs from the dry-run precondition"
            )
    current_plan = _cleanup_plan(
        repo_path=repo_path,
        checkout=checkout,
        owner_id=owner,
        archive_id=stored["archive_id"],
        expected_head=stored_plan["head"],
        expected_branch=stored_plan["branch"],
        expected_physical_identity=stored_physical_identity,
    )
    if current_plan["plan_sha256"] != expected_hash:
        raise RuntimeError("Cleanup dry-run is stale; rerun dry_run first")
    if current_plan["retention_active"]:
        raise RuntimeError("Active checkout retention has not elapsed")
    if not current_plan["archive_grace_elapsed"]:
        raise RuntimeError("Checkout archive grace period has not elapsed")
    if "review_source_dependency" in current_plan["cleanup_blockers"]:
        raise RuntimeError("Checkout is required by existing review source evidence")
    if not current_plan["safe_to_apply"]:
        _require_no_blockers(current_plan["coordination"])
    retention_until_unix = _now() + DRY_RUN_TTL_SECONDS
    lease = _acquire_checkout_resources(
        owner_id=owner,
        repo_common_dir=Path(current_plan["git_common_dir"]),
        checkout_path=checkout,
        purpose="apply linked checkout cleanup",
        retention_until_unix=retention_until_unix,
        repo_path=Path(current_plan["repo"]),
        branch=current_plan.get("branch"),
        metadata={
            "plan_id": plan_id,
            "archive_id": stored["archive_id"],
            "checkout_path": str(checkout),
        },
    )
    try:
        # Refresh the existing recovery invariant under the effect lease.
        verified_refs = _verify_recovery_refs(
            Path(current_plan["repo"]), current_plan["recovery_refs"],
        )
        if not verified_refs or not all(item["present"] for item in verified_refs):
            raise RuntimeError("Checkout recovery refs are missing or mismatched")
        if str(checkout) in _review_source_paths(
            checkout_path=checkout, repo=Path(current_plan["repo"]),
            expected_head=current_plan["head"], verified_recovery_refs=verified_refs,
        ):
            raise RuntimeError("Checkout is required by existing review source evidence")
        uncertainty_fence = _persist_checkout_operation_uncertainty(
            lease=lease,
            checkout_key=current_plan["checkout_key"],
            owner_id=owner,
            operation="cleanup",
            operation_id=plan_id,
            evidence={
                "repo": current_plan["repo"],
                "git_common_dir": current_plan["git_common_dir"],
                "checkout_path": str(checkout),
                "checkout_key": current_plan["checkout_key"],
                "owner_id": owner,
                "archive_id": stored["archive_id"],
                "plan_id": plan_id,
                "plan_sha256": expected_hash,
                "expected_head": stored_plan["head"],
                "expected_branch": stored_plan["branch"],
                "expected_physical_identity": stored_physical_identity,
                "recovery_refs": current_plan["recovery_refs"],
            },
        )
    except Exception:
        _release_checkout_resources(lease)
        raise
    try:
        result = _git_mutate(
            Path(current_plan["repo"]),
            ["worktree", "remove", str(checkout)],
            timeout_seconds=120,
            expected_physical_identity=stored_physical_identity,
            expected_physical_checkout=(
                checkout if stored_physical_identity is not None else None
            ),
        )
    except CheckoutPhysicalIdentityPreconditionError:
        _clear_checkout_operation_uncertainty(
            uncertainty_fence["fence_id"],
            outcome="confirmed_no_effect",
            evidence={
                "reason": "physical-identity-precondition-failed-before-git-mutation",
            },
        )
        _release_checkout_resources(lease)
        raise
    applied = _now()
    with closing(_database()) as connection, connection:
        connection.execute(
            "UPDATE dry_runs SET applied_at_unix=? WHERE plan_id=?",
            (applied, plan_id),
        )
        connection.execute(
            """
            UPDATE archives
            SET cleaned_at_unix=?, cleanup_plan_id=?
            WHERE archive_id=?
            """,
            (applied, plan_id, stored["archive_id"]),
        )
        connection.commit()
    audit = {
        "timestamp_unix": applied,
        "operation": "checkout-cleanup-apply",
        "plan_id": plan_id,
        "plan_sha256": expected_hash,
        "archive_id": stored["archive_id"],
        "checkout_key": current_plan["checkout_key"],
        "repo": current_plan["repo"],
        "checkout_path": str(checkout),
        "owner_id": owner,
        "branch_preserved": True,
        "expected_physical_identity_sha256": (
            stored_physical_identity.get("physical_identity_sha256")
            if isinstance(stored_physical_identity, dict)
            else None
        ),
        "recovery_refs": current_plan["recovery_refs"],
        "resource_keys": [item["resource_key"] for item in lease["leases"]],
        "result": result,
        "rollback": current_plan["rollback"],
    }
    base._append_audit(audit)
    lease_release = _release_checkout_resources(lease)
    fence_clearance = _clear_checkout_operation_uncertainty(
        uncertainty_fence["fence_id"],
        outcome="confirmed_success",
        evidence={
            "plan_id": plan_id,
            "applied_at_unix": applied,
            "audit_timestamp_unix": audit["timestamp_unix"],
        },
    )
    return {
        "dry_run": False,
        "applied_at_unix": applied,
        "plan": current_plan,
        "lease": lease,
        "lease_release": lease_release,
        "uncertainty_fence": fence_clearance,
        "result": result,
        "audit": audit,
    }
