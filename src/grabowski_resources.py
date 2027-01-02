from __future__ import annotations

from collections.abc import Iterator
from contextlib import ExitStack, closing, contextmanager
from contextvars import ContextVar
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
import time
from typing import Any, Iterable, Mapping

import grabowski_mcp as base
import grabowski_bureau_leases as bureau_leases
import grabowski_nonconflict as nonconflict
import grabowski_sqlite_store as sqlite_store
import grabowski_work_admission as work_admission
try:
    import grabowski_operator_core as operator
except ModuleNotFoundError:
    import grabowski_operator as operator


mcp = operator.mcp
READ_ONLY = operator.READ_ONLY
MUTATING = operator.MUTATING
BUREAU_TASK_PUBLICATION_AUTHORITY_KIND = (
    "grabowski.bureau_task_publication_authority"
)
SERVER_OWNED_AUTHORITY_METADATA_KINDS = frozenset(
    {"grabowski.work_lane", BUREAU_TASK_PUBLICATION_AUTHORITY_KIND}
)
PUBLIC_RESERVED_AUTHORITY_METADATA_FIELDS = frozenset({
    "path_connector_id",
    "unit_file_config_root", "executor_unit", "runtime_refresh_executor_prelaunch_acquisition_v1",
})
DEFAULT_RESOURCE_LIST_LIMIT = 200
# Bureau runtime refresh requires 67 exact path/service leases; retain an atomic bound.
MAX_ATOMIC_RESOURCE_KEYS = 96
RESOURCE_DB = Path(
    os.environ.get(
        "GRABOWSKI_RESOURCE_DB",
        str(operator.STATE_DIR / "resources.sqlite3"),
    )
).expanduser()
RESOURCE_KINDS = {
    "repo",
    "path",
    "port",
    "service",
    "browser-profile",
    "display",
    "component",
    "process",
    "deployment",
    "migration",
    "gate",
    "host",
    "operation",
}
OWNER_RE = re.compile(r"[A-Za-z0-9._:@-]{1,128}\Z")
DIRECT_OPERATOR_OWNER_RE = re.compile(r"operator:[A-Za-z0-9._:@-]{1,119}\Z")
BUREAU_RUN_OWNER_RE = re.compile(
    r"bureau-run:(BUR-RUN-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{10})\Z"
)
SERVICE_RE = re.compile(r"[A-Za-z0-9_.:@-]{1,255}\Z")
COMPONENT_RE = re.compile(r"[A-Za-z0-9_.:@/-]{1,255}\Z")
OPERATION_SEGMENT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@/-]{0,255}\Z")
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
BRANCH_MUTATION_ATTEMPT_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}\Z")
BRANCH_MUTATION_ATTEMPT_SCHEMA_VERSION = 1
BRANCH_MUTATION_ATTEMPT_METADATA_KEY = "branch_mutation_attempt"
WORK_LANE_OWNER_RE = re.compile(r"lane:[0-9a-f]{32}\Z")
SERVER_LEASE_GENERATION_NONCE_KEY = "_server_lease_generation_nonce_v1"
TASK_ID_RE = re.compile(r"[0-9a-f]{24}\Z")
MIN_TTL_SECONDS = 30
MAX_TTL_SECONDS = 7 * 24 * 60 * 60
MAX_OPERATION_RESOURCE_VALUE_BYTES = 4096
OPERATION_SCOPE_SCHEMA_VERSION = 1
OPERATION_SCOPE_METADATA_KEY = "operation_scope"
OPERATION_SCOPE_EFFECT_CLASSES = frozenset(
    {"publication", "merge", "deploy", "worktree_admin", "unknown"}
)
OPERATION_SCOPE_CLASS_BY_EFFECT = {
    "publication": frozenset({"push", "pr-publication"}),
    "merge": frozenset({"merge"}),
    "deploy": frozenset({"deploy"}),
    "worktree_admin": frozenset({"worktree-admin"}),
    "unknown": frozenset({"unknown"}),
}
PUBLICATION_OPERATION_PREFIX_BY_CLASS = {
    "push": "branch-publish",
    "pr-publication": "pr-create-or-update",
}
MAX_TERMINAL_RECEIPT_BYTES = 64 * 1024
MAX_RUNTIME_REFRESH_RECEIPT_BYTES = 256 * 1024
BUREAU_RUNTIME_REFRESH_STATE_ROOT = Path(
    "~/.local/state/bureau/runtime-refresh"
).expanduser()
BUREAU_RUNTIME_REFRESH_RESULT_KIND = "bureau_runtime_refresh_result"
BUREAU_RUNTIME_REFRESH_START_KIND = "bureau_runtime_refresh_attempt_start"
BUREAU_RUNTIME_REFRESH_INTENT_KIND = "bureau_runtime_refresh_intent"
# Bureau apply exits 0 for successful deployed/already_current receipts and
# 2 for an explicit pre-effect failed receipt. A native interruption after
# writing an exact terminal result is safe to release only with valid lifecycle
# evidence and all the same bound snapshots; it is not permission to retry.
RUNTIME_REFRESH_RESULT_TASK_STATES = {
    "deployed": frozenset({"completed", "cancelled", "timed_out", "signalled"}),
    "already_current": frozenset({"completed", "cancelled", "timed_out", "signalled"}),
    "failed": frozenset({"failed", "cancelled", "timed_out", "signalled"}),
}
RUNTIME_REFRESH_RELEASABLE_STATUSES = frozenset(RUNTIME_REFRESH_RESULT_TASK_STATES)
OBSOLETE_PATH_RELEASE_SCHEMA_VERSION = 1
OBSOLETE_PATH_RELEASE_KIND = "grabowski_obsolete_path_lease_release"
LEASE_SNAPSHOT_KEYS = frozenset({
    "resource_key",
    "owner_id",
    "acquired_at_unix",
    "updated_at_unix",
    "expires_at_unix",
    "metadata_sha256",
})
TASK_RELEASABLE_STATES = frozenset({"completed"})
TASK_TERMINAL_STATES = frozenset({"completed", "failed", "cancelled", "timed_out", "signalled"})
TASK_TERMINALIZATION_PHASES = frozenset({"leases_revoked", "projected"})
TASK_TERMINALIZATION_SCHEMA_VERSION = 1
TASK_TERMINALIZATION_KIND = "grabowski_task_terminalization"
TASK_AUTHORITY_ADOPTION_KIND = "grabowski_task_authority_adoption"
NONRENEWABLE_CRITICAL_RESOURCE_PREFIXES = ("gate:github-merge:",)
USER_SYSTEMD_UNCERTAINTY_METADATA_PREFIX = "user_systemd_uncertainty_fence_v1:"
USER_SYSTEMD_UNCERTAINTY_HISTORY_METADATA_PREFIX = "user_systemd_uncertainty_history_v1:"
USER_SYSTEMD_UNCERTAINTY_KIND = "grabowski_user_systemd_uncertainty_fence"
USER_SYSTEMD_UNCERTAINTY_PHASES = frozenset(
    {
        "prepared",
        "dispatching",
        "outcome_unknown",
        "preexisting_job",
        "stop_recovery",
    }
)
USER_SYSTEMD_UNIT_FILE_ACTIONS = frozenset({"enable", "disable"})
RECONCILIATION_NON_CLAIMS = [
    "permission_to_release_changed_lease",
    "permission_to_release_other_owner",
    "permission_to_bypass_active_overlap",
    "merge_authority",
    "deploy_authority",
    "retry_authority",
    "migration_authority",
    "policy_bypass_authority",
]
RESOURCE_SCHEMA_V2_ADDITIVE_TABLES = {
    "task_authority_adoptions": (
        ("task_id", "TEXT", 0, 1),
        ("guard_owner_id", "TEXT", 1, 0),
        ("lease_owner_id", "TEXT", 1, 0),
        ("acquired_at_unix", "INTEGER", 1, 0),
        ("expires_at_unix", "INTEGER", 1, 0),
        ("binding_sha256", "TEXT", 1, 0),
    ),
    "task_terminalizations": (
        ("task_id", "TEXT", 0, 1),
        ("attempt", "INTEGER", 1, 0),
        ("lease_owner_id", "TEXT", 1, 0),
        ("terminal_state", "TEXT", 1, 0),
        ("phase", "TEXT", 1, 0),
        ("task_projection_json", "TEXT", 1, 0),
        ("task_projection_sha256", "TEXT", 1, 0),
        ("requested_resource_keys_json", "TEXT", 1, 0),
        ("requested_resource_keys_sha256", "TEXT", 1, 0),
        ("prior_leases_json", "TEXT", 1, 0),
        ("prior_leases_sha256", "TEXT", 1, 0),
        ("revoked_resource_keys_json", "TEXT", 1, 0),
        ("missing_resource_keys_json", "TEXT", 1, 0),
        ("observation_sha256", "TEXT", 1, 0),
        ("prepared_at_unix", "INTEGER", 1, 0),
        ("leases_revoked_at_unix", "INTEGER", 1, 0),
        ("projected_at_unix", "INTEGER", 0, 0),
        ("lifecycle_receipt_sha256", "TEXT", 0, 0),
        ("recovery_status", "TEXT", 1, 0),
        ("transition_sha256", "TEXT", 1, 0),
    ),
}


class ResourceConflict(RuntimeError):
    def __init__(self, resource_key: str, owner_id: str, expires_at_unix: int) -> None:
        super().__init__(
            f"Resource is leased: {resource_key} owner={owner_id} "
            f"expires_at_unix={expires_at_unix}"
        )
        self.resource_key = resource_key
        self.owner_id = owner_id
        self.expires_at_unix = expires_at_unix


class ResourceUncertaintyConflict(RuntimeError):
    """A durable user-systemd fence blocks overlapping resource acquisition."""

    def __init__(
        self,
        resource_key: str,
        fence_id: str,
        unit: str,
        phase: str,
    ) -> None:
        super().__init__(
            "Resource is durably fenced by uncertain user-systemd state: "
            f"{resource_key} fence_id={fence_id} unit={unit} phase={phase}"
        )
        self.resource_key = resource_key
        self.fence_id = fence_id
        self.unit = unit
        self.phase = phase


class SameOwnerBranchAttemptConflict(RuntimeError):
    """A live branch lease already carries an active mutation attempt."""

    def __init__(
        self,
        resource_key: str,
        owner_id: str,
        existing_binding_sha256: str,
        requested_binding_sha256: str,
    ) -> None:
        self.already_running = existing_binding_sha256 == requested_binding_sha256
        super().__init__(
            (
                "The exact same-owner branch mutation attempt is already running; "
                "read back and reconcile before retry"
                if self.already_running
                else "Live same-owner branch lease belongs to a different operation/attempt; "
                "read back and reconcile before retry"
            )
        )
        self.resource_key = resource_key
        self.owner_id = owner_id
        self.existing_binding_sha256 = existing_binding_sha256
        self.requested_binding_sha256 = requested_binding_sha256


def _now() -> int:
    return int(time.time())


def _is_live_lease(*, expires_at_unix: Any, now_unix: int) -> bool:
    """Return whether one persisted lease grants authority at one clock snapshot."""
    return (
        isinstance(expires_at_unix, int)
        and not isinstance(expires_at_unix, bool)
        and expires_at_unix > now_unix
    )


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _metadata(metadata: dict[str, Any] | None) -> tuple[str, str]:
    value: dict[str, Any] = {} if metadata is None else metadata
    if not isinstance(value, dict):
        raise ValueError("metadata must be an object")
    encoded = _canonical_json(value)
    if len(encoded.encode("utf-8")) > 16 * 1024:
        raise ValueError("metadata is too large")
    return encoded, hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _work_admission_metadata(
    assessments: list[dict[str, Any]],
) -> dict[str, Any]:
    decisions = {
        "allow": 0,
        "blocked": 0,
        "converge_first": 0,
        "isolate_and_execute": 0,
    }
    blocker_count = 0
    blocker_codes: set[str] = set()
    for assessment in assessments:
        decision = assessment.get("decision")
        if decision not in decisions:
            raise RuntimeError("work admission assessment decision is invalid")
        decisions[decision] += 1
        blockers = assessment.get("blockers")
        if isinstance(blockers, list):
            blocker_count += len(blockers)
        codes = assessment.get("blocker_codes")
        if isinstance(codes, list):
            blocker_codes.update(
                code
                for code in codes
                if isinstance(code, str)
                and re.fullmatch(r"[a-z0-9-]{1,64}", code) is not None
            )
    sorted_codes = sorted(blocker_codes)
    return {
        "schema_version": 1,
        "assessment_count": len(assessments),
        "assessment_sha256": hashlib.sha256(
            _canonical_json(assessments).encode("utf-8")
        ).hexdigest(),
        "decision_counts": decisions,
        "blocker_count": blocker_count,
        "blocker_codes": sorted_codes[:8],
        "blocker_codes_sha256": hashlib.sha256(
            _canonical_json(sorted_codes).encode("utf-8")
        ).hexdigest(),
        "blocker_codes_truncated": len(sorted_codes) > 8,
        "read_only": True,
    }


RESOURCE_METADATA_SHAPE = (
    ("key", "TEXT", 0, 1),
    ("value", "TEXT", 1, 0),
)
RESOURCE_LEASE_SHAPE = (
    ("resource_key", "TEXT", 0, 1),
    ("owner_id", "TEXT", 1, 0),
    ("purpose", "TEXT", 1, 0),
    ("acquired_at_unix", "INTEGER", 1, 0),
    ("updated_at_unix", "INTEGER", 1, 0),
    ("expires_at_unix", "INTEGER", 1, 0),
    ("metadata_sha256", "TEXT", 1, 0),
    ("metadata_json", "TEXT", 1, 0),
    ("reclaimed_from_owner", "TEXT", 0, 0),
)
RESOURCE_SCHEMA_V2_TABLES = frozenset({
    "metadata", "leases", "task_terminalizations", "task_authority_adoptions",
})
RESOURCE_SCHEMA_V3_TABLES = RESOURCE_SCHEMA_V2_TABLES
RESOURCE_SCHEMA_V3_REQUIRED_INDEXES = {
    "task_authority_adoptions_expiry_idx": (
        "task_authority_adoptions",
        ("expires_at_unix",),
    ),
    "task_terminalizations_pending_idx": (
        "task_terminalizations",
        ("phase", "prepared_at_unix", "task_id"),
    ),
}
RESOURCE_CURRENT_SCHEMA_VERSION = "3"
RESOURCE_SUPPORTED_SCHEMA_VERSIONS = ("1", "2", "3")
RESOURCE_LEASE_CONTRACT_METADATA_KEY = "resource_lease_contract_version"
RESOURCE_LEASE_CONTRACT_CURRENT_VERSION = "1"
RESOURCE_LEASE_CONTRACT_SUPPORTED_VERSIONS = ("1",)
RESOURCE_RECONCILE_REVISION_CONTRACT_METADATA_KEY = (
    "resource_reconcile_snapshot_revision_contract_v1"
)
RESOURCE_RECONCILE_REVISION_METADATA_KEY = "resource_reconcile_snapshot_revision_v1"
RESOURCE_RECONCILE_REVISION_CONTRACT_VERSION = "1"
RESOURCE_SCHEMA_MIGRATION_PATHS = {
    "1": ("1", RESOURCE_CURRENT_SCHEMA_VERSION),
    "2": ("2", RESOURCE_CURRENT_SCHEMA_VERSION),
}
RESOURCE_SCHEMA_RECOVERY_INSTRUCTION = (
    "Keep the resource store unchanged; use a runtime that explicitly supports "
    "the observed schema or restore a verified backup before retrying."
)

RESOURCE_SCHEMA_ROLLING_UPGRADE = {
    "current_runtime_current_store": "supported",
    "current_runtime_supported_older_store": (
        "supported_with_exclusive_migration"
    ),
    "current_runtime_newer_store": "fail_closed_without_mutation",
    "pre_t062_runtime_overlap_with_future_schema": (
        "unsupported_require_full_runtime_drain"
    ),
}


_resource_schema_directory_lock = sqlite_store.schema_directory_lock
_resource_readonly_sqlite = sqlite_store.readonly_sqlite


class ResourceSchemaInventoryChanged(RuntimeError):
    pass


class ResourceLeaseMissing(ValueError):
    """No lease exists for a requested resource key."""

    pass


class ResourceLeaseExpired(RuntimeError):
    """The observed lease generation is no longer live and may be reacquired."""

    pass


@contextmanager
def _resource_inventory_readonly_sqlite(
    path: Path, *, allow_wal_copy: bool = True
) -> Iterator[sqlite3.Connection]:
    with sqlite_store.inventory_readonly_sqlite(
        path,
        temporary_prefix="grabowski-resource-schema-inventory-",
        error_type=ResourceSchemaInventoryChanged,
        allow_wal_copy=allow_wal_copy,
    ) as connection:
        yield connection


_resource_sqlite_integrity = sqlite_store.sqlite_integrity
_resource_sqlite_fingerprint = sqlite_store.sqlite_fingerprint
_resource_database_tables = sqlite_store.database_tables


def _resource_table_shape(
    connection: sqlite3.Connection,
    table_name: str,
) -> tuple[tuple[str, str, int, int], ...]:
    return tuple(
        (str(row[1]), str(row[2]).upper(), int(row[3]), int(row[5]))
        for row in connection.execute(f'PRAGMA table_info("{table_name}")')
    )


def _resource_schema_version(connection: sqlite3.Connection) -> str | None:
    tables = _resource_database_tables(connection)
    if not tables:
        return None
    if "metadata" not in tables:
        raise RuntimeError(
            "Resource database schema metadata is missing; restore or inspect the store"
        )
    if _resource_table_shape(connection, "metadata") != RESOURCE_METADATA_SHAPE:
        raise RuntimeError("Resource database metadata table is malformed")
    rows = connection.execute(
        "SELECT value FROM metadata WHERE key='schema_version'"
    ).fetchall()
    if len(rows) != 1:
        raise RuntimeError(
            "Resource database schema_version metadata is missing or ambiguous"
        )
    return str(rows[0][0])


def _resource_lease_contract_version(
    connection: sqlite3.Connection, *, required: bool = True
) -> str | None:
    if _resource_table_shape(connection, "metadata") != RESOURCE_METADATA_SHAPE:
        raise RuntimeError("Resource database metadata table is malformed")
    rows = connection.execute(
        "SELECT value FROM metadata WHERE key=?",
        (RESOURCE_LEASE_CONTRACT_METADATA_KEY,),
    ).fetchall()
    if not rows:
        if required:
            raise RuntimeError(
                "Resource lease contract metadata is missing; open the store with a "
                "compatible Grabowski runtime before retrying"
            )
        return None
    if len(rows) != 1:
        raise RuntimeError("Resource lease contract metadata is ambiguous")
    version = str(rows[0][0])
    if not version or len(version.encode("utf-8")) > 32 or not version.isdecimal():
        raise RuntimeError("Resource lease contract version is malformed")
    return version


def _validate_resource_lease_contract(connection: sqlite3.Connection) -> str:
    version = _resource_lease_contract_version(connection)
    if version not in RESOURCE_LEASE_CONTRACT_SUPPORTED_VERSIONS:
        raise RuntimeError(
            "Unsupported resource lease contract version; use a compatible runtime"
        )
    if _resource_table_shape(connection, "leases") != RESOURCE_LEASE_SHAPE:
        raise RuntimeError("Resource lease projection table is malformed")
    return version


def _begin_resource_lease_projection_read(
    connection: sqlite3.Connection, *, quick_integrity: bool = False
) -> str:
    # The WAL inventory reader may already have pinned a transaction.
    # A second BEGIN aborts the lease projection; retain that exact snapshot.
    if not connection.in_transaction:
        connection.execute("BEGIN")
    if quick_integrity:
        _resource_sqlite_integrity(connection, "Resource database", quick=True)
    return _validate_resource_lease_contract(connection)


def _publish_resource_lease_contract(connection: sqlite3.Connection) -> None:
    observed = _resource_lease_contract_version(connection, required=False)
    if observed is None:
        connection.execute(
            "INSERT INTO metadata(key, value) VALUES(?, ?)",
            (
                RESOURCE_LEASE_CONTRACT_METADATA_KEY,
                RESOURCE_LEASE_CONTRACT_CURRENT_VERSION,
            ),
        )
        return
    if observed != RESOURCE_LEASE_CONTRACT_CURRENT_VERSION:
        raise RuntimeError(
            "Resource lease contract changed while opening; use a compatible runtime"
        )


def _normalize_reconcile_contract_sql(value: str) -> str:
    return " ".join(value.split())


def _resource_reconcile_revision_trigger_sql() -> dict[str, str]:
    bump = (
        "SELECT CASE WHEN (SELECT COUNT(*) FROM metadata "
        f"WHERE key='{RESOURCE_RECONCILE_REVISION_METADATA_KEY}' "
        "AND typeof(value)='text' "
        "AND length(value)=64 "
        "AND value NOT GLOB '*[^0-9a-f]*')=1 "
        "THEN 1 ELSE RAISE(ABORT, 'resource reconcile revision token is invalid') END; "
        "UPDATE metadata SET value=lower(hex(randomblob(32))) "
        f"WHERE key='{RESOURCE_RECONCILE_REVISION_METADATA_KEY}';"
    )
    return {
        "resource_reconcile_leases_insert_v1": (
            "CREATE TRIGGER resource_reconcile_leases_insert_v1 "
            "BEFORE INSERT ON leases "
            "WHEN NEW.owner_id LIKE 'task:%' "
            "OR EXISTS (SELECT 1 FROM leases "
            "WHERE resource_key=NEW.resource_key "
            "AND owner_id LIKE 'task:%') "
            f"BEGIN {bump} END"
        ),
        "resource_reconcile_leases_update_v1": (
            "CREATE TRIGGER resource_reconcile_leases_update_v1 "
            "AFTER UPDATE ON leases "
            "WHEN OLD.owner_id LIKE 'task:%' OR NEW.owner_id LIKE 'task:%' "
            f"BEGIN {bump} END"
        ),
        "resource_reconcile_leases_delete_v1": (
            "CREATE TRIGGER resource_reconcile_leases_delete_v1 "
            "AFTER DELETE ON leases "
            "WHEN OLD.owner_id LIKE 'task:%' "
            f"BEGIN {bump} END"
        ),
        "resource_reconcile_terminalizations_insert_v1": (
            "CREATE TRIGGER resource_reconcile_terminalizations_insert_v1 "
            "AFTER INSERT ON task_terminalizations "
            f"BEGIN {bump} END"
        ),
        "resource_reconcile_terminalizations_update_v1": (
            "CREATE TRIGGER resource_reconcile_terminalizations_update_v1 "
            "AFTER UPDATE ON task_terminalizations "
            f"BEGIN {bump} END"
        ),
        "resource_reconcile_terminalizations_delete_v1": (
            "CREATE TRIGGER resource_reconcile_terminalizations_delete_v1 "
            "AFTER DELETE ON task_terminalizations "
            f"BEGIN {bump} END"
        ),
        "resource_reconcile_adoptions_insert_v1": (
            "CREATE TRIGGER resource_reconcile_adoptions_insert_v1 "
            "AFTER INSERT ON task_authority_adoptions "
            f"BEGIN {bump} END"
        ),
        "resource_reconcile_adoptions_update_v1": (
            "CREATE TRIGGER resource_reconcile_adoptions_update_v1 "
            "AFTER UPDATE ON task_authority_adoptions "
            f"BEGIN {bump} END"
        ),
        "resource_reconcile_adoptions_delete_v1": (
            "CREATE TRIGGER resource_reconcile_adoptions_delete_v1 "
            "AFTER DELETE ON task_authority_adoptions "
            f"BEGIN {bump} END"
        ),
    }


def _resource_reconcile_revision_contract(
    connection: sqlite3.Connection,
    *,
    required: bool = True,
) -> dict[str, Any] | None:
    contract_rows = connection.execute(
        "SELECT value FROM metadata WHERE key=?",
        (RESOURCE_RECONCILE_REVISION_CONTRACT_METADATA_KEY,),
    ).fetchall()
    revision_rows = connection.execute(
        "SELECT value FROM metadata WHERE key=?",
        (RESOURCE_RECONCILE_REVISION_METADATA_KEY,),
    ).fetchall()
    expected_triggers = _resource_reconcile_revision_trigger_sql()
    placeholders = ",".join("?" for _ in expected_triggers)
    trigger_rows = connection.execute(
        "SELECT name, tbl_name, sql FROM sqlite_master "
        f"WHERE type='trigger' AND name IN ({placeholders})",
        tuple(expected_triggers),
    ).fetchall()
    if not contract_rows and not revision_rows and not trigger_rows:
        if required:
            raise RuntimeError(
                "Resource reconcile revision contract is missing; open the store "
                "with a compatible Grabowski writer before retrying"
            )
        return None
    if len(contract_rows) != 1 or len(revision_rows) != 1:
        raise RuntimeError(
            "Resource reconcile revision metadata is incomplete or ambiguous"
        )
    contract_version = str(contract_rows[0][0])
    if contract_version != RESOURCE_RECONCILE_REVISION_CONTRACT_VERSION:
        raise RuntimeError(
            "Unsupported resource reconcile revision contract version; "
            "use a compatible runtime"
        )
    revision_value = revision_rows[0][0]
    if not isinstance(revision_value, str):
        raise RuntimeError("Resource reconcile revision token is malformed")
    revision_text = revision_value
    if (
        len(revision_text) != 64
        or revision_text != revision_text.lower()
        or any(char not in "0123456789abcdef" for char in revision_text)
    ):
        raise RuntimeError("Resource reconcile revision token is malformed")
    observed: dict[str, tuple[str, str]] = {}
    for row in trigger_rows:
        sql = row[2]
        if not isinstance(sql, str):
            raise RuntimeError("Resource reconcile revision trigger SQL is missing")
        observed[str(row[0])] = (
            str(row[1]),
            _normalize_reconcile_contract_sql(sql),
        )
    expected_tables = {
        "resource_reconcile_leases_insert_v1": "leases",
        "resource_reconcile_leases_update_v1": "leases",
        "resource_reconcile_leases_delete_v1": "leases",
        "resource_reconcile_terminalizations_insert_v1": "task_terminalizations",
        "resource_reconcile_terminalizations_update_v1": "task_terminalizations",
        "resource_reconcile_terminalizations_delete_v1": "task_terminalizations",
        "resource_reconcile_adoptions_insert_v1": "task_authority_adoptions",
        "resource_reconcile_adoptions_update_v1": "task_authority_adoptions",
        "resource_reconcile_adoptions_delete_v1": "task_authority_adoptions",
    }
    expected = {
        name: (
            expected_tables[name],
            _normalize_reconcile_contract_sql(sql),
        )
        for name, sql in expected_triggers.items()
    }
    if observed != expected:
        raise RuntimeError(
            "Resource reconcile revision triggers are incomplete or drifted"
        )
    return {
        "contract_version": contract_version,
        "revision": revision_text,
    }


def _publish_resource_reconcile_revision_contract(
    connection: sqlite3.Connection,
) -> dict[str, Any]:
    existing = _resource_reconcile_revision_contract(connection, required=False)
    if existing is not None:
        return existing
    connection.execute(
        "INSERT INTO metadata(key, value) VALUES(?, ?)",
        (
            RESOURCE_RECONCILE_REVISION_CONTRACT_METADATA_KEY,
            RESOURCE_RECONCILE_REVISION_CONTRACT_VERSION,
        ),
    )
    connection.execute(
        "INSERT INTO metadata(key, value) VALUES(?, lower(hex(randomblob(32))))",
        (RESOURCE_RECONCILE_REVISION_METADATA_KEY,),
    )
    for sql in _resource_reconcile_revision_trigger_sql().values():
        connection.execute(sql)
    published = _resource_reconcile_revision_contract(connection)
    assert published is not None
    return published


def _reconcile_revision_snapshot() -> dict[str, Any] | None:
    if not _resource_store_file_ready():
        return {
            "present": False,
            "schema_version": None,
            "contract_version": None,
            "revision": None,
        }
    with _resource_readonly_sqlite(RESOURCE_DB) as connection:
        version = _resource_schema_version(connection)
        if version != RESOURCE_CURRENT_SCHEMA_VERSION:
            return None
        _validate_resource_schema_current(
            connection,
            require_lease_contract=False,
        )
        contract = _resource_reconcile_revision_contract(
            connection,
            required=False,
        )
        if contract is None:
            return None
        return {
            "present": True,
            "schema_version": version,
            **contract,
        }

def _validate_resource_schema_legacy(connection: sqlite3.Connection) -> None:
    if _resource_database_tables(connection) != {"metadata", "leases"}:
        raise RuntimeError("Resource database schema 1 is incomplete or unsupported")
    if _resource_table_shape(connection, "metadata") != RESOURCE_METADATA_SHAPE:
        raise RuntimeError("Resource database schema 1 metadata is malformed")
    if _resource_table_shape(connection, "leases") != RESOURCE_LEASE_SHAPE:
        raise RuntimeError("Resource database schema 1 leases are malformed")


def _validate_additive_schema_v2(connection: sqlite3.Connection) -> None:
    for table_name, expected_columns in RESOURCE_SCHEMA_V2_ADDITIVE_TABLES.items():
        if _resource_table_shape(connection, table_name) != expected_columns:
            raise RuntimeError("Unsupported resource database schema")


def _resource_indexes(
    connection: sqlite3.Connection,
    table_name: str,
) -> set[str]:
    return {
        str(row[1])
        for row in connection.execute(f'PRAGMA index_list("{table_name}")')
    }


def _resource_index_columns(
    connection: sqlite3.Connection,
    index_name: str,
) -> tuple[str, ...]:
    return tuple(
        str(row[2])
        for row in connection.execute(f'PRAGMA index_info("{index_name}")')
    )


def _validate_resource_schema_v2(connection: sqlite3.Connection) -> None:
    if _resource_database_tables(connection) != RESOURCE_SCHEMA_V2_TABLES:
        raise RuntimeError("Unsupported resource database schema")
    if _resource_table_shape(connection, "metadata") != RESOURCE_METADATA_SHAPE:
        raise RuntimeError("Unsupported resource database schema")
    if _resource_table_shape(connection, "leases") != RESOURCE_LEASE_SHAPE:
        raise RuntimeError("Unsupported resource database schema")
    _validate_additive_schema_v2(connection)


def _validate_resource_schema_current(
    connection: sqlite3.Connection, *, require_lease_contract: bool = True
) -> None:
    if _resource_database_tables(connection) != RESOURCE_SCHEMA_V3_TABLES:
        raise RuntimeError("Unsupported resource database schema")
    _validate_resource_schema_v2(connection)
    missing = {
        index_name
        for index_name, (table_name, columns) in (
            RESOURCE_SCHEMA_V3_REQUIRED_INDEXES.items()
        )
        if index_name not in _resource_indexes(connection, table_name)
        or _resource_index_columns(connection, index_name) != columns
    }
    if missing:
        raise RuntimeError(
            "Resource database schema 3 indexes are incomplete: "
            + ", ".join(sorted(missing))
        )
    if require_lease_contract:
        _validate_resource_lease_contract(connection)


def _resource_schema_inventory() -> dict[str, Any]:
    result: dict[str, Any] = {
        "schema_version": 1,
        "store": "resources",
        "database": str(RESOURCE_DB),
        "observed_version": None,
        "current_version": RESOURCE_CURRENT_SCHEMA_VERSION,
        "supported_versions": list(RESOURCE_SUPPORTED_SCHEMA_VERSIONS),
        "lease_contract_observed_version": None,
        "lease_contract_current_version": RESOURCE_LEASE_CONTRACT_CURRENT_VERSION,
        "lease_contract_supported_versions": list(
            RESOURCE_LEASE_CONTRACT_SUPPORTED_VERSIONS
        ),
        "lease_contract_status": "uninitialized",
        "reconcile_revision_contract_observed_version": None,
        "reconcile_revision_contract_current_version": (
            RESOURCE_RECONCILE_REVISION_CONTRACT_VERSION
        ),
        "reconcile_revision_contract_status": "uninitialized",
        "status": "uninitialized",
        "migration_required": False,
        "migration_path": [],
        "write_compatible": False,
        "mutation_performed": False,
        "required_action": "initialize_on_first_write",
        "recovery_instruction": None,
        "rolling_upgrade": dict(RESOURCE_SCHEMA_ROLLING_UPGRADE),
    }
    if not RESOURCE_DB.exists():
        return result
    if RESOURCE_DB.is_symlink() or not RESOURCE_DB.is_file():
        result.update(
            status="blocked",
            required_action="inspect_store_path",
            recovery_instruction=RESOURCE_SCHEMA_RECOVERY_INSTRUCTION,
            error="Resource database must be a regular non-symlink file",
        )
        return result
    if RESOURCE_DB.stat().st_size == 0:
        return result
    try:
        with _resource_inventory_readonly_sqlite(RESOURCE_DB) as connection:
            _resource_sqlite_integrity(connection, "Resource database", quick=True)
            observed = _resource_schema_version(connection)
            result["observed_version"] = observed
            lease_contract = _resource_lease_contract_version(
                connection, required=False
            )
            result["lease_contract_observed_version"] = lease_contract
            if (
                lease_contract is not None
                and lease_contract not in RESOURCE_LEASE_CONTRACT_SUPPORTED_VERSIONS
            ):
                future_contract = (
                    lease_contract.isdecimal()
                    and int(lease_contract)
                    > int(RESOURCE_LEASE_CONTRACT_CURRENT_VERSION)
                )
                result.update(
                    status=(
                        "unsupported_future_lease_contract"
                        if future_contract
                        else "unsupported_lease_contract"
                    ),
                    lease_contract_status="unsupported",
                    required_action="upgrade_runtime_or_restore_verified_backup",
                    recovery_instruction=RESOURCE_SCHEMA_RECOVERY_INSTRUCTION,
                )
                return result
            if observed not in RESOURCE_SUPPORTED_SCHEMA_VERSIONS:
                future = (
                    observed is not None
                    and observed.isdecimal()
                    and int(observed) > int(RESOURCE_CURRENT_SCHEMA_VERSION)
                )
                result.update(
                    status="unsupported_future" if future else "unsupported_schema",
                    required_action="upgrade_runtime_or_restore_verified_backup",
                    recovery_instruction=RESOURCE_SCHEMA_RECOVERY_INSTRUCTION,
                )
                return result
            if observed == RESOURCE_CURRENT_SCHEMA_VERSION:
                _validate_resource_schema_current(
                    connection, require_lease_contract=False
                )
                try:
                    reconcile_contract = _resource_reconcile_revision_contract(
                        connection,
                        required=False,
                    )
                except RuntimeError as exc:
                    result.update(
                        status="blocked",
                        reconcile_revision_contract_status="blocked",
                        required_action="restore_or_inspect_store",
                        recovery_instruction=RESOURCE_SCHEMA_RECOVERY_INSTRUCTION,
                        error=f"{type(exc).__name__}: {exc}",
                    )
                    return result
                if reconcile_contract is None:
                    result["reconcile_revision_contract_status"] = "missing"
                else:
                    result["reconcile_revision_contract_observed_version"] = (
                        reconcile_contract["contract_version"]
                    )
                    result["reconcile_revision_contract_status"] = "current"
            elif observed == "2":
                _validate_resource_schema_v2(connection)
            else:
                _validate_resource_schema_legacy(connection)
    except ResourceSchemaInventoryChanged as exc:
        result.update(
            status="blocked",
            required_action="retry_schema_inventory",
            recovery_instruction=(
                "Retry after the concurrent writer completes; do not mutate the store "
                "from this inventory result."
            ),
            error=f"{type(exc).__name__}: {exc}",
        )
        return result
    except (OSError, RuntimeError, sqlite3.DatabaseError) as exc:
        result.update(
            status="blocked",
            required_action="restore_or_inspect_store",
            recovery_instruction=RESOURCE_SCHEMA_RECOVERY_INSTRUCTION,
            error=f"{type(exc).__name__}: {exc}",
        )
        return result
    if observed == RESOURCE_CURRENT_SCHEMA_VERSION:
        if lease_contract is None:
            result.update(
                status="lease_contract_metadata_required",
                lease_contract_status="missing",
                migration_required=True,
                required_action="open_with_current_runtime_to_publish_lease_contract",
                migration_path=[
                    {
                        "from": RESOURCE_CURRENT_SCHEMA_VERSION,
                        "to": RESOURCE_CURRENT_SCHEMA_VERSION,
                        "lease_contract_from": None,
                        "lease_contract_to": RESOURCE_LEASE_CONTRACT_CURRENT_VERSION,
                        "lock": "exclusive_store_directory",
                        "transaction": "immediate",
                        "verified_backup_required": True,
                    }
                ],
            )
            return result
        if reconcile_contract is None:
            result.update(
                status="reconcile_revision_contract_required",
                lease_contract_status="current",
                migration_required=True,
                required_action=(
                    "open_with_current_runtime_to_publish_reconcile_revision_contract"
                ),
                migration_path=[
                    {
                        "from": RESOURCE_CURRENT_SCHEMA_VERSION,
                        "to": RESOURCE_CURRENT_SCHEMA_VERSION,
                        "reconcile_revision_contract_from": None,
                        "reconcile_revision_contract_to": (
                            RESOURCE_RECONCILE_REVISION_CONTRACT_VERSION
                        ),
                        "lock": "exclusive_store_directory",
                        "transaction": "immediate",
                        "verified_backup_required": True,
                    }
                ],
            )
            return result
        result.update(
            status="current",
            lease_contract_status="current",
            write_compatible=True,
            required_action="none",
        )
        return result
    path = RESOURCE_SCHEMA_MIGRATION_PATHS[observed]
    result.update(
        status="migration_required",
        lease_contract_status=("missing" if lease_contract is None else "current"),
        migration_required=True,
        migration_path=[
            {
                "from": path[0],
                "to": path[1],
                "lock": "exclusive_store_directory",
                "transaction": "immediate",
                "verified_backup_required": True,
            }
        ],
        required_action="open_with_current_runtime_to_migrate",
    )
    return result


def _validate_resource_backup(
    path: Path,
    version: str,
    fingerprint: str,
) -> None:
    if path.is_symlink():
        raise RuntimeError(f"Resource migration backup may not be a symlink: {path}")
    try:
        status = path.stat()
    except FileNotFoundError as exc:
        raise RuntimeError(f"Resource migration backup disappeared: {path}") from exc
    if not stat.S_ISREG(status.st_mode):
        raise RuntimeError(f"Resource migration backup is not a regular file: {path}")
    if stat.S_IMODE(status.st_mode) not in {0o400, 0o600}:
        raise RuntimeError(f"Resource migration backup permissions are unsafe: {path}")
    with _resource_readonly_sqlite(path) as backup:
        _resource_sqlite_integrity(backup, "Resource migration backup")
        if _resource_schema_version(backup) != version:
            raise RuntimeError("Resource migration backup schema version does not match")
        if version == "1":
            _validate_resource_schema_legacy(backup)
        elif version == "2":
            _validate_resource_schema_v2(backup)
        elif version == "3":
            _validate_resource_schema_current(
                backup, require_lease_contract=False
            )
        else:
            raise RuntimeError("Resource migration backup schema version is unsupported")
        if _resource_sqlite_fingerprint(backup) != fingerprint:
            raise RuntimeError("Resource migration backup fingerprint does not match")


def _verified_resource_migration_backup(
    version: str,
    fingerprint: str,
) -> Path:
    with _resource_readonly_sqlite(RESOURCE_DB) as source:
        source.execute("BEGIN")
        _resource_sqlite_integrity(source, "Resource database")
        if _resource_sqlite_fingerprint(source) != fingerprint:
            raise RuntimeError(
                "Resource database changed identity before backup; retry migration"
            )
        backup_path = RESOURCE_DB.parent / (
            f"{RESOURCE_DB.name}.schema-{version}-{fingerprint}.backup"
        )
        if backup_path.exists() or backup_path.is_symlink():
            _validate_resource_backup(backup_path, version, fingerprint)
            return backup_path
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{RESOURCE_DB.name}.schema-{version}-",
            suffix=".backup.tmp",
            dir=RESOURCE_DB.parent,
        )
        os.close(descriptor)
        temporary = Path(temporary_name)
        try:
            target = sqlite3.connect(temporary)
            try:
                source.backup(target)
                target.commit()
            finally:
                target.close()
            os.chmod(temporary, 0o400)
            with temporary.open("rb") as handle:
                os.fsync(handle.fileno())
            _validate_resource_backup(temporary, version, fingerprint)
            try:
                os.link(temporary, backup_path)
            except FileExistsError:
                pass
            else:
                temporary.unlink()
            _validate_resource_backup(backup_path, version, fingerprint)
            directory = os.open(RESOURCE_DB.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
            return backup_path
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass


def _resource_store_file_ready() -> bool:
    try:
        observed = RESOURCE_DB.lstat()
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(observed.st_mode) or not stat.S_ISREG(observed.st_mode):
        raise PermissionError(f"Resource database must be a regular file: {RESOURCE_DB}")
    return observed.st_size > 0


def _preflight_resource_store() -> str | None:
    if not _resource_store_file_ready():
        return None
    with _resource_readonly_sqlite(RESOURCE_DB) as connection:
        _resource_sqlite_integrity(connection, "Resource database", quick=True)
        version = _resource_schema_version(connection)
        if version not in {"1", "2", "3"}:
            raise RuntimeError(
                "Unsupported resource database schema; use a compatible runtime"
            )
        if version == "1":
            _validate_resource_schema_legacy(connection)
        elif version == "2":
            _validate_resource_schema_v2(connection)
        else:
            _validate_resource_schema_current(
                connection, require_lease_contract=False
            )
        lease_contract = _resource_lease_contract_version(
            connection, required=False
        )
        if (
            lease_contract is not None
            and lease_contract not in RESOURCE_LEASE_CONTRACT_SUPPORTED_VERSIONS
        ):
            raise RuntimeError(
                "Unsupported resource lease contract version; use a compatible runtime"
            )
        if version == RESOURCE_CURRENT_SCHEMA_VERSION and lease_contract is None:
            return f"{version}:lease-contract-missing"
        if (
            version == RESOURCE_CURRENT_SCHEMA_VERSION
            and _resource_reconcile_revision_contract(
                connection,
                required=False,
            )
            is None
        ):
            return f"{version}:reconcile-revision-contract-missing"
        return version


def _create_resource_additive_tables(connection: sqlite3.Connection) -> None:
    connection.execute(
        """
        CREATE TABLE task_terminalizations (
            task_id TEXT PRIMARY KEY,
            attempt INTEGER NOT NULL,
            lease_owner_id TEXT NOT NULL,
            terminal_state TEXT NOT NULL,
            phase TEXT NOT NULL,
            task_projection_json TEXT NOT NULL,
            task_projection_sha256 TEXT NOT NULL,
            requested_resource_keys_json TEXT NOT NULL,
            requested_resource_keys_sha256 TEXT NOT NULL,
            prior_leases_json TEXT NOT NULL,
            prior_leases_sha256 TEXT NOT NULL,
            revoked_resource_keys_json TEXT NOT NULL,
            missing_resource_keys_json TEXT NOT NULL,
            observation_sha256 TEXT NOT NULL,
            prepared_at_unix INTEGER NOT NULL,
            leases_revoked_at_unix INTEGER NOT NULL,
            projected_at_unix INTEGER,
            lifecycle_receipt_sha256 TEXT,
            recovery_status TEXT NOT NULL,
            transition_sha256 TEXT NOT NULL
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE task_authority_adoptions (
            task_id TEXT PRIMARY KEY,
            guard_owner_id TEXT NOT NULL,
            lease_owner_id TEXT NOT NULL,
            acquired_at_unix INTEGER NOT NULL,
            expires_at_unix INTEGER NOT NULL,
            binding_sha256 TEXT NOT NULL
        )
        """
    )
    connection.execute(
        "CREATE INDEX task_authority_adoptions_expiry_idx "
        "ON task_authority_adoptions(expires_at_unix)"
    )
    connection.execute(
        "CREATE INDEX task_terminalizations_pending_idx "
        "ON task_terminalizations(phase, prepared_at_unix, task_id)"
    )


def _create_resource_schema_v3(connection: sqlite3.Connection) -> None:
    connection.execute(
        "CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
    )
    connection.execute(
        """
        CREATE TABLE leases (
            resource_key TEXT PRIMARY KEY,
            owner_id TEXT NOT NULL,
            purpose TEXT NOT NULL,
            acquired_at_unix INTEGER NOT NULL,
            updated_at_unix INTEGER NOT NULL,
            expires_at_unix INTEGER NOT NULL,
            metadata_sha256 TEXT NOT NULL,
            metadata_json TEXT NOT NULL,
            reclaimed_from_owner TEXT
        )
        """
    )
    _create_resource_additive_tables(connection)
    connection.execute(
        "INSERT INTO metadata(key, value) VALUES('schema_version', '3')"
    )
    _publish_resource_lease_contract(connection)


def _migrate_resource_schema_v1(connection: sqlite3.Connection) -> None:
    _create_resource_additive_tables(connection)
    connection.execute(
        "UPDATE metadata SET value='3' WHERE key='schema_version'"
    )
    _publish_resource_lease_contract(connection)


def _migrate_resource_schema_v2(connection: sqlite3.Connection) -> None:
    connection.execute(
        "CREATE INDEX IF NOT EXISTS task_authority_adoptions_expiry_idx "
        "ON task_authority_adoptions(expires_at_unix)"
    )
    connection.execute(
        "CREATE INDEX task_terminalizations_pending_idx "
        "ON task_terminalizations(phase, prepared_at_unix, task_id)"
    )
    connection.execute(
        "UPDATE metadata SET value='3' WHERE key='schema_version'"
    )
    _publish_resource_lease_contract(connection)


def _connect_existing_resource_database() -> sqlite3.Connection:
    if RESOURCE_DB.is_symlink():
        raise PermissionError(f"Resource database may not be a symlink: {RESOURCE_DB}")
    connection = sqlite3.connect(
        RESOURCE_DB.absolute().as_uri() + "?mode=rw",
        uri=True,
        timeout=10,
        isolation_level=None,
    )
    if RESOURCE_DB.is_symlink():
        connection.close()
        raise PermissionError(f"Resource database may not be a symlink: {RESOURCE_DB}")
    return connection


def _personal_bureau_review_key(repo: str, expected: dict[str, Any], root: Path) -> str:
    """Resolve the actual lease's resource in the canonical Bureau registry.

    A personal GitHub namespace is not itself a grant. The existing run
    still needs exactly the same repository lease and transactional checks.
    """
    from grabowski_bureau_pickup import _canonical_registry_binding, _assert_registry_binding, _registry_json
    from grabowski_bureau_intake import _git_identity_lines

    key = expected.get("resource_key")
    if not isinstance(key, str) or not key.startswith("repo:"):
        raise ValueError("invalid personal repository lease")
    local = Path(key.removeprefix("repo:"))
    alias = local.name
    if (str(local) != key.removeprefix("repo:") or local.parent != root
            or not re.fullmatch(r"[a-z0-9][a-z0-9_.-]*", alias)
            or local.resolve(strict=True) != local or not local.is_dir()):
        raise ValueError("invalid personal repository path")
    binding = _canonical_registry_binding()
    resource = _registry_json(
        Path(binding["identity"]["registry_root"]) / "registry" / "resources" / (alias + ".json"),
        label="personal-review-resource",
    )
    if (resource.get("id") != "repo." + alias or resource.get("type") != "git-repository"
            or resource.get("path") != str(local) or resource.get("grabowski_key") != key
            or resource.get("github_slug") != repo):
        raise ValueError("personal repository registration differs from lease")
    origins = {prefix + repo + suffix for prefix in ("git@github.com:", "https://github.com/")
               for suffix in ("", ".git")}
    observed = _git_identity_lines(local, "remote", "get-url", "--all", "origin")
    if (observed is None or len(observed) != 1 or observed[0] not in origins
            or _git_identity_lines(local, "rev-parse", "--show-toplevel") != [str(local)]):
        raise ValueError("personal repository origin differs from registration")
    _assert_registry_binding(binding)
    return key


def _bureau_assignment_snapshot(
    expected: dict[str, Any], *, repo: str, workspace: Path, runtime_seconds: int,
) -> dict[str, Any]:
    owner = expected.get("owner_id")
    match = BUREAU_RUN_OWNER_RE.fullmatch(owner) if isinstance(owner, str) else None
    root = Path.home() / "repos"
    if (not match or workspace != root / ".bureau-worktrees" / match[1]
            or workspace.resolve(strict=True) != workspace
            or not isinstance(repo, str)
            or not re.fullmatch(r"(?:heimgewebe|alexdermohr)/[A-Za-z0-9][A-Za-z0-9_.-]*", repo)
            or type(runtime_seconds) is not int or runtime_seconds <= 0):
        raise ValueError("invalid Bureau review assignment")
    key = (_personal_bureau_review_key(repo, expected, root) if repo.startswith("alexdermohr/")
           else "repo:" + str(root / repo.split("/")[1]))
    snapshot, = _normalize_mutation_lease_snapshots(
        [expected], expected_owner_id=owner, resource_keys=[key],
    )
    return snapshot


class BureauLeaseChanged(PermissionError):
    """The assignment failed its transactional admission check."""


def _check_bureau_generation(
    connection: sqlite3.Connection, snapshot: dict[str, Any], runtime_seconds: int,
) -> None:
    row = connection.execute(
        "SELECT * FROM leases WHERE resource_key=?", (snapshot["resource_key"],),
    ).fetchone()
    if (row is None or _release_lease_snapshot(row) != snapshot
            or snapshot["expires_at_unix"] <= _now() + runtime_seconds):
        raise BureauLeaseChanged("Bureau assignment lease changed or too short")
    owner = snapshot["owner_id"]
    _require_unretired_bureau_owner(connection, owner)
    _require_no_bureau_executor(connection, owner)
    # A clean return commits Bureau cancellation while holding this same
    # resource writer. Its terminal release can be interrupted. A surviving
    # resource row must never authorize publication on its own. Only read
    # the canonical WAL here, without invoking an adapter or another writer.
    rid = owner.removeprefix("bureau-run:")
    home = Path.home()
    path = home / ".local/state/bureau/bureau.sqlite3"
    if not path.is_file() or path.resolve(strict=True) != path:
        raise PermissionError("Bureau assignment store unavailable")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=0)) as state:
        assigned = state.execute(
            "SELECT 1 FROM runs WHERE run_id=? AND workspace_path=? AND state='assigned' "
            "AND error IS NULL AND external_system IS NULL AND external_id IS NULL "
            "AND external_state IS NULL AND EXISTS "
            "(SELECT 1 FROM reservations WHERE run_id=runs.run_id)",
            (rid, str(home / "repos" / ".bureau-worktrees" / rid)),
        ).fetchone()
    if assigned is None:
        raise BureauLeaseChanged("Bureau assignment is not active")



@contextmanager
def hold_bureau_review_lease(
    expected: dict[str, Any], *, repo: str, workspace: Path, runtime_seconds: int,
) -> Iterator[None]:
    """Serialize first-order publication, not subsequent process launch.

    Publication consumes the first attempt. Revocation after publication
    cannot revoke that admission. Reconcile the original job, never resend.
    """
    snapshot = _bureau_assignment_snapshot(
        expected, repo=repo, workspace=workspace, runtime_seconds=runtime_seconds,
    )
    with closing(_open_current_resource_database()) as connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            _check_bureau_generation(connection, snapshot, runtime_seconds)
            yield
        finally:
            connection.rollback()


def _open_current_resource_database() -> sqlite3.Connection:
    connection = _connect_existing_resource_database()
    connection.row_factory = sqlite3.Row
    try:
        if _resource_schema_version(connection) != "3":
            raise RuntimeError(
                "Resource database schema changed while opening; retry with a compatible runtime"
            )
        _validate_resource_schema_current(connection)
        _resource_reconcile_revision_contract(connection)
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=FULL")
        connection.execute("PRAGMA foreign_keys=ON")
        if stat.S_IMODE(RESOURCE_DB.stat().st_mode) != 0o600:
            os.chmod(RESOURCE_DB, 0o600)
        return connection
    except Exception:
        connection.close()
        raise


def _database() -> sqlite3.Connection:
    parent = RESOURCE_DB.parent
    if parent.is_symlink():
        raise PermissionError(f"Resource state directory may not be a symlink: {parent}")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if RESOURCE_DB.is_symlink():
        raise PermissionError(f"Resource database may not be a symlink: {RESOURCE_DB}")

    observed = _preflight_resource_store()
    if observed == "3":
        return _open_current_resource_database()

    with _resource_schema_directory_lock(parent):
        observed = _preflight_resource_store()
        if observed == "3":
            return _open_current_resource_database()
        connection = (
            sqlite3.connect(RESOURCE_DB, timeout=10, isolation_level=None)
            if observed is None
            else _connect_existing_resource_database()
        )
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("BEGIN IMMEDIATE")
            version = _resource_schema_version(connection)
            if version not in {None, "1", "2", "3"}:
                raise RuntimeError(
                    "Unsupported resource database schema; use a compatible runtime"
                )
            if version is None:
                if _resource_database_tables(connection):
                    raise RuntimeError(
                        "Resource database schema metadata is missing from an existing database"
                    )
                _create_resource_schema_v3(connection)
            elif version == "1":
                _validate_resource_schema_legacy(connection)
                _resource_sqlite_integrity(connection, "Resource database")
                fingerprint = _resource_sqlite_fingerprint(connection)
                _verified_resource_migration_backup(version, fingerprint)
                _migrate_resource_schema_v1(connection)
            elif version == "2":
                _validate_resource_schema_v2(connection)
                _resource_sqlite_integrity(connection, "Resource database")
                fingerprint = _resource_sqlite_fingerprint(connection)
                _verified_resource_migration_backup(version, fingerprint)
                _migrate_resource_schema_v2(connection)
            else:
                _validate_resource_schema_current(
                    connection, require_lease_contract=False
                )
                lease_contract = _resource_lease_contract_version(
                    connection, required=False
                )
                reconcile_contract = _resource_reconcile_revision_contract(
                    connection, required=False
                )
                if lease_contract is None or reconcile_contract is None:
                    _resource_sqlite_integrity(connection, "Resource database")
                    fingerprint = _resource_sqlite_fingerprint(connection)
                    _verified_resource_migration_backup(version, fingerprint)
                if lease_contract is None:
                    _publish_resource_lease_contract(connection)
                else:
                    _validate_resource_lease_contract(connection)
            _publish_resource_reconcile_revision_contract(connection)
            if _resource_schema_version(connection) != "3":
                raise RuntimeError("Resource database migration did not reach schema 3")
            _validate_resource_schema_current(connection)
            _resource_reconcile_revision_contract(connection)
            _resource_sqlite_integrity(connection, "Migrated resource database")
            connection.commit()
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA foreign_keys=ON")
            if stat.S_IMODE(RESOURCE_DB.stat().st_mode) != 0o600:
                os.chmod(RESOURCE_DB, 0o600)
            return connection
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            connection.close()
            raise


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


def _ttl(value: int) -> int:
    if not isinstance(value, int) or not MIN_TTL_SECONDS <= value <= MAX_TTL_SECONDS:
        raise ValueError(
            f"ttl_seconds must be between {MIN_TTL_SECONDS} and {MAX_TTL_SECONDS}"
        )
    return value


def _normalize_operation_resource_value(value: str) -> str:
    if len(value.encode("utf-8")) > MAX_OPERATION_RESOURCE_VALUE_BYTES:
        raise ValueError("operation resource is too large")
    segments = value.split(":")
    if len(segments) < 2:
        raise ValueError(
            "operation resource must bind an operation and scoped identity"
        )
    if any(
        OPERATION_SEGMENT_RE.fullmatch(segment) is None
        for segment in segments
    ):
        raise ValueError(
            "operation resource contains unsupported or empty segments"
        )
    return ":".join(segments)


def normalize_resource_key(raw: str) -> str:
    if not isinstance(raw, str) or ":" not in raw or "\x00" in raw:
        raise ValueError("resource key must use kind:value syntax")
    if len(raw.encode("utf-8")) > 8192:
        raise ValueError("resource key is too large")
    kind, value = raw.split(":", 1)
    kind = kind.strip().lower()
    if kind not in RESOURCE_KINDS:
        raise ValueError(f"resource kind must be one of {sorted(RESOURCE_KINDS)}")
    value = value.strip()
    if not value:
        raise ValueError("resource value may not be empty")
    if kind in {"path", "repo", "browser-profile"}:
        candidate = Path(value).expanduser()
        if not candidate.is_absolute():
            raise ValueError(f"{kind} resource must be an absolute path")
        value = os.path.normpath(str(candidate))
    elif kind == "port":
        try:
            port = int(value, 10)
        except ValueError as exc:
            raise ValueError("port resource must contain a decimal port") from exc
        if not 1 <= port <= 65535:
            raise ValueError("port resource must be between 1 and 65535")
        value = str(port)
    elif kind == "display":
        try:
            display = int(value.lstrip(":"), 10)
        except ValueError as exc:
            raise ValueError("display resource must contain a display number") from exc
        if not 1 <= display <= 4095:
            raise ValueError("display resource must be between 1 and 4095")
        value = str(display)
    elif kind == "component":
        if COMPONENT_RE.fullmatch(value) is None:
            raise ValueError("component resource contains unsupported characters")
    elif kind == "operation":
        value = _normalize_operation_resource_value(value)
    elif SERVICE_RE.fullmatch(value) is None:
        raise ValueError(f"{kind} resource contains unsupported characters")
    return f"{kind}:{value}"


def normalize_resource_keys(values: Iterable[str]) -> list[str]:
    if isinstance(values, (str, bytes)):
        raise ValueError("resource_keys must be a list")
    normalized = sorted({normalize_resource_key(value) for value in values})
    if not normalized:
        raise ValueError("at least one resource key is required")
    if len(normalized) > MAX_ATOMIC_RESOURCE_KEYS:
        raise ValueError(
            f"at most {MAX_ATOMIC_RESOURCE_KEYS} resource keys may be acquired atomically"
        )
    return normalized


def _public(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    record = dict(row)
    return {
        "resource_key": record["resource_key"],
        "owner_id": record["owner_id"],
        "purpose": record["purpose"],
        "acquired_at_unix": record["acquired_at_unix"],
        "updated_at_unix": record["updated_at_unix"],
        "expires_at_unix": record["expires_at_unix"],
        "metadata_sha256": record["metadata_sha256"],
        "reclaimed_from_owner": record.get("reclaimed_from_owner"),
    }


def _path_connector() -> str | None:
    # Same enrolled capability as connector policy. A caller-supplied owner
    # string (or a local call with no transport context) is not proof.
    context = getattr(base.mcp, "get_context", None)
    return base._transport_connector_identity(context()) if context else None


def _bound_connector(row: sqlite3.Row) -> str | None:
    metadata = _row_metadata(row)
    connector = metadata.get("path_connector_id")
    if _metadata(metadata)[1] != row["metadata_sha256"] or (
        connector is not None and (not isinstance(connector, str) or not connector)
    ):
        raise RuntimeError("Resource lease metadata integrity mismatch")
    return connector


def _check_bound_path(row: sqlite3.Row) -> None:
    if row["resource_key"].startswith("path:") and row["expires_at_unix"] > _now():
        connector = _bound_connector(row)
        if connector is not None and connector != _path_connector():
            raise ResourceConflict(row["resource_key"], row["owner_id"], row["expires_at_unix"])


@contextmanager
def file_mutation(target: Path) -> Iterator[None]:
    """Serialize authorization through publication with native lease turnover."""
    key = f"path:{target}"
    connector = _path_connector()
    with closing(_database()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        now = _now()
        _check_work_lane_path_scope_conflicts(
            db, keys=[key], owner="", metadata={}, now=now,
        )
        row = db.execute(
            "SELECT * FROM leases WHERE resource_key=? AND expires_at_unix>?",
            (key, now),
        ).fetchone()
        if row is not None and (connector is None or _bound_connector(row) != connector):
            raise ResourceConflict(key, row["owner_id"], row["expires_at_unix"])
        yield


def peer_command_prefix() -> list[str]:
    """Pin existing peer files read-only at launch, without interpreting shell text.

    This is a launch snapshot for direct connector reservations. It does not
    revoke running processes or turn arbitrary commands into leased tasks.
    """
    connector = _path_connector()
    if not RESOURCE_DB.exists():
        return []
    mounts = []
    with closing(_database()) as db:
        for row in db.execute(
            "SELECT * FROM leases WHERE resource_key>=? AND resource_key<? "
            "AND expires_at_unix>? ORDER BY resource_key", ("path:", "path;", _now()),
        ):
            peer = _bound_connector(row)
            if peer is None or peer == connector:
                continue
            path = Path(row["resource_key"].removeprefix("path:"))
            if path.is_file() and not path.is_symlink():
                mounts.extend(["--ro-bind", str(path), str(path)])
    if not mounts:
        return []
    from grabowski_agent_sandbox import require_bwrap

    # The root bind is nodev. Git opens /dev/null even for rev-parse.
    # Preserve the peer overlays and expose only this single null device.
    return [
        str(require_bwrap()), "--die-with-parent", "--bind", "/", "/",
        "--dev-bind", "/dev/null", "/dev/null", *mounts, "--",
    ]


def _row_metadata(row: sqlite3.Row) -> dict[str, Any]:
    try:
        value = json.loads(row["metadata_json"])
    except (json.JSONDecodeError, TypeError) as exc:
        raise RuntimeError("resource lease metadata is invalid") from exc
    if not isinstance(value, dict):
        raise RuntimeError("resource lease metadata must be an object")
    return value


def _lease_identity_metadata(
    metadata: dict[str, Any], *, preserve_task_attempt: bool
) -> dict[str, Any]:
    ignored = {"work_admission", SERVER_LEASE_GENERATION_NONCE_KEY}
    if preserve_task_attempt:
        ignored.update({"attempt", "recovered_after_expiry"})
    return {key: value for key, value in metadata.items() if key not in ignored}


def _branch_mutation_attempt_binding(
    *, operation_id: str, attempt_id: str, expected_preimage_sha256: str
) -> dict[str, Any]:
    for label, value in (("operation_id", operation_id), ("attempt_id", attempt_id)):
        if (
            not isinstance(value, str)
            or BRANCH_MUTATION_ATTEMPT_ID_RE.fullmatch(value) is None
        ):
            raise ValueError(
                f"{label} must match [A-Za-z0-9][A-Za-z0-9._:@/-]{{0,127}}"
            )
    if (
        not isinstance(expected_preimage_sha256, str)
        or SHA256_RE.fullmatch(expected_preimage_sha256) is None
    ):
        raise ValueError("expected_preimage_sha256 must be a lowercase SHA-256")
    material: dict[str, Any] = {
        "schema_version": BRANCH_MUTATION_ATTEMPT_SCHEMA_VERSION,
        "operation_id": operation_id,
        "attempt_id": attempt_id,
        "expected_preimage_sha256": expected_preimage_sha256,
    }
    material["binding_sha256"] = hashlib.sha256(
        _canonical_json(material).encode("utf-8")
    ).hexdigest()
    return material


def _expired_same_owner_reentry_snapshot(row: sqlite3.Row) -> dict[str, Any]:
    """Capture only persisted lease identity relevant to safe reacquisition."""
    return {
        "resource_key": row["resource_key"],
        "owner_id": row["owner_id"],
        "purpose": row["purpose"],
        "expires_at_unix": int(row["expires_at_unix"]),
        "metadata_sha256": row["metadata_sha256"],
    }


def _expired_same_owner_repository_reentry(
    resource_key: str,
    *,
    owner_id: str,
    purpose: str,
    metadata: dict[str, Any],
    now: int,
) -> dict[str, Any] | None:
    """Bind an expired same-owner retry to its unchanged exact worktree scope."""
    with closing(_database()) as connection, connection:
        row = connection.execute(
            "SELECT * FROM leases WHERE resource_key=?", (resource_key,)
        ).fetchone()
    if (
        row is None
        or row["owner_id"] != owner_id
        or int(row["expires_at_unix"]) > now
        or row["purpose"] != purpose
    ):
        return None
    observed_metadata = _row_metadata(row)
    _, observed_sha256 = _metadata(observed_metadata)
    if row["metadata_sha256"] != observed_sha256:
        raise RuntimeError(
            f"Resource lease metadata integrity mismatch: {resource_key}"
        )
    if _lease_identity_metadata(
        observed_metadata, preserve_task_attempt=False
    ) != _lease_identity_metadata(metadata, preserve_task_attempt=False):
        return None
    scope = _scope_manifest_from_metadata(metadata, required=True)
    if resource_key != f"repo:{scope['repository']}":
        return None
    return {
        "target_path": scope["worktree"],
        "branch": scope["branch"],
        "source_kind": "expired_same_owner_lease",
        "source_id": observed_sha256,
        "expected_lease": _expired_same_owner_reentry_snapshot(row),
    }


def _scope_manifest_from_metadata(metadata: dict[str, Any], *, required: bool) -> dict[str, Any] | None:
    value = metadata.get("scope_manifest")
    if value is None and not required:
        return None
    if value is None:
        raise nonconflict.NonConflictDenied(
            "scope-manifest-missing",
            "blocking repository lease has no exact scope manifest",
        )
    if required and metadata.get("scope_manifest_complete") is not True:
        raise nonconflict.NonConflictDenied(
            "scope-manifest-unattested",
            "blocking repository owner did not attest that the scope manifest is complete",
        )
    return nonconflict.normalize_scope_manifest(value)


def repository_scope_manifest_for_owner(
    owner_id: str, resource_key: str
) -> dict[str, Any] | None:
    """Read one owner-bound broad repository manifest, including after expiry."""
    owner = _owner(owner_id)
    key = normalize_resource_key(resource_key)
    if not key.startswith("repo:") or scoped_repository_resource_root(key) is not None:
        raise ValueError("resource_key must be one broad repository lease")
    with closing(_database()) as connection, connection:
        row = connection.execute(
            "SELECT * FROM leases WHERE resource_key=?", (key,)
        ).fetchone()
    if row is None:
        return None
    if row["owner_id"] != owner:
        raise PermissionError("repository lease is owned by another owner")
    metadata = _row_metadata(row)
    _, observed_metadata_sha256 = _metadata(metadata)
    if row["metadata_sha256"] != observed_metadata_sha256:
        raise RuntimeError("repository lease metadata hash does not match")
    manifest = _scope_manifest_from_metadata(metadata, required=False)
    if manifest is None:
        return None
    if f"repo:{manifest['repository']}" != key:
        raise RuntimeError("repository lease scope does not match resource key")
    return manifest


def _path_is_within_repository(resource_key: str, repository: str) -> bool:
    if not resource_key.startswith("path:"):
        return False
    path = resource_key.split(":", 1)[1]
    try:
        return os.path.commonpath([path, repository]) == repository
    except ValueError:
        return False


def _blocking_repository_rows(
    connection: sqlite3.Connection,
    *,
    keys: list[str],
    requested_scope: dict[str, Any] | None,
    owner: str,
    now: int,
) -> list[sqlite3.Row]:
    rows = connection.execute(
        "SELECT * FROM leases WHERE resource_key LIKE 'repo:%' "
        "AND owner_id<>? AND expires_at_unix>? ORDER BY resource_key",
        (owner, now),
    ).fetchall()
    matches: list[sqlite3.Row] = []
    requested_repository = None if requested_scope is None else requested_scope["repository"]
    for row in rows:
        repository = row["resource_key"].split(":", 1)[1]
        if requested_repository == repository or any(
            _path_is_within_repository(key, repository) for key in keys
        ):
            matches.append(row)
    return matches


def _work_lane_path_scope(
    keys: list[str], metadata: dict[str, Any], *, owner_id: str
) -> dict[str, Any] | None:
    """Return the bounded subtree write scope of one Work Lane lease group."""
    lane_id = metadata.get("lane_id")
    if (
        metadata.get("schema_version") != 1
        or metadata.get("kind") != "grabowski.work_lane"
        or not isinstance(lane_id, str)
        or re.fullmatch(r"[0-9a-f]{32}", lane_id) is None
        or owner_id != f"lane:{lane_id}"
    ):
        return None
    repository_value = metadata.get("repo")
    target_value = metadata.get("target_path")
    if not isinstance(repository_value, str) or not isinstance(target_value, str):
        return None
    repository_path = Path(repository_value).expanduser()
    target_path = Path(target_value).expanduser()
    if not repository_path.is_absolute() or not target_path.is_absolute():
        return None
    repository = os.path.normpath(str(repository_path))
    paths: list[str] = []
    for key in keys:
        if not key.startswith("path:"):
            continue
        path = key.removeprefix("path:")
        try:
            if os.path.commonpath([path, repository]) != repository:
                continue
        except ValueError:
            continue
        paths.append(path)
    return {"repository": repository, "paths": sorted(set(paths))}


def _user_systemd_unit_file_path_scope(
    keys: list[str], metadata: dict[str, Any], *, owner_id: str
) -> dict[str, Any] | None:
    if DIRECT_OPERATOR_OWNER_RE.fullmatch(owner_id) is None:
        return None
    if metadata.get("action") not in USER_SYSTEMD_UNIT_FILE_ACTIONS:
        return None
    raw_root = metadata.get("unit_file_config_root")
    if raw_root is None:
        return None
    if not isinstance(raw_root, str):
        raise RuntimeError("user-systemd unit-file config scope is invalid")
    root_path = Path(raw_root).expanduser()
    if not root_path.is_absolute():
        raise RuntimeError("user-systemd unit-file config scope is not absolute")
    root = os.path.normpath(str(root_path))
    if f"path:{root}" not in keys:
        return None
    unit = metadata.get("unit")
    if not isinstance(unit, str) or SERVICE_RE.fullmatch(unit) is None:
        raise RuntimeError("user-systemd unit-file config scope unit is invalid")
    return {"repository": None, "paths": [root]}


def _hierarchical_path_scope(
    keys: list[str], metadata: dict[str, Any], *, owner_id: str
) -> dict[str, Any] | None:
    lane_scope = _work_lane_path_scope(keys, metadata, owner_id=owner_id)
    unit_file_scope = _user_systemd_unit_file_path_scope(
        keys, metadata, owner_id=owner_id
    )
    if lane_scope is not None and unit_file_scope is not None:
        raise RuntimeError("resource lease exposes multiple hierarchical path scopes")
    return lane_scope if lane_scope is not None else unit_file_scope


def _path_scope_contains(scope_path: str, path: str) -> bool:
    try:
        return os.path.commonpath([scope_path, path]) == scope_path
    except ValueError:
        return False


def _check_work_lane_path_scope_conflicts(
    connection: sqlite3.Connection,
    *,
    keys: list[str],
    owner: str,
    metadata: dict[str, Any],
    now: int,
) -> None:
    """Protect explicit subtree authorities without redefining ordinary path leases.

    ``path:`` remains exact by default. Work Lane write directories and the
    permanent user-systemd unit-file config root are the bounded exceptions:
    trusted metadata marks those paths as hierarchical scopes, so overlapping
    parent/child writers conflict while unrelated path leases stay parallel.
    """
    requested_exact_paths = [
        key.removeprefix("path:") for key in keys if key.startswith("path:")
    ]
    if not requested_exact_paths:
        return
    requested_scope = _hierarchical_path_scope(keys, metadata, owner_id=owner)
    rows = connection.execute(
        "SELECT * FROM leases WHERE resource_key>=? AND resource_key<? "
        "AND owner_id<>? AND expires_at_unix>? ORDER BY resource_key",
        ("path:", "path;", owner, now),
    ).fetchall()
    for row in rows:
        existing_path = str(row["resource_key"]).removeprefix("path:")
        existing_metadata = _row_metadata(row)
        _, observed_metadata_sha256 = _metadata(existing_metadata)
        if row["metadata_sha256"] != observed_metadata_sha256:
            raise ResourceConflict(
                row["resource_key"], row["owner_id"], row["expires_at_unix"]
            )
        existing_scope = _hierarchical_path_scope(
            [str(row["resource_key"])],
            existing_metadata,
            owner_id=str(row["owner_id"]),
        )
        if requested_scope is not None and requested_scope["paths"]:
            if any(
                _path_scope_contains(scope_path, existing_path)
                for scope_path in requested_scope["paths"]
            ):
                raise ResourceConflict(
                    row["resource_key"], row["owner_id"], row["expires_at_unix"]
                )
            if (
                existing_scope is not None
                and any(
                    _absolute_paths_overlap(requested_path, existing_path_scope)
                    for requested_path in requested_scope["paths"]
                    for existing_path_scope in existing_scope["paths"]
                )
            ):
                raise ResourceConflict(
                    row["resource_key"], row["owner_id"], row["expires_at_unix"]
                )
            continue

        if existing_scope is not None and existing_scope["paths"] and any(
            _path_scope_contains(existing_path_scope, requested_path)
            for existing_path_scope in existing_scope["paths"]
            for requested_path in requested_exact_paths
        ):
            raise ResourceConflict(
                row["resource_key"], row["owner_id"], row["expires_at_unix"]
            )



def _bureau_worktree_admin_physical_pair(
    keys: list[str],
    bureau_keys: list[str],
    metadata: dict[str, Any],
) -> bool:
    """Admit only the live primary-checkout inode locks of one Bureau FF.

    These two physical fences strengthen the existing atomic worktree-admin
    lease; they are never a blanket mixed Bureau/non-Bureau exemption.
    """
    repo = bureau_leases.BUREAU_REPOSITORY_ROOT
    git_dir = repo / ".git"
    scope = _scope_manifest_from_metadata(metadata, required=False)
    if (
        scope is None
        or scope.get("repository") != str(repo)
        or scope.get("worktree") != str(repo)
        or scope.get("branch") not in {"main", "master"}
        or scope.get("effects") != ["worktree-admin"]
        or scope.get("paths") != [str(repo)]
        or scope.get("shared_gates") != ["repository-worktree-admin"]
        or re.fullmatch(r"post-merge-sync-[0-9a-f]{16}", str(scope.get("task_id"))) is None
        or set(bureau_keys) != {
            bureau_leases.BUREAU_WORKTREE_ADMIN_KEY,
            f"path:{repo}",
            f"path:{git_dir}",
        }
        or len(keys) != 5
    ):
        return False
    try:
        root_stat = os.stat(repo, follow_symlinks=False)
        git_stat = os.stat(git_dir, follow_symlinks=False)
    except (OSError, ValueError):
        return False
    if not (stat.S_ISDIR(root_stat.st_mode) and stat.S_ISDIR(git_stat.st_mode)):
        return False
    return set(keys).difference(bureau_keys) == {
        f"component:physical-checkout-root:{root_stat.st_dev}:{root_stat.st_ino}",
        f"component:physical-git-common-dir:{git_stat.st_dev}:{git_stat.st_ino}",
    }


class CompetitionReservation:
    """Ephemeral evidence for one synchronous call. Never shared with a retry."""

    refusal: Exception | None = None
    assignment: tuple[tuple[str, ...], dict[str, Any], int] | None = None
    generation_checked: bool = False


_competition_pair: ContextVar[tuple[tuple[str, ...], CompetitionReservation | None]] = ContextVar(
    "competition_lease_pair", default=((), None)
)


@contextmanager
def require_bureau_competition_lease(
    expected: dict[str, Any], *, repo: str, workspace: Path, runtime_seconds: int, keys: list[str],
) -> Iterator[None]:
    """Bind the Penny planner's task reservation to its Bureau assignment.

    moneypenny.coordination._plan (heimgewebe/moneypenny#11) enters this
    scope around grabowski_agent_competition_start. Its competition_lease_pair
    carries the condition to acquire_resources. Standalone competitions
    have no Bureau assignment and keep their original admission rules.
    """
    if (_competition_pair.get()[1] is not None or len(keys) != 2
            or not any(k.startswith(f"repo:{workspace}:operation:agent-competition:") for k in keys)
            or not any(k.startswith("path:") for k in keys)):
        raise ValueError("invalid conditional competition scope")
    snapshot = _bureau_assignment_snapshot(
        expected, repo=repo, workspace=workspace, runtime_seconds=runtime_seconds,
    )
    attempt = CompetitionReservation()
    attempt.assignment = (tuple(sorted(keys)), snapshot, runtime_seconds)
    # No mixed-resource admission until the native start binds its actual pair.
    token = _competition_pair.set(((), attempt))
    try:
        yield
        # A replay or a start outside this synchronous reservation is not
        # proof of fresh admission. Let Penny reconcile the native record.
        if not attempt.generation_checked:
            raise PermissionError("conditional competition lease not checked")
    finally:
        _competition_pair.reset(token)


@contextmanager
def competition_lease_pair(keys: list[str]) -> Iterator[CompetitionReservation]:
    """Bind the native candidate's frozen resource pair for this start only."""
    parent = _competition_pair.get()[1]
    attempt = CompetitionReservation()
    if parent is not None and parent.assignment is not None:
        if parent.assignment[0] != tuple(sorted(keys)):
            raise PermissionError("competition reservation changed")
        attempt = parent
    token = _competition_pair.set((tuple(sorted(keys)), attempt))
    try:
        yield attempt
    finally:
        _competition_pair.reset(token)


def note_competition_refusal(keys: list[str], error: Exception) -> None:
    expected, attempt = _competition_pair.get()
    if attempt is not None and len(expected) == 2 and tuple(sorted(keys)) == expected:
        attempt.refusal = error


def _check_repository_semantic_conflicts(
    connection: sqlite3.Connection,
    *,
    keys: list[str],
    owner: str,
    purpose: str,
    ttl_seconds: int,
    metadata: dict[str, Any],
    nonconflict_proof: dict[str, Any] | None,
    now: int,
) -> dict[str, Any] | None:
    # Bureau has its own stricter always-open contract. Applying the generic
    # broad-repository rule here would reintroduce the deprecated global blocker.
    bureau_keys = bureau_leases.bureau_resource_keys(keys)
    if bureau_keys and len(bureau_keys) != len(keys):
        # The task already passed the Bureau-specific checks in this same
        # transaction. Run the ordinary path checks for the private output
        # directory too. Keep every key in the single insert/rollback below.
        if (
            len(keys) == 2 and len(bureau_keys) == 1
            and tuple(keys) == _competition_pair.get()[0]
            and re.fullmatch(r"task:[0-9a-f]{24}", owner)
            and metadata.get("task_id") == owner[5:]
            and purpose == f"persistent task {owner[5:]}"
            and nonconflict_proof is None
            and bureau_keys[0].startswith("repo:")
            and ":operation:agent-competition:" in bureau_keys[0]
            and keys[0].startswith("path:")
        ):
            return _check_repository_semantic_conflicts(
                connection, keys=[keys[0]], owner=owner, purpose=purpose,
                ttl_seconds=ttl_seconds, metadata=metadata,
                nonconflict_proof=None, now=now,
            )
        if not _bureau_worktree_admin_physical_pair(keys, bureau_keys, metadata):
            raise ValueError("Bureau and non-Bureau resources must be acquired separately")
    if bureau_keys:
        if nonconflict_proof is not None:
            raise nonconflict.NonConflictDenied(
                "bureau-contract-is-authoritative",
                "Bureau resources use the dedicated always-open lease contract",
            )
        return None
    requested_scope = _scope_manifest_from_metadata(metadata, required=False)
    if requested_scope is not None and any(
        key.startswith("operation:") for key in keys
    ):
        raise ValueError(
            "operation resources do not accept repository scope manifests"
        )
    repo_keys = [key for key in keys if key.startswith("repo:")]
    if requested_scope is not None and not repo_keys:
        requested_scope = nonconflict.validate_resource_scope_binding(keys, requested_scope)
    if repo_keys:
        if len(repo_keys) != 1:
            raise ValueError("repository leases must be acquired one repository at a time")
        repository = repo_keys[0].split(":", 1)[1]
        if requested_scope is not None and requested_scope["repository"] != repository:
            raise ValueError("scope_manifest repository must match repository resource key")
        rows = connection.execute(
            "SELECT * FROM leases WHERE owner_id<>? AND expires_at_unix>? ORDER BY resource_key",
            (owner, now),
        ).fetchall()
        for row in rows:
            row_scope = _scope_manifest_from_metadata(_row_metadata(row), required=False)
            same_repository = (
                _path_is_within_repository(row["resource_key"], repository)
                or (row_scope is not None and row_scope["repository"] == repository)
            )
            if same_repository:
                raise ResourceConflict(row["resource_key"], row["owner_id"], row["expires_at_unix"])
        return None

    blockers = _blocking_repository_rows(
        connection, keys=keys, requested_scope=requested_scope, owner=owner, now=now
    )
    if not blockers:
        if nonconflict_proof is not None:
            raise nonconflict.NonConflictDenied(
                "no-live-blocker",
                "non-conflict proof supplied without a live blocking repository lease",
            )
        return None
    if len(blockers) != 1:
        raise nonconflict.NonConflictDenied(
            "ambiguous-blocker",
            "more than one repository lease could block the requested resources",
        )
    blocker = blockers[0]
    if nonconflict_proof is None:
        raise ResourceConflict(
            blocker["resource_key"], blocker["owner_id"], blocker["expires_at_unix"]
        )
    if requested_scope is None:
        raise nonconflict.NonConflictDenied(
            "requested-scope-missing",
            "non-conflict exception requires metadata.scope_manifest",
        )
    requested_scope = nonconflict.validate_resource_scope_binding(keys, requested_scope)
    if metadata.get("scope_manifest_complete") is not True:
        raise nonconflict.NonConflictDenied(
            "requested-scope-unattested",
            "requesting owner did not attest that the scope manifest is complete",
        )
    blocker_metadata = _row_metadata(blocker)
    if blocker_metadata.get("lease_mode") == "emergency-recovery":
        raise nonconflict.NonConflictDenied(
            "emergency-recovery",
            "emergency recovery repository leases cannot be bypassed",
        )
    existing_scope = _scope_manifest_from_metadata(blocker_metadata, required=True)
    if existing_scope["repository"] != blocker["resource_key"].split(":", 1)[1]:
        raise nonconflict.NonConflictDenied(
            "blocking-scope-repository-mismatch",
            "blocking repository lease scope does not match its resource key",
        )
    return nonconflict.validate_proof_against_live_lease(
        nonconflict_proof,
        live_lease=blocker,
        live_existing_scope=existing_scope,
        requesting_owner=owner,
        resource_keys=keys,
        purpose=purpose,
        requested_scope=requested_scope,
        requested_ttl_seconds=ttl_seconds,
        now=now,
    )


def _release_lease_snapshot(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "resource_key": row["resource_key"],
        "owner_id": row["owner_id"],
        "acquired_at_unix": int(row["acquired_at_unix"]),
        "updated_at_unix": int(row["updated_at_unix"]),
        "expires_at_unix": int(row["expires_at_unix"]),
        "metadata_sha256": row["metadata_sha256"],
    }


def _normalize_expected_lease_snapshots(
    value: Any, *, owner_id: str, resource_keys: list[str]
) -> list[dict[str, Any]]:
    if not isinstance(value, list) or len(value) != len(resource_keys):
        raise ValueError("expected_leases must contain one snapshot per resource key")
    snapshots: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, dict) or not LEASE_SNAPSHOT_KEYS.issubset(item):
            raise ValueError("expected lease snapshot is malformed")
        key = normalize_resource_key(item["resource_key"])
        if not key.startswith("path:"):
            raise ValueError("obsolete lease reconciliation accepts exact path leases only")
        if item["owner_id"] != owner_id:
            raise PermissionError("expected lease snapshot is owned by another owner")
        for field in ("acquired_at_unix", "updated_at_unix", "expires_at_unix"):
            if type(item[field]) is not int:
                raise ValueError(f"expected lease {field} is invalid")
        if not (
            item["acquired_at_unix"] <= item["updated_at_unix"]
            < item["expires_at_unix"]
        ):
            raise ValueError("expected lease timestamps are inconsistent")
        if not isinstance(item["metadata_sha256"], str) or SHA256_RE.fullmatch(
            item["metadata_sha256"]
        ) is None:
            raise ValueError("expected lease metadata SHA-256 is invalid")
        snapshot = _release_lease_snapshot(item)
        snapshot["resource_key"] = key
        snapshots.append(snapshot)
    snapshots.sort(key=lambda item: item["resource_key"])
    if [item["resource_key"] for item in snapshots] != resource_keys:
        raise ValueError("expected lease snapshots do not match resource_keys")
    return snapshots


def _normalize_mutation_lease_snapshots(
    value: Any, *, expected_owner_id: str | None, resource_keys: list[str]
) -> list[dict[str, Any]]:
    if not isinstance(value, list) or len(value) != len(resource_keys):
        raise ValueError("expected_leases must contain one snapshot per resource key")
    snapshots: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, dict) or not LEASE_SNAPSHOT_KEYS.issubset(item):
            raise ValueError("expected lease snapshot is malformed")
        key = normalize_resource_key(item["resource_key"])
        if expected_owner_id is not None and item["owner_id"] != expected_owner_id:
            raise PermissionError("expected lease snapshot is owned by another owner")
        for field in ("acquired_at_unix", "updated_at_unix", "expires_at_unix"):
            if type(item[field]) is not int:
                raise ValueError(f"expected lease {field} is invalid")
        if not (
            item["acquired_at_unix"] <= item["updated_at_unix"]
            < item["expires_at_unix"]
        ):
            raise ValueError("expected lease timestamps are inconsistent")
        if not isinstance(item["metadata_sha256"], str) or SHA256_RE.fullmatch(
            item["metadata_sha256"]
        ) is None:
            raise ValueError("expected lease metadata SHA-256 is invalid")
        snapshot = _release_lease_snapshot(item)
        snapshot["resource_key"] = key
        snapshots.append(snapshot)
    snapshots.sort(key=lambda item: item["resource_key"])
    if [item["resource_key"] for item in snapshots] != resource_keys:
        raise ValueError("expected lease snapshots do not match resource_keys")
    return snapshots


def _load_private_receipt_json(
    path: Path, *, max_bytes: int = MAX_TERMINAL_RECEIPT_BYTES
) -> dict[str, Any]:
    try:
        directory_fd = os.open(
            path.parent,
            os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW,
        )
    except OSError as exc:
        raise PermissionError("terminal receipt directory is unsafe") from exc
    descriptor = -1
    try:
        directory = os.fstat(directory_fd)
        if (
            not stat.S_ISDIR(directory.st_mode)
            or directory.st_uid != os.getuid()
            or stat.S_IMODE(directory.st_mode) & 0o077
        ):
            raise PermissionError("terminal receipt directory must be private and owned")
        try:
            descriptor = os.open(
                path.name,
                os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=directory_fd,
            )
        except OSError as exc:
            if isinstance(exc, FileNotFoundError):
                raise
            raise PermissionError("terminal receipt path is unsafe") from exc
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) & 0o077
            or metadata.st_size > max_bytes
        ):
            raise PermissionError("terminal receipt must be one bounded private regular file")
        raw = os.read(descriptor, max_bytes + 1)
        if len(raw) > max_bytes:
            raise PermissionError("terminal receipt exceeds the byte limit")
        value = json.loads(raw.decode("utf-8"))
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        os.close(directory_fd)
    if not isinstance(value, dict):
        raise ValueError("terminal receipt must be a JSON object")
    return value


def _verify_workspace_terminal_source(
    terminal_source: dict[str, Any],
    *,
    owner_id: str,
    resource_keys: list[str],
    expected_leases: list[dict[str, Any]],
) -> dict[str, Any]:
    if set(terminal_source) != {"kind", "workspace_id", "close_receipt_sha256"}:
        raise ValueError("workspace terminal_source keys are invalid")
    import grabowski_agent_workspace as workspace

    workspace_id = terminal_source["workspace_id"]
    receipt_sha256 = terminal_source["close_receipt_sha256"]
    if not isinstance(workspace_id, str) or not workspace_id:
        raise ValueError("workspace_id is invalid")
    if not isinstance(receipt_sha256, str) or SHA256_RE.fullmatch(receipt_sha256) is None:
        raise ValueError("close_receipt_sha256 is invalid")
    manifest = workspace._manifest(workspace_id)
    receipt_path = workspace._workspace_dir(workspace_id) / "close-receipt.json"
    if not receipt_path.is_file():
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-missing", "workspace close receipt is absent"
        )
    receipt = workspace._load_json(receipt_path)
    if not workspace._receipt_integrity(receipt):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "workspace close receipt integrity is invalid"
        )
    if receipt.get("receipt_sha256") != receipt_sha256:
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-drift", "workspace close receipt identity changed"
        )
    state = receipt.get("state")
    if state not in {"complete", "resource_release_incomplete"}:
        raise nonconflict.NonConflictDenied(
            "owner-work-nonterminal", "workspace closeout is not terminal and releasable"
        )
    if receipt.get("workspace_id") != workspace_id:
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "workspace close receipt names another workspace"
        )
    closure_outcome = receipt.get("closure_outcome")
    if closure_outcome not in {"successful", "abandoned_failed_roles"}:
        raise nonconflict.NonConflictDenied(
            "owner-work-nonterminal",
            "workspace closure outcome is unknown or not explicitly terminal",
        )
    collection = manifest.get("collection")
    if (
        not isinstance(collection, dict)
        or collection.get("state") != "complete"
        or not workspace._collection_integrity_status(manifest, collection)["valid"]
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid",
            "workspace close receipt has no canonical complete collection",
        )
    canonical_failed_roles = workspace._collection_failed_roles(collection)
    failed_roles = receipt.get("failed_roles")
    if failed_roles != canonical_failed_roles:
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid",
            "workspace close receipt failure roles differ from the canonical collection",
        )
    if canonical_failed_roles:
        if (
            closure_outcome != "abandoned_failed_roles"
            or receipt.get("abandon_failed_roles") is not True
        ):
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-invalid",
                "failed workspace roles lack explicit canonical abandonment",
            )
    elif (
        closure_outcome != "successful"
        or receipt.get("abandon_failed_roles") is not False
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid",
            "successful workspace closeout has inconsistent failure evidence",
        )
    if state == "complete":
        if not workspace._close_integrity_status(manifest, receipt)["valid"]:
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-invalid",
                "workspace close receipt does not match the canonical manifest",
            )
    elif (
        receipt.get("expected_head") != collection.get("writer_head")
        or receipt.get("expected_diff_sha256") != collection.get("diff_sha256")
        or receipt.get("expected_result_sha256") != collection.get("result_sha256")
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid",
            "incomplete workspace release receipt is not collection-bound",
        )
    task_states = receipt.get("task_states")
    manifest_tasks = manifest.get("tasks")
    if not isinstance(task_states, dict) or not isinstance(manifest_tasks, dict):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "workspace task evidence is malformed"
        )
    for role in ("writer", "tests", "review"):
        recorded = task_states.get(role)
        live = workspace._task_public(manifest_tasks.get(role))
        if (
            not isinstance(recorded, dict)
            or recorded.get("terminal") is not True
            or live.get("terminal") is not True
            or recorded.get("state")
            in {"outcome_unknown", "observation_error", "interrupted"}
            or live.get("state")
            in {"outcome_unknown", "observation_error", "interrupted"}
            or any(
                recorded.get(field) != live.get(field)
                for field in ("task_id", "attempt", "state", "terminal")
            )
        ):
            raise nonconflict.NonConflictDenied(
                "owner-work-nonterminal",
                "workspace task attempt changed or is not terminal",
            )
    resources_manifest = manifest.get("resources")
    if not isinstance(resources_manifest, dict) or resources_manifest.get("owner_id") != owner_id:
        raise PermissionError("workspace terminal evidence belongs to another lease owner")
    declared_raw = resources_manifest.get("lease_keys")
    if not isinstance(declared_raw, list) or any(not isinstance(item, str) for item in declared_raw):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "workspace declared lease keys are malformed"
        )
    declared_keys = normalize_resource_keys(declared_raw)
    if not set(resource_keys).issubset(declared_keys):
        raise PermissionError("workspace did not declare every requested resource key")
    if receipt.get("state") == "resource_release_incomplete":
        remaining = receipt.get("remaining_resource_keys")
        if (
            not isinstance(remaining, list)
            or any(not isinstance(item, str) for item in remaining)
            or not set(resource_keys).issubset(normalize_resource_keys(remaining))
        ):
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-mismatch",
                "workspace close receipt does not retain every requested resource",
            )
    closed_at = receipt.get("closed_at")
    if not isinstance(closed_at, str):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid",
            "workspace close receipt has no canonical terminal timestamp",
        )
    try:
        parsed_closed_at = datetime.fromisoformat(closed_at)
        if parsed_closed_at.tzinfo is None or parsed_closed_at.utcoffset() is None:
            raise ValueError("workspace close timestamp has no UTC offset")
        terminal_at_unix = int(parsed_closed_at.timestamp())
    except (ValueError, OverflowError) as exc:
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid",
            "workspace close receipt terminal timestamp is invalid",
        ) from exc
    expected_metadata_sha256 = _metadata(
        {
            "workspace_id": workspace_id,
            "binding": manifest.get("binding"),
            "base_head": manifest.get("expected_base_head"),
            "plan_sha256": manifest.get("plan_sha256"),
        }
    )[1]
    snapshots_by_key = {item["resource_key"]: item for item in expected_leases}
    for key in resource_keys:
        snapshot = snapshots_by_key[key]
        if snapshot["metadata_sha256"] != expected_metadata_sha256:
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-mismatch",
                "workspace lease metadata does not bind the canonical workspace plan",
            )
        if snapshot["acquired_at_unix"] >= terminal_at_unix:
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-drift",
                "workspace lease was acquired at or after the terminal closeout",
            )
        if snapshot["updated_at_unix"] >= terminal_at_unix:
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-drift",
                "workspace lease was updated at or after the terminal closeout",
            )
    return {
        "kind": "agent_workspace_close",
        "workspace_id": workspace_id,
        "close_receipt_sha256": receipt_sha256,
        "closure_outcome": receipt.get("closure_outcome"),
        "state": receipt.get("state"),
        "owner_id": owner_id,
        "resource_keys": resource_keys,
    }


def _verify_task_terminal_source(
    terminal_source: dict[str, Any],
    *,
    owner_id: str,
    resource_keys: list[str],
    expected_leases: list[dict[str, Any]],
) -> dict[str, Any]:
    if set(terminal_source) != {"kind", "task_id", "outcome_receipt_sha256"}:
        raise ValueError("task terminal_source keys are invalid")
    import grabowski_tasks as tasks

    task_id = terminal_source["task_id"]
    receipt_sha256 = terminal_source["outcome_receipt_sha256"]
    if not isinstance(task_id, str) or tasks.TASK_ID.fullmatch(task_id) is None:
        raise ValueError("task_id is invalid")
    if not isinstance(receipt_sha256, str) or SHA256_RE.fullmatch(receipt_sha256) is None:
        raise ValueError("outcome_receipt_sha256 is invalid")
    record = tasks._row(task_id)
    expected_owner = record.get("lease_owner_id") or tasks._lease_owner(task_id)
    if expected_owner != owner_id:
        raise PermissionError("task terminal evidence belongs to another lease owner")
    declared_keys = sorted(tasks._record_resource_keys(record))
    if not set(resource_keys).issubset(declared_keys):
        raise PermissionError("task did not declare every requested resource key")
    receipt_path = tasks.TASK_OUTCOMES_DIR / f"{task_id}.json"
    if not receipt_path.is_file():
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-missing", "task outcome receipt is absent"
        )
    receipt = _load_private_receipt_json(receipt_path)
    stored_sha256 = receipt.get("receipt_sha256")
    receipt_resource_keys = receipt.get("resource_keys")
    if (
        receipt.get("schema_version") != 1
        or not isinstance(receipt_resource_keys, list)
        or any(not isinstance(item, str) for item in receipt_resource_keys)
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "task outcome receipt shape is invalid"
        )
    if set(receipt) != {
        "schema_version",
        "task_id",
        "unit",
        "attempt",
        "state",
        "argv_sha256",
        "execution_envelope_sha256",
        "resource_keys",
        "observed_at_unix",
        "observation_sha256",
        "observation",
        "receipt_sha256",
    }:
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid",
            "task outcome receipt is not the canonical schema-1 shape",
        )
    core = {key: item for key, item in receipt.items() if key != "receipt_sha256"}
    if (
        stored_sha256 != receipt_sha256
        or not isinstance(stored_sha256, str)
        or SHA256_RE.fullmatch(stored_sha256) is None
        or hashlib.sha256(_canonical_json(core).encode("utf-8")).hexdigest() != stored_sha256
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "task outcome receipt integrity is invalid"
        )
    if (
        receipt.get("task_id") != task_id
        or receipt.get("state") not in TASK_RELEASABLE_STATES
        or record.get("state") != receipt.get("state")
        or record.get("attempt") != receipt.get("attempt")
        or record.get("unit") != receipt.get("unit")
        or record.get("argv_sha256") != receipt.get("argv_sha256")
    ):
        raise nonconflict.NonConflictDenied(
            "owner-work-nonterminal",
            "task outcome is not a current completed attempt",
        )
    if not set(resource_keys).issubset(normalize_resource_keys(receipt_resource_keys)):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-mismatch", "task receipt does not bind requested resources"
        )
    observed_at_unix = receipt.get("observed_at_unix")
    if isinstance(observed_at_unix, bool) or not isinstance(observed_at_unix, int):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid",
            "task outcome receipt terminal timestamp is invalid",
        )
    expected_metadata_sha256 = _metadata(
        {
            "task_id": task_id,
            "host": record.get("host"),
            "attempt": record.get("attempt"),
        }
    )[1]
    snapshots_by_key = {item["resource_key"]: item for item in expected_leases}
    for key in resource_keys:
        snapshot = snapshots_by_key[key]
        if snapshot["metadata_sha256"] != expected_metadata_sha256:
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-mismatch",
                "task lease metadata does not bind the canonical task attempt",
            )
        if snapshot["acquired_at_unix"] >= observed_at_unix:
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-drift",
                "task lease was acquired at or after the authoritative terminal observation",
            )
        if snapshot["updated_at_unix"] >= observed_at_unix:
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-drift",
                "task lease was updated at or after the authoritative terminal observation",
            )
    return {
        "kind": "durable_task_outcome",
        "task_id": task_id,
        "outcome_receipt_sha256": receipt_sha256,
        "state": receipt.get("state"),
        "attempt": receipt.get("attempt"),
        "owner_id": owner_id,
        "resource_keys": resource_keys,
    }



def _runtime_refresh_payload_digest(value: Mapping[str, Any], field: str) -> str:
    payload = dict(value)
    payload.pop(field, None)
    return hashlib.sha256((_canonical_json(payload) + "\n").encode("utf-8")).hexdigest()


def _verify_runtime_refresh_digest(
    value: Mapping[str, Any], field: str, *, label: str
) -> str:
    observed = value.get(field)
    expected = _runtime_refresh_payload_digest(value, field)
    if (
        not isinstance(observed, str)
        or SHA256_RE.fullmatch(observed) is None
        or observed != expected
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", f"{label} digest is invalid"
        )
    return observed


def _runtime_refresh_private_root() -> Path:
    root = BUREAU_RUNTIME_REFRESH_STATE_ROOT.expanduser()
    try:
        resolved = root.resolve(strict=True)
        info = root.lstat()
    except OSError as exc:
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-missing", "runtime-refresh state root is unavailable"
        ) from exc
    if (
        resolved != root
        or stat.S_ISLNK(info.st_mode)
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise PermissionError("runtime-refresh state root is not canonical and private")
    return root


def _runtime_refresh_private_directory(directory: Path, label: str) -> None:
    try:
        info = directory.lstat()
    except OSError as exc:
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-missing",
            f"runtime-refresh {label} directory is unavailable",
        ) from exc
    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise PermissionError(f"runtime-refresh {label} directory is not private and owned")


def _runtime_refresh_terminal_executor(
    result: dict[str, Any], intent: dict[str, Any], binding: dict[str, Any],
) -> None:
    """Authenticate terminal execution and the native launch binding."""
    import grabowski_tasks as tasks
    import grabowski_task_attention as attention
    import grabowski_bureau_runtime_refresh_executor as executor

    routine = executor.reserved_executor_intent(intent)
    context = result.get("execution_context_preflight")
    scheduler = result.get("scheduler")
    authority = result.get("authority_task_spec")
    target_binding = authority.get("target_binding_receipt") if isinstance(authority, dict) else None
    if (
        not isinstance(context, dict)
        or (result.get("status") == "already_current" and (
            not isinstance(scheduler, dict)
            or scheduler.get("kind") != "bureau_runtime_scheduler_readback"
            or scheduler.get("source_commit") != intent["main_commit"]
            or scheduler.get("authoritative") is not True
            or not isinstance(result.get("manifest_sha256"), str)
            or SHA256_RE.fullmatch(result["manifest_sha256"]) is None
        ))
        or (routine and "authority_task_spec" in result)
        or (not routine and (
            not isinstance(authority, dict)
            or authority.get("task_id") != intent.get("approval_task_id")
            or not isinstance(target_binding, dict)
            or any(target_binding.get(key) != intent.get(key) for key in ("target_sha256", "intent_sha256"))
            or target_binding.get("task_id") != intent.get("approval_task_id")
            or binding.get("task_id") != intent.get("approval_task_id")
        ))
        or binding.get("owner_id") != "runtime-refresh:" + intent["intent_sha256"][:16]
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "native no-effect result binding is invalid",
        )
    unit = _runtime_refresh_executor_unit(context.get("systemd_unit"))
    required_metadata = {"executor_unit": unit}
    if routine:
        required_metadata["intent_sha256"] = intent["intent_sha256"]
    if binding.get("required_metadata_sha256") != _metadata(required_metadata)[1]:
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "no-effect executor metadata binding is invalid",
        )
    executor_id = unit.removeprefix("grabowski-task-").removesuffix("-a1.service")
    try:
        record = tasks._row_raw(executor_id)
        argv_json = record.get("argv_json")
        if not isinstance(argv_json, str):
            raise ValueError("executor argv is missing or malformed")
        argv = json.loads(argv_json)
        request = executor.parse_executor_module_request(argv)
        launcher = None
        if routine:
            launcher_json = record.get("launcher_json")
            if not isinstance(launcher_json, str):
                raise ValueError("executor launcher evidence is missing or malformed")
            launcher = json.loads(launcher_json)
            if not isinstance(launcher, dict):
                raise ValueError("executor launcher evidence is not an object")
        closeout = attention.terminal_closeout_plan(record)
    except (OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "no-effect executor lifecycle is unavailable",
        ) from exc
    if (
        record.get("task_id") != executor_id
        or record.get("unit") != unit
        or tasks._authoritative_unit(record) != unit
        or record.get("attempt") != 1
        or record.get("state") not in (
            RUNTIME_REFRESH_RESULT_TASK_STATES.get(result.get("status"), frozenset())
            if routine else frozenset({"completed"})
        )
        or record.get("resume_policy") != "never"
        or request.get("expected_intent_sha256") != intent["intent_sha256"]
        or request.get("lease_owner") != binding["owner_id"]
        or request.get("lease_task_id") != ("" if routine else binding["task_id"])
        or (routine and binding["task_id"] != executor_id)
        or closeout.get("terminal") is not True
        or closeout.get("lifecycle_evidence_valid") is not True
    ):
        raise nonconflict.NonConflictDenied(
            "owner-work-nonterminal", "refresh executor is not proven successfully terminal",
        )
    if routine:
        _verify_runtime_refresh_digest(context, "execution_context_sha256", label="execution context")
        if (
            record.get("host") != "heim-pc"
            or record.get("cwd") != str(tasks.operator.HOME)
            or record.get("execution_backend") != "systemd-user"
            or record.get("systemd_scope") != "user"
            or record.get("argv_sha256") != tasks._sha256_json(argv)
        ):
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-invalid", "routine executor launch identity differs",
            )
        evidence = launcher.get("runtime_refresh_executor_lease_binding")
        keys = binding["resource_keys"]
        if (
            not isinstance(evidence, dict)
            or evidence.get("schema_version") != 1
            or evidence.get("kind") != "grabowski_bureau_runtime_refresh_prelaunch_lease_binding"
            or evidence.get("intent_sha256") != intent["intent_sha256"]
            or evidence.get("executor_unit") != unit
            or evidence.get("resource_count") != len(keys)
            or evidence.get("resource_keys_sha256") != tasks._sha256_json(keys)
            or evidence.get("evidence_sha256") != tasks._sha256_json(
                {k: v for k, v in evidence.items() if k != "evidence_sha256"}
            )
            or _normalize_mutation_lease_snapshots(
                evidence.get("bound_leases"), expected_owner_id=binding["owner_id"], resource_keys=keys,
            ) != _normalize_mutation_lease_snapshots(
                binding["lease_snapshots"], expected_owner_id=binding["owner_id"], resource_keys=keys,
            )
        ):
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-invalid", "routine executor lease evidence differs from result",
            )


def _runtime_refresh_terminal_material(
    terminal_source: Mapping[str, Any],
) -> dict[str, Any]:
    source = dict(terminal_source)
    keys = {"kind", "target_sha256", "result_sha256"}
    if set(source) not in (keys, keys | {"intent_sha256"}):
        raise ValueError("runtime-refresh terminal_source keys are invalid")
    no_effect = "intent_sha256" in source
    selected_intent = source.get("intent_sha256")
    if no_effect and (
        not isinstance(selected_intent, str) or SHA256_RE.fullmatch(selected_intent) is None
    ):
        raise ValueError("runtime-refresh no-effect intent digest is invalid")
    if source.get("kind") != BUREAU_RUNTIME_REFRESH_RESULT_KIND:
        raise ValueError("runtime-refresh terminal_source kind is invalid")
    target_sha256 = source.get("target_sha256")
    result_sha256 = source.get("result_sha256")
    if (
        not isinstance(target_sha256, str)
        or SHA256_RE.fullmatch(target_sha256) is None
        or not isinstance(result_sha256, str)
        or SHA256_RE.fullmatch(result_sha256) is None
    ):
        raise ValueError("runtime-refresh terminal source digest is invalid")

    root = _runtime_refresh_private_root()
    attempts_root = root / "attempts"
    intents_root = root / "intents"
    observations_root = root / "observations"
    attempt_dir = attempts_root / target_sha256
    for directory, label in ((intents_root, "intents"), (observations_root, "observations")):
        _runtime_refresh_private_directory(directory, label)

    result_path = attempt_dir / "result.json"
    started_path = attempt_dir / "started.json"
    started = None
    if no_effect:
        no_effect_root = root / "no-effect-results"
        _runtime_refresh_private_directory(no_effect_root, "no-effect-results")
        if os.path.lexists(attempts_root):
            _runtime_refresh_private_directory(attempts_root, "attempts")
            if os.path.lexists(attempt_dir):
                _runtime_refresh_private_directory(attempt_dir, "attempt")
                if os.path.lexists(started_path) or os.path.lexists(result_path):
                    raise nonconflict.NonConflictDenied(
                        "terminal-evidence-invalid", "no-effect result conflicts with effect attempt",
                    )
        result_path = no_effect_root / f"{selected_intent}.json"
    else:
        _runtime_refresh_private_directory(attempts_root, "attempts")
        _runtime_refresh_private_directory(attempt_dir, "attempt")
    try:
        result = _load_private_receipt_json(
            result_path, max_bytes=MAX_RUNTIME_REFRESH_RECEIPT_BYTES
        )
        if not no_effect:
            started = _load_private_receipt_json(
                started_path, max_bytes=MAX_RUNTIME_REFRESH_RECEIPT_BYTES
            )
    except FileNotFoundError as exc:
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-missing", "runtime-refresh result or start receipt is absent"
        ) from exc
    if result.get("result_sha256") != result_sha256:
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-drift", "runtime-refresh result identity changed"
        )
    _verify_runtime_refresh_digest(result, "result_sha256", label="result")
    if started is not None:
        _verify_runtime_refresh_digest(started, "start_sha256", label="attempt start")
    if (
        result.get("schema_version") != 1
        or result.get("kind") != BUREAU_RUNTIME_REFRESH_RESULT_KIND
        or (started is not None and (
            started.get("schema_version") != 1
            or started.get("kind") != BUREAU_RUNTIME_REFRESH_START_KIND
        ))
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "runtime-refresh receipt contract is invalid"
        )

    status = result.get("status")
    effect_started = result.get("effect_started")
    if no_effect and (status != "already_current" or effect_started is not False):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "explicit no-effect result is not already-current success",
        )
    if status not in RUNTIME_REFRESH_RELEASABLE_STATUSES:
        raise nonconflict.NonConflictDenied(
            "owner-work-nonterminal",
            "runtime-refresh result is unclear or not explicitly terminal",
        )
    if status == "deployed" and effect_started is not True:
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "deployed runtime-refresh result is inconsistent"
        )
    if status in {"already_current", "failed"} and effect_started is not False:
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid",
            "pre-effect runtime-refresh result is inconsistent",
        )
    if status == "failed":
        if not isinstance(result.get("error"), dict):
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-invalid", "failed runtime-refresh result lacks an error"
            )
    elif "error" in result:
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid",
            "successful runtime-refresh result unexpectedly contains an error",
        )

    intent_sha256 = result.get("intent_sha256")
    if (
        not isinstance(intent_sha256, str)
        or SHA256_RE.fullmatch(intent_sha256) is None
        or (started is not None and started.get("intent_sha256") != intent_sha256)
        or (no_effect and selected_intent != intent_sha256)
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "runtime-refresh intent binding is invalid"
        )
    intent_path = intents_root / f"{intent_sha256}.json"
    try:
        intent = _load_private_receipt_json(
            intent_path, max_bytes=MAX_RUNTIME_REFRESH_RECEIPT_BYTES
        )
    except FileNotFoundError as exc:
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-missing", "runtime-refresh intent receipt is absent"
        ) from exc
    if intent.get("intent_sha256") != intent_sha256:
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-drift", "runtime-refresh intent identity changed"
        )
    _verify_runtime_refresh_digest(intent, "intent_sha256", label="intent")
    observation_sha256 = intent.get("observation_sha256")
    if (
        not isinstance(observation_sha256, str)
        or SHA256_RE.fullmatch(observation_sha256) is None
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid",
            "runtime-refresh observation binding is invalid",
        )
    observation_candidates = sorted(
        observations_root.glob(f"*-{observation_sha256[:12]}.json")
    )
    if len(observation_candidates) > 1:
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-missing",
            "runtime-refresh observation receipt is ambiguous",
        )
    observation: dict[str, Any] | None = None
    if observation_candidates:
        observation = _load_private_receipt_json(
            observation_candidates[0], max_bytes=MAX_RUNTIME_REFRESH_RECEIPT_BYTES
        )
        if observation.get("observation_sha256") != observation_sha256:
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-drift",
                "runtime-refresh observation identity changed",
            )
        _verify_runtime_refresh_digest(
            observation, "observation_sha256", label="observation"
        )
        target_payload = {
            key: observation.get(key)
            for key in (
                "repository",
                "main_commit",
                "pull_request",
                "merged_at",
                "required_checks",
                "check_summary",
                "deployed_source_commit",
                "deployed_manifest_sha256",
                "lag_commits",
            )
        }
        # Bureau includes scheduler_target_state in current target identities.
        # Historical observations predate that field; verify their original shape.
        if "scheduler_target_state" in observation:
            target_payload["scheduler_target_state"] = observation["scheduler_target_state"]
        observed_target_sha256 = hashlib.sha256(
            (_canonical_json(target_payload) + "\n").encode("utf-8")
        ).hexdigest()
        if (
            observation.get("schema_version") != 1
            or observation.get("kind") != "bureau_runtime_refresh_observation"
            or observation.get("target_sha256") != target_sha256
            or observed_target_sha256 != target_sha256
        ):
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-invalid",
                "runtime-refresh target digest is invalid",
            )
    else:
        source_precondition = intent.get("source_precondition")
        required_source_precondition_fields = {
            "schema_version",
            "policy",
            "identity_sources",
            "require_deployment_registry_identity_match",
            "registered_deployed_source_commit",
            "registered_manifest_sha256",
            "registered_registry_source_commit",
            "ancestry_verification",
            "require_target_freshness",
            "required_before",
            "fail_closed",
            "does_not_establish",
        }
        commit_fields = (
            source_precondition.get("registered_deployed_source_commit")
            if isinstance(source_precondition, dict)
            else None,
            source_precondition.get("registered_registry_source_commit")
            if isinstance(source_precondition, dict)
            else None,
        )
        if (
            not isinstance(source_precondition, dict)
            or set(source_precondition) != required_source_precondition_fields
            or source_precondition.get("schema_version") != 1
            or source_precondition.get("policy")
            != "registered-source-or-verified-target-ancestor"
            or source_precondition.get("identity_sources")
            != [
                "deployment-manifest.source_commit",
                "canonical-registry.source_commit",
            ]
            or source_precondition.get("require_deployment_registry_identity_match")
            is not True
            or source_precondition.get("ancestry_verification")
            != "git-merge-base-is-ancestor"
            or source_precondition.get("require_target_freshness") is not True
            or source_precondition.get("required_before") != ["prepare-intent", "apply"]
            or source_precondition.get("fail_closed") is not True
            or not all(
                isinstance(item, str)
                and re.fullmatch(r"[0-9a-f]{40}", item) is not None
                for item in commit_fields
            )
            or commit_fields[0] != commit_fields[1]
            or not isinstance(source_precondition.get("registered_manifest_sha256"), str)
            or SHA256_RE.fullmatch(source_precondition["registered_manifest_sha256"])
            is None
            or not isinstance(source_precondition.get("does_not_establish"), list)
            or not all(
                isinstance(item, str) and item
                for item in source_precondition["does_not_establish"]
            )
        ):
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-missing",
                "runtime-refresh observation receipt is absent and source precondition is invalid",
            )
        if (
            source_precondition.get("registered_deployed_source_commit")
            != intent.get("expected_deployed_source_commit")
            or source_precondition.get("registered_manifest_sha256")
            != intent.get("expected_manifest_sha256")
        ):
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-drift",
                "runtime-refresh source precondition differs from the verified intent",
            )

        authority_task_id = intent.get("approval_task_id")
        if not isinstance(authority_task_id, str) or not authority_task_id:
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-invalid",
                "runtime-refresh intent lacks its authority task binding",
            )

    if (
        intent.get("schema_version") != 1
        or intent.get("kind") != BUREAU_RUNTIME_REFRESH_INTENT_KIND
        or intent.get("target_sha256") != target_sha256
        or intent.get("repository") != "heimgewebe/bureau"
        or Path(str(intent.get("state_root", ""))).expanduser() != root
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "runtime-refresh intent target is invalid"
        )

    if observation is not None and (
        observation.get("repository") != intent.get("repository")
        or observation.get("main_commit") != intent.get("main_commit")
        or observation.get("pull_request") != intent.get("pull_request")
        or observation.get("merged_at") != intent.get("merged_at")
        or observation.get("required_checks") != intent.get("required_checks")
        or observation.get("deployed_source_commit")
        != intent.get("expected_deployed_source_commit")
        or observation.get("deployed_manifest_sha256")
        != intent.get("expected_manifest_sha256")
        or observation.get("status") not in {"candidate", "alert"}
        or type(observation.get("lag_commits")) is not int
        or observation.get("lag_commits") < 1
        or not isinstance(observation.get("check_summary"), dict)
        or any(
            observation["check_summary"].get(name, {}).get("state") != "success"
            for name in observation.get("required_checks", [])
        )
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid",
            "runtime-refresh observation and intent bindings differ",
        )
    main_commit = intent.get("main_commit")
    if (
        not isinstance(main_commit, str)
        or re.fullmatch(r"[0-9a-f]{40}", main_commit) is None
        or result.get("main_commit") != main_commit
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "runtime-refresh main commit binding is invalid"
        )
    pull_request = intent.get("pull_request")
    if (
        not isinstance(pull_request, dict)
        or pull_request.get("merge_commit") != main_commit
        or not isinstance(pull_request.get("number"), int)
        or isinstance(pull_request.get("number"), bool)
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "runtime-refresh merge commit binding is invalid"
        )

    if no_effect:
        if result.get("target_sha256") != target_sha256:
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-invalid", "no-effect target differs from its intent",
            )
    elif status != "already_current":
        if (
            result.get("target_sha256") != target_sha256
            or started.get("target_sha256") != target_sha256
            or started.get("main_commit") != main_commit
        ):
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-invalid",
                "runtime-refresh attempt target differs from its intent",
            )
    elif any(key in started for key in ("target_sha256", "main_commit")) and (
        started.get("target_sha256") != target_sha256
        or started.get("main_commit") != main_commit
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid",
            "already-current attempt has inconsistent optional target bindings",
        )
    if started is not None and started.get("effect_started") is not False:
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "runtime-refresh start receipt is inconsistent"
        )

    result_binding = result.get("lease_binding")
    if not isinstance(result_binding, dict) or (
        started is not None and result_binding != started.get("lease_binding")
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid",
            "runtime-refresh result and start lease bindings differ",
        )
    claimed_binding_sha256 = result_binding.get("lease_binding_sha256")
    if (
        not isinstance(claimed_binding_sha256, str)
        or SHA256_RE.fullmatch(claimed_binding_sha256) is None
        or _runtime_refresh_payload_digest(
            result_binding, "lease_binding_sha256"
        )
        != claimed_binding_sha256
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "runtime-refresh lease binding digest is invalid"
        )
    owner_id = result_binding.get("owner_id")
    task_id = result_binding.get("task_id")
    resource_keys = result_binding.get("resource_keys")
    lease_snapshots = result_binding.get("lease_snapshots")
    if (
        not isinstance(owner_id, str)
        or OWNER_RE.fullmatch(owner_id) is None
        or not isinstance(task_id, str)
        or not task_id
        or not isinstance(resource_keys, list)
        or any(not isinstance(item, str) for item in resource_keys)
        or resource_keys != sorted(set(resource_keys))
        or not isinstance(lease_snapshots, list)
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "runtime-refresh lease binding shape is invalid"
        )
    path_fields = {
        field: intent.get(field)
        for field in ("state_root", "workspace", "prefix", "bin_dir")
    }
    if any(
        not isinstance(value, str)
        or not Path(value).expanduser().is_absolute()
        or Path(value).expanduser() != Path(value).expanduser().resolve(strict=False)
        for value in path_fields.values()
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid",
            "runtime-refresh intent paths are not canonical absolute paths",
        )
    intent_resource_keys = intent.get("required_resource_keys")
    if (
        not isinstance(intent_resource_keys, list)
        or not intent_resource_keys
        or any(not isinstance(item, str) for item in intent_resource_keys)
        or intent_resource_keys != sorted(set(intent_resource_keys))
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid",
            "runtime-refresh intent resource binding is invalid",
        )
    canonical_resource_keys: list[str] = []
    for resource_key in intent_resource_keys:
        resource_kind = resource_key.split(":", 1)[0] if ":" in resource_key else ""
        if resource_kind not in {"path", "service"}:
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-invalid",
                "runtime-refresh intent contains an unsupported resource kind",
            )
        try:
            normalized_resource_key = normalize_resource_key(resource_key)
        except ValueError as exc:
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-invalid",
                "runtime-refresh intent resource binding is invalid",
            ) from exc
        if normalized_resource_key != resource_key:
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-invalid",
                "runtime-refresh intent resources are not canonical",
            )
        canonical_resource_keys.append(normalized_resource_key)
    if (
        resource_keys != canonical_resource_keys
        or Path(str(intent.get("workspace", ""))).expanduser()
        != root / "workspaces" / main_commit
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid",
            "runtime-refresh resources differ from the verified intent",
        )
    snapshots = _normalize_mutation_lease_snapshots(
        lease_snapshots, expected_owner_id=owner_id, resource_keys=resource_keys
    )
    resource_db = result_binding.get("resource_db")
    schema_version = result_binding.get("resource_db_schema_version")
    contract_version = result_binding.get("resource_lease_contract_version")
    minimum_remaining_seconds = result_binding.get("minimum_remaining_seconds")
    observed_at_unix = result_binding.get("observed_at_unix")
    required_metadata_sha256 = result_binding.get("required_metadata_sha256")
    if (
        not isinstance(resource_db, str)
        or Path(resource_db).expanduser().resolve() != RESOURCE_DB.expanduser().resolve()
        or not isinstance(schema_version, str)
        or not schema_version.isdecimal()
        or (
            contract_version != "1"
            and not (
                contract_version is None
                and "runtime_approval" not in intent
                and "approval_task_id" not in intent
                and "authority_mode" not in intent
                and schema_version == "3"
            )
        )
        or type(minimum_remaining_seconds) is not int
        or minimum_remaining_seconds < 30
        or type(observed_at_unix) is not int
        or result_binding.get("min_expires_at_unix")
        != min(item["expires_at_unix"] for item in snapshots)
        or (
            required_metadata_sha256 is not None
            and (
                not isinstance(required_metadata_sha256, str)
                or SHA256_RE.fullmatch(required_metadata_sha256) is None
            )
        )
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid",
            "runtime-refresh resource database binding is invalid",
        )
    finished_at = result.get("finished_at")
    try:
        parsed_finished = datetime.fromisoformat(str(finished_at).replace("Z", "+00:00"))
        if parsed_finished.tzinfo is None or parsed_finished.utcoffset() is None:
            raise ValueError("timezone missing")
        finished_at_unix = int(parsed_finished.timestamp())
    except (TypeError, ValueError, OverflowError) as exc:
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid",
            "runtime-refresh terminal timestamp is invalid",
        ) from exc
    started_at_unix = None
    if started is not None:
        started_at = started.get("started_at")
        try:
            parsed_started = datetime.fromisoformat(str(started_at).replace("Z", "+00:00"))
            if parsed_started.tzinfo is None or parsed_started.utcoffset() is None:
                raise ValueError("timezone missing")
            started_at_unix = int(parsed_started.timestamp())
        except (TypeError, ValueError, OverflowError) as exc:
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-invalid", "runtime-refresh start timestamp is invalid"
            ) from exc
    lease_cutoff = observed_at_unix if no_effect else started_at_unix
    if (
        observed_at_unix > lease_cutoff
        or lease_cutoff > finished_at_unix
        or any(
            snapshot["acquired_at_unix"] > lease_cutoff
            or snapshot["updated_at_unix"] > lease_cutoff
            for snapshot in snapshots
        )
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-drift",
            "runtime-refresh lease changed at or after the terminal result",
        )

    import grabowski_bureau_runtime_refresh_executor as executor
    routine = executor.reserved_executor_intent(intent)
    if routine and started is not None and "authority_task_spec" in started:
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "routine attempt includes legacy authority",
        )
    if no_effect or routine:
        _runtime_refresh_terminal_executor(result, intent, result_binding)

    if status == "deployed":
        source_identity = result.get("source_identity")
        readback = result.get("readback")
        if (
            not isinstance(source_identity, dict)
            or source_identity.get("head") != main_commit
            or source_identity.get("origin_main") != main_commit
            or source_identity.get("dirty") is not False
            or source_identity.get("detached") is not True
            or source_identity.get("root") != intent.get("workspace")
            or source_identity.get("remote_url") != intent.get("remote_url")
            or not isinstance(readback, dict)
            or readback.get("source_commit") != main_commit
            or readback.get("check_valid") is not True
            or readback.get("runtime_identity_valid") is not True
        ):
            raise nonconflict.NonConflictDenied(
                "terminal-evidence-invalid",
                "deployed runtime-refresh source or readback binding is invalid",
            )

    return {
        "terminal_evidence": {
            "kind": BUREAU_RUNTIME_REFRESH_RESULT_KIND,
            "target_sha256": target_sha256,
            "result_sha256": result_sha256,
            "status": status,
            "effect_started": effect_started,
            "intent_sha256": intent_sha256,
            "main_commit": main_commit,
            "merge_commit": pull_request["merge_commit"],
            "owner_id": owner_id,
            "task_id": task_id,
            "resource_keys": resource_keys,
            "lease_binding_sha256": claimed_binding_sha256,
            "resource_lease_contract_version": (
                contract_version if contract_version is not None else "legacy-null"
            ),
            "started_at_unix": started_at_unix,
            **({"lease_observed_at_unix": observed_at_unix} if no_effect else {}),
            "finished_at_unix": finished_at_unix,
        },
        "owner_id": owner_id,
        "resource_keys": resource_keys,
        "lease_snapshots": snapshots,
    }


def _verify_runtime_refresh_terminal_source(
    terminal_source: Mapping[str, Any],
    *,
    owner_id: str,
    resource_keys: list[str],
    expected_leases: list[dict[str, Any]],
) -> dict[str, Any]:
    material = _runtime_refresh_terminal_material(terminal_source)
    if material["owner_id"] != owner_id:
        raise PermissionError("runtime-refresh terminal evidence belongs to another owner")
    if material["resource_keys"] != resource_keys:
        raise PermissionError("runtime-refresh terminal evidence names other resources")
    if material["lease_snapshots"] != expected_leases:
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-drift",
            "runtime-refresh lease snapshots differ from the requested release",
        )
    return dict(material["terminal_evidence"])


def _runtime_refresh_terminal_pre_effect_material(
    *, target_sha256: str, intent_sha256: str, executor_task_id: str,
    outcome_receipt_sha256: str,
) -> dict[str, Any]:
    """Derive no-effect authority from the existing reserved task and native output.

    No absent file, generic failure, exit status alone, or caller-supplied output
    can authorize release. Old tasks without exact post-bind snapshots fail closed.
    """
    import grabowski_tasks as tasks
    import grabowski_task_attention as attention
    import grabowski_bureau_runtime_refresh_executor as executor

    for value in (target_sha256, intent_sha256, outcome_receipt_sha256):
        if not isinstance(value, str) or SHA256_RE.fullmatch(value) is None:
            raise ValueError("pre-effect terminal digest is invalid")
    if not isinstance(executor_task_id, str) or tasks.TASK_ID.fullmatch(executor_task_id) is None:
        raise ValueError("pre-effect executor task identity is invalid")
    unit = f"grabowski-task-{executor_task_id}-a1.service"
    owner = "runtime-refresh:" + intent_sha256[:16]
    record = tasks._row_raw(executor_task_id)
    argv = json.loads(record["argv_json"])
    request = executor.parse_executor_module_request(argv)
    intent = executor.load_bound_intent(request)
    if (
        record.get("task_id") != executor_task_id
        or record.get("unit") != unit
        or tasks._authoritative_unit(record) != unit
        or record.get("attempt") != 1
        or record.get("host") != "heim-pc"
        or record.get("cwd") != str(operator.HOME)
        or record.get("execution_backend") != "systemd-user"
        or record.get("systemd_scope") != "user"
        or record.get("resume_policy") != "never"
        or record.get("state") != "failed"
        or tasks._sha256_json(argv) != record.get("argv_sha256")
        or request.get("expected_intent_sha256") != intent_sha256
        or request.get("lease_owner") != owner
        or intent.get("target_sha256") != target_sha256
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "pre-effect executor identity differs from intent",
        )
    outcome, verified_sha, _ = attention._read_valid_outcome(
        record, expected_receipt_sha256=outcome_receipt_sha256,
        allowed_states=frozenset({"failed"}),
    )
    properties = outcome.get("observation", {}).get("properties", {})
    if (
        verified_sha != outcome_receipt_sha256
        or outcome.get("schema_version") != 2
        or properties.get("Result") != "exit-code"
        or properties.get("ActiveState") != "failed"
        or properties.get("ExecMainCode") != "1"
        or properties.get("ExecMainStatus") != "2"
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "reserved executor has no exact pre-effect exit evidence",
        )
    root = _runtime_refresh_private_root()
    if intent.get("state_root") != str(root):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "pre-effect intent state root differs",
        )
    for parent, path_names in (
        (root / "attempts", (target_sha256,)),
        (root / "no-effect-results", (intent_sha256 + ".json",)),
    ):
        if os.path.lexists(parent):
            _runtime_refresh_private_directory(parent, parent.name)
            for name in path_names:
                path = parent / name
                if parent.name == "attempts":
                    if os.path.lexists(path):
                        _runtime_refresh_private_directory(path, "attempt")
                        if any(os.path.lexists(path / item) for item in ("started.json", "result.json")):
                            raise nonconflict.NonConflictDenied(
                                "terminal-evidence-invalid", "pre-effect proof conflicts with attempt ledger",
                            )
                elif os.path.lexists(path):
                    raise nonconflict.NonConflictDenied(
                        "terminal-evidence-invalid", "pre-effect proof conflicts with no-effect result",
                    )

    output = tasks._read_local_task_output_files(record, max_lines=10)
    if (
        not isinstance(output, dict)
        or output.get("output_reader") != "local-descriptor-v1"
        or output.get("stdout_truncated") is not False
        or output.get("stderr_truncated") is not False
        or output.get("stderr", "").strip()
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "reserved executor output is incomplete or ambiguous",
        )
    lines = [json.loads(line) for line in output["stdout"].splitlines() if line.strip()]
    reason_code = None
    if len(lines) == 1:
        failure = lines[0]
        if (
            isinstance(failure, dict)
            and set(failure) == {"schema_version", "kind", "status", "error"}
            and failure.get("schema_version") == 1
            and failure.get("kind") == "grabowski_bureau_runtime_refresh_executor_failure"
            and failure.get("status") == "blocked_before_apply"
            and isinstance(failure.get("error"), str) and failure["error"]
        ):
            reason_code = "blocked_before_apply"
    elif len(lines) == 2:
        preflight, failure = lines
        if (
            isinstance(preflight, dict)
            and preflight.get("schema_version") == 1
            and preflight.get("kind") == "grabowski_bureau_runtime_refresh_execution_context_preflight"
            and preflight.get("intent_sha256") == intent_sha256
            and preflight.get("target_sha256") == target_sha256
            and preflight.get("approval_task_id") == intent.get("approval_task_id")
            and preflight.get("writable") is True
            and preflight.get("execution_context_sha256") == executor._sha256_json(
                {k: v for k, v in preflight.items() if k != "execution_context_sha256"}
            )
            and isinstance(preflight.get("task_identity"), dict)
            and preflight["task_identity"].get("task_id") == executor_task_id
            and preflight["task_identity"].get("systemd_unit") == unit
            and preflight["task_identity"].get("execution_backend") == "systemd-user"
            and preflight["task_identity"].get("task_identity_sha256") == executor._sha256_json(
                {k: v for k, v in preflight["task_identity"].items() if k != "task_identity_sha256"}
            )
            and failure == {
                "schema_version": 1, "kind": "bureau_runtime_refresh_error", "status": "blocked",
                "error": {"code": "main-drift", "message": "GitHub main changed after intent creation",
                          "details": {}},
            }
        ):
            # Bureau's native main-drift check precedes the attempt and authority
            # consumption. Require the exact original authority to remain current.
            routine = executor.reserved_executor_intent(intent)
            authority = (executor.reserved_executor_contract() if routine
                         else executor.validate_authority_execution_contract(intent))
            if (
                (preflight.get("authority_mode") == "reserved_executor" if routine else (
                    preflight.get("authority_revision") == authority["revision"]
                    and preflight.get("authority_spec_sha256") == authority["spec_sha256"]
                ))
                and preflight.get("execution_contract_sha256") == authority["execution_contract_sha256"]
            ):
                reason_code = "main-drift"
    if reason_code is None:
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "terminal executor output does not prove a native pre-effect failure",
        )

    launcher = json.loads(record["launcher_json"])
    binding = launcher.get("runtime_refresh_executor_lease_binding")
    keys = intent.get("required_resource_keys")
    if (
        not isinstance(binding, dict)
        or not isinstance(keys, list) or not keys
        or keys != normalize_resource_keys(keys)
        or binding.get("schema_version") != 1
        or binding.get("kind") != "grabowski_bureau_runtime_refresh_prelaunch_lease_binding"
        or binding.get("intent_sha256") != intent_sha256
        or binding.get("executor_unit") != unit
        or binding.get("resource_count") != len(keys)
        or binding.get("resource_keys_sha256") != tasks._sha256_json(keys)
        or binding.get("evidence_sha256") != tasks._sha256_json(
            {k: v for k, v in binding.items() if k != "evidence_sha256"}
        )
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-invalid", "pre-effect executor lease evidence is invalid",
        )
    snapshots = _normalize_mutation_lease_snapshots(
        binding.get("bound_leases"), expected_owner_id=owner, resource_keys=keys,
    )
    observed_at = outcome.get("observed_at_unix")
    if type(observed_at) is not int or any(
        item["updated_at_unix"] > observed_at for item in snapshots
    ):
        raise nonconflict.NonConflictDenied(
            "terminal-evidence-drift", "pre-effect executor lease timestamps differ from terminal outcome",
        )
    return {
        "owner_id": owner,
        "resource_keys": keys,
        "lease_snapshots": snapshots,
        "terminal_evidence": {
            "kind": "grabowski_runtime_refresh_pre_effect_terminal",
            "target_sha256": target_sha256,
            "intent_sha256": intent_sha256,
            "executor_task_id": executor_task_id,
            "outcome_receipt_sha256": outcome_receipt_sha256,
            "reason_code": reason_code,
            "effect_started": False,
            "lease_evidence_sha256": binding["evidence_sha256"],
        },
    }


def release_runtime_refresh_terminal_leases(
    *, target_sha256: str, result_sha256: str | None = None, intent_sha256: str | None = None,
    executor_task_id: str | None = None, outcome_receipt_sha256: str | None = None,
) -> dict[str, Any]:
    if executor_task_id is not None or outcome_receipt_sha256 is not None:
        if result_sha256 is not None or None in (intent_sha256, executor_task_id, outcome_receipt_sha256):
            raise ValueError("choose exact result or exact terminal executor, not both")
        material = _runtime_refresh_terminal_pre_effect_material(
            target_sha256=target_sha256, intent_sha256=intent_sha256,
            executor_task_id=executor_task_id, outcome_receipt_sha256=outcome_receipt_sha256,
        )
        return _reconcile_verified_leases(
            owner=material["owner_id"], keys=material["resource_keys"],
            snapshots=material["lease_snapshots"], terminal_evidence=material["terminal_evidence"],
        )
    terminal_source = {
        "kind": BUREAU_RUNTIME_REFRESH_RESULT_KIND,
        "target_sha256": target_sha256,
        "result_sha256": result_sha256,
    }
    if intent_sha256 is not None:
        terminal_source["intent_sha256"] = intent_sha256
    material = _runtime_refresh_terminal_material(terminal_source)
    return _reconcile_verified_leases(
        owner=material["owner_id"],
        keys=material["resource_keys"],
        snapshots=material["lease_snapshots"],
        terminal_evidence=material["terminal_evidence"],
    )

def _verify_terminal_source(
    terminal_source: Any,
    *,
    owner_id: str,
    resource_keys: list[str],
    expected_leases: list[dict[str, Any]],
) -> dict[str, Any]:
    if not isinstance(terminal_source, dict):
        raise ValueError("terminal_source must be an object")
    kind = terminal_source.get("kind")
    if kind == "agent_workspace_close":
        return _verify_workspace_terminal_source(
            terminal_source,
            owner_id=owner_id,
            resource_keys=resource_keys,
            expected_leases=expected_leases,
        )
    if kind == "durable_task_outcome":
        return _verify_task_terminal_source(
            terminal_source,
            owner_id=owner_id,
            resource_keys=resource_keys,
            expected_leases=expected_leases,
        )
    if kind == BUREAU_RUNTIME_REFRESH_RESULT_KIND:
        return _verify_runtime_refresh_terminal_source(
            terminal_source,
            owner_id=owner_id,
            resource_keys=resource_keys,
            expected_leases=expected_leases,
        )
    raise nonconflict.NonConflictDenied(
        "unsupported-terminal-source",
        "terminal_source kind must be agent_workspace_close, durable_task_outcome, or bureau_runtime_refresh_result",
    )


def _reconcile_verified_leases(
    *,
    owner: str,
    keys: list[str],
    snapshots: list[dict[str, Any]],
    terminal_evidence: dict[str, Any],
) -> dict[str, Any]:
    expected_by_key = {item["resource_key"]: item for item in snapshots}
    released: list[dict[str, Any]] = []
    retained: list[dict[str, Any]] = []
    now = _now()
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            placeholders = ",".join("?" for _ in keys)
            rows = connection.execute(
                f"SELECT * FROM leases WHERE resource_key IN ({placeholders})", list(keys)
            ).fetchall()
            existing_by_key = {row["resource_key"]: row for row in rows}

            for key in keys:
                row = existing_by_key.get(key)
                if row is None:
                    retained.append({"resource_key": key, "reason": "already_absent"})
                    continue
                live = _release_lease_snapshot(row)
                if live["owner_id"] != owner:
                    retained.append({"resource_key": key, "reason": "owner_changed"})
                    continue
                if live != expected_by_key[key]:
                    retained.append({"resource_key": key, "reason": "lease_snapshot_changed"})
                    continue
                connection.execute(
                    "DELETE FROM leases WHERE resource_key=? AND owner_id=?",
                    (key, owner),
                )
                released.append(live)
            connection.commit()
        except Exception:
            connection.rollback()
            raise
    state = "complete" if len(released) == len(keys) else ("partial" if released else "no_change")
    core = {
        "schema_version": OBSOLETE_PATH_RELEASE_SCHEMA_VERSION,
        "kind": OBSOLETE_PATH_RELEASE_KIND,
        "state": state,
        "owner_id": owner,
        "resource_keys": keys,
        "expected_leases": snapshots,
        "terminal_evidence": terminal_evidence,
        "released": released,
        "retained": retained,
        "reconciled_at_unix": now,
        "does_not_establish": RECONCILIATION_NON_CLAIMS,
    }
    return {**core, "receipt_sha256": hashlib.sha256(
        _canonical_json(core).encode("utf-8")
    ).hexdigest()}



def _reconcile_verified_path_leases(
    *,
    owner: str,
    keys: list[str],
    snapshots: list[dict[str, Any]],
    terminal_evidence: dict[str, Any],
) -> dict[str, Any]:
    """Compatibility seam for the path-only reconciliation contract."""
    return _reconcile_verified_leases(
        owner=owner,
        keys=keys,
        snapshots=snapshots,
        terminal_evidence=terminal_evidence,
    )

def reconcile_obsolete_path_leases(
    *,
    owner_id: str,
    resource_keys: Iterable[str],
    expected_leases: Any,
    terminal_source: Any,
) -> dict[str, Any]:
    owner = _owner(owner_id)
    keys = normalize_resource_keys(resource_keys)
    if any(not key.startswith("path:") for key in keys):
        raise ValueError("obsolete lease reconciliation accepts exact path leases only")
    snapshots = _normalize_expected_lease_snapshots(
        expected_leases, owner_id=owner, resource_keys=keys
    )
    if not isinstance(terminal_source, dict):
        raise ValueError("terminal_source must be an object")
    if terminal_source.get("kind") == "agent_workspace_close":
        import grabowski_agent_workspace as workspace

        workspace_id = terminal_source.get("workspace_id")
        if not isinstance(workspace_id, str) or not workspace_id:
            raise ValueError("workspace_id is invalid")
        with workspace._lock(workspace_id):
            terminal_evidence = _verify_terminal_source(
                terminal_source,
                owner_id=owner,
                resource_keys=keys,
                expected_leases=snapshots,
            )
            return _reconcile_verified_path_leases(
                owner=owner,
                keys=keys,
                snapshots=snapshots,
                terminal_evidence=terminal_evidence,
            )
    terminal_evidence = _verify_terminal_source(
        terminal_source,
        owner_id=owner,
        resource_keys=keys,
        expected_leases=snapshots,
    )
    return _reconcile_verified_path_leases(
        owner=owner,
        keys=keys,
        snapshots=snapshots,
        terminal_evidence=terminal_evidence,
    )


def assess_nonconflict(
    *,
    blocked_resource_key: str,
    requesting_owner: str,
    resource_keys: Iterable[str],
    purpose: str,
    requested_scope: dict[str, Any],
    requested_scope_complete: bool,
    proof_ttl_seconds: int = nonconflict.MAX_PROOF_TTL_SECONDS,
) -> dict[str, Any]:
    blocked_key = normalize_resource_key(blocked_resource_key)
    owner = _owner(requesting_owner)
    if not blocked_key.startswith("repo:"):
        now = _now()
        with closing(_database()) as connection, connection:
            row = connection.execute(
                "SELECT * FROM leases WHERE resource_key=?", (blocked_key,)
            ).fetchone()
        if blocked_key.startswith("path:"):
            if row is None or row["expires_at_unix"] <= now:
                return {
                    "blocked_resource_key": blocked_key,
                    "requesting_owner": owner,
                    "decision": "deny",
                    "code": "blocked-path-lease-absent-or-expired",
                    "blocker_type": "exact_path_lease",
                    "requires_atomic_revalidation": False,
                    "recommended_next_action": "inspect the live lease and acquire normally",
                }
            return {
                "blocked_resource_key": blocked_key,
                "requesting_owner": owner,
                "decision": "deny",
                "code": "exact-path-owner-release-required",
                "blocker_type": "exact_path_lease",
                "blocked_lease": _release_lease_snapshot(row),
                "requires_atomic_revalidation": True,
                "recommended_next_action": "use grabowski_resource_reconcile_obsolete_path_leases only with authoritative terminal evidence and the unchanged lease snapshot",
                "does_not_establish": RECONCILIATION_NON_CLAIMS,
            }
        return {
            "blocked_resource_key": blocked_key,
            "requesting_owner": owner,
            "decision": "deny",
            "code": "unsupported-blocker-type",
            "blocker_type": blocked_key.split(":", 1)[0],
            "requires_atomic_revalidation": False,
            "recommended_next_action": "inspect the blocker and use its owner-specific lifecycle",
        }
    keys = normalize_resource_keys(resource_keys)
    lease_purpose = _purpose(purpose)
    if requested_scope_complete is not True:
        raise nonconflict.NonConflictDenied(
            "requested-scope-unattested",
            "requesting owner did not attest that the scope manifest is complete",
        )
    normalized_scope = nonconflict.normalize_scope_manifest(requested_scope)
    now = _now()
    with closing(_database()) as connection, connection:
        row = connection.execute(
            "SELECT * FROM leases WHERE resource_key=?", (blocked_key,)
        ).fetchone()
        if row is None or row["expires_at_unix"] <= now:
            raise ValueError("blocking repository lease is absent or expired")
        blocker_metadata = _row_metadata(row)
        if blocker_metadata.get("lease_mode") == "emergency-recovery":
            raise nonconflict.NonConflictDenied(
                "emergency-recovery",
                "emergency recovery repository leases cannot be bypassed",
            )
        existing_scope = _scope_manifest_from_metadata(blocker_metadata, required=True)
        if existing_scope["repository"] != blocked_key.split(":", 1)[1]:
            raise nonconflict.NonConflictDenied(
                "blocking-scope-repository-mismatch",
                "blocking repository lease scope does not match its resource key",
            )
        normalized_scope = nonconflict.validate_resource_scope_binding(keys, normalized_scope)
        proof = nonconflict.create_nonconflict_proof(
            blocked_lease=row,
            existing_scope=existing_scope,
            requesting_owner=owner,
            resource_keys=keys,
            purpose=lease_purpose,
            requested_scope=normalized_scope,
            requested_scope_complete=True,
            proof_ttl_seconds=proof_ttl_seconds,
            now=now,
        )
    return {
        "blocked_resource_key": blocked_key,
        "requesting_owner": owner,
        "proof": proof,
        "decision": "allow",
        "requires_atomic_revalidation": True,
    }


def _bureau_metadata_phase(row: sqlite3.Row) -> str | None:
    try:
        value = json.loads(row["metadata_json"])
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(value, dict):
        return None
    phase = value.get("bureau_phase")
    return phase if isinstance(phase, str) else None


def _check_bureau_semantic_conflicts(
    connection: sqlite3.Connection,
    *,
    keys: list[str],
    owner: str,
    now: int,
    bureau_contract: dict[str, Any] | None,
) -> None:
    if bureau_contract is None:
        return
    incoming_phase = bureau_contract["phase"]
    incoming_global_recovery = (
        incoming_phase == "emergency-recovery"
        and bureau_leases.BROAD_BUREAU_REPOSITORY_KEY in keys
    )
    rows = connection.execute(
        "SELECT * FROM leases WHERE expires_at_unix>? ORDER BY resource_key",
        (now,),
    ).fetchall()
    nonrenewable_effect_keys = {
        bureau_leases.BROAD_BUREAU_REPOSITORY_KEY,
        bureau_leases.BUREAU_MERGE_GATE_KEY,
        bureau_leases.BUREAU_WORKTREE_ADMIN_KEY,
    }
    for row in rows:
        existing_key = row["resource_key"]
        if not bureau_leases.is_bureau_resource_key(existing_key):
            continue
        same_owner = row["owner_id"] == owner
        existing_global_recovery = (
            existing_key == bureau_leases.BROAD_BUREAU_REPOSITORY_KEY
            and _bureau_metadata_phase(row) == "emergency-recovery"
        )
        if incoming_global_recovery or existing_global_recovery:
            raise ResourceConflict(
                existing_key,
                row["owner_id"],
                row["expires_at_unix"],
            )
        if (
            same_owner
            and existing_key in keys
            and existing_key in nonrenewable_effect_keys
        ):
            raise ResourceConflict(
                existing_key,
                row["owner_id"],
                row["expires_at_unix"],
            )


def _merge_guard_repository_from_row(row: sqlite3.Row) -> str | None:
    metadata = _row_metadata(row)
    guard = metadata.get("merge_guard")
    if not isinstance(guard, dict):
        return None
    repository = guard.get("local_resource_repository")
    if not isinstance(repository, str):
        return None
    normalized = Path(repository).expanduser()
    if not normalized.is_absolute():
        return None
    return os.path.normpath(str(normalized))


def _absolute_paths_overlap(left: str, right: str) -> bool:
    try:
        common = os.path.commonpath([left, right])
    except ValueError:
        return False
    return common == left or common == right


# Keep atomic merge scope capacity aligned with the signed first-party reviewer.
# Generated release PRs may have thousands of paths; byte budgets still apply.
from grabowski_pr_diff import (
    LOCAL_PR_MAX_CHANGED_PATHS, LOCAL_PR_MAX_CHANGED_PATH_BYTES,
    LOCAL_PR_MAX_SINGLE_PATH_BYTES,
)

_MERGE_GUARD_MAX_CHANGED_PATHS = LOCAL_PR_MAX_CHANGED_PATHS
_MERGE_GUARD_MAX_CHANGED_PATH_BYTES = LOCAL_PR_MAX_CHANGED_PATH_BYTES
_MERGE_GUARD_MAX_SINGLE_CHANGED_PATH_BYTES = LOCAL_PR_MAX_SINGLE_PATH_BYTES
_MERGE_GUARD_EXACT_METADATA_MAX_PATHS = 128
_MERGE_GUARD_EXACT_METADATA_MAX_BYTES = 8 * 1024


def _normalize_merge_guard_changed_paths(
    values: Iterable[str], *, repository: str
) -> list[str]:
    if isinstance(values, (str, bytes)):
        raise ValueError("merge guard changed_paths must be a list")
    normalized: list[str] = []
    for raw in values:
        if not isinstance(raw, str) or not raw or "\x00" in raw:
            raise ValueError("merge guard changed path is invalid")
        if len(raw.encode("utf-8")) > _MERGE_GUARD_MAX_SINGLE_CHANGED_PATH_BYTES:
            raise ValueError("merge guard changed path exceeds byte limit")
        candidate = Path(raw).expanduser()
        if not candidate.is_absolute():
            raise ValueError("merge guard changed paths must be absolute")
        path = os.path.normpath(str(candidate))
        try:
            within = os.path.commonpath([path, repository]) == repository
        except ValueError:
            within = False
        if not within or path == repository:
            raise ValueError("merge guard changed path must be inside repository")
        normalized.append(path)
    result = sorted(set(normalized))
    if not result:
        raise ValueError("merge guard changed_paths may not be empty")
    if len(result) > _MERGE_GUARD_MAX_CHANGED_PATHS:
        raise ValueError("merge guard changed_paths exceeds entry limit")
    if len(_canonical_json(result).encode("utf-8")) > (
        _MERGE_GUARD_MAX_CHANGED_PATH_BYTES
    ):
        raise ValueError("merge guard changed_paths exceeds byte limit")
    return result


def _merge_guard_relative_paths(
    values: Iterable[str], *, repository: str
) -> list[str]:
    absolute = _normalize_merge_guard_changed_paths(values, repository=repository)
    relative: list[str] = []
    for path in absolute:
        value = os.path.relpath(path, repository)
        if value in {"", "."} or value.startswith("../") or value == "..":
            raise ValueError("merge guard changed path must remain inside repository")
        relative.append(value)
    result = sorted(set(relative))
    if len(_canonical_json(result).encode("utf-8")) > (
        _MERGE_GUARD_MAX_CHANGED_PATH_BYTES
    ):
        raise ValueError("merge guard changed_paths exceeds byte limit")
    return result


def _merge_guard_changed_paths_from_row(
    row: sqlite3.Row, *, repository: str
) -> list[str] | None:
    metadata = _row_metadata(row)
    guard = metadata.get("merge_guard")
    if not isinstance(guard, dict):
        return None
    mode = guard.get("local_changed_paths_mode")
    if mode == "repository_wide":
        count = guard.get("local_changed_path_count")
        digest = guard.get("local_changed_paths_sha256")
        if (
            isinstance(count, bool)
            or not isinstance(count, int)
            or not 1 <= count <= _MERGE_GUARD_MAX_CHANGED_PATHS
            or not isinstance(digest, str)
            or SHA256_RE.fullmatch(digest) is None
            or "local_changed_paths" in guard
        ):
            return None
        return [os.path.normpath(repository)]
    if mode not in {None, "exact"}:
        return None
    values = guard.get("local_changed_paths")
    if not isinstance(values, list):
        return None
    absolute: list[str] = []
    for raw in values:
        if (
            not isinstance(raw, str)
            or not raw
            or raw.startswith("/")
            or "\x00" in raw
            or any(part in {"", ".", ".."} for part in raw.split("/"))
        ):
            return None
        absolute.append(os.path.normpath(os.path.join(repository, raw)))
    try:
        normalized = _normalize_merge_guard_changed_paths(
            absolute, repository=repository
        )
    except ValueError:
        return None
    try:
        if _merge_guard_relative_paths(normalized, repository=repository) != sorted(values):
            return None
    except ValueError:
        return None
    return normalized


def _resource_path_value(resource_key: str) -> str | None:
    if not resource_key.startswith("path:"):
        return None
    return resource_key.split(":", 1)[1]


def _repository_resource_scope(
    resource_key: str, *, repository: str
) -> dict[str, str | None] | None:
    canonical_repository = os.path.normpath(repository)
    prefix = f"repo:{canonical_repository}"
    if resource_key == prefix:
        return {
            "repository": canonical_repository,
            "scope_kind": "repository",
            "scope_value": None,
        }
    for marker, scope_kind in ((":branch:", "branch"), (":operation:", "operation")):
        scoped_prefix = prefix + marker
        if not resource_key.startswith(scoped_prefix):
            continue
        scope_value = resource_key[len(scoped_prefix) :]
        return {
            "repository": canonical_repository,
            "scope_kind": scope_kind if scope_value else "invalid",
            "scope_value": scope_value or None,
        }
    return None


def _normalize_operation_scope_strings(values: Any, *, label: str) -> list[str]:
    if not isinstance(values, list):
        raise ValueError(f"operation_scope.{label} must be a list")
    normalized: list[str] = []
    for value in values:
        if (
            not isinstance(value, str)
            or not value
            or value != value.strip()
            or "\x00" in value
            or len(value.encode("utf-8")) > 1024
        ):
            raise ValueError(f"operation_scope.{label} contains an invalid value")
        normalized.append(value)
    result = sorted(set(normalized))
    if len(result) > 32:
        raise ValueError(f"operation_scope.{label} exceeds entry limit")
    return result


def _normalize_operation_scope_pull_requests(values: Any) -> list[int]:
    if not isinstance(values, list):
        raise ValueError("operation_scope.pull_requests must be a list")
    normalized: list[int] = []
    for value in values:
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < 1
            or value > 2_147_483_647
        ):
            raise ValueError("operation_scope.pull_requests contains an invalid value")
        normalized.append(value)
    result = sorted(set(normalized))
    if len(result) > 32:
        raise ValueError("operation_scope.pull_requests exceeds entry limit")
    return result


def normalize_operation_scope(value: Any) -> dict[str, Any]:
    """Normalize one exact self-scoped repository operation contract.

    Only the two named publication operation classes can establish merge
    non-conflict. Other classes remain machine-readable but fail closed.
    """
    if not isinstance(value, dict):
        raise ValueError("operation_scope must be an object")
    expected = {
        "schema_version",
        "effect_class",
        "operation_class",
        "repository",
        "resource_key",
        "branches",
        "pull_requests",
        "scope_complete",
    }
    if set(value) != expected:
        raise ValueError("operation_scope fields are invalid")
    if value.get("schema_version") != OPERATION_SCOPE_SCHEMA_VERSION:
        raise ValueError("operation_scope schema_version is unsupported")
    effect_class = value.get("effect_class")
    operation_class = value.get("operation_class")
    if effect_class not in OPERATION_SCOPE_EFFECT_CLASSES:
        raise ValueError("operation_scope effect_class is invalid")
    if operation_class not in OPERATION_SCOPE_CLASS_BY_EFFECT[effect_class]:
        raise ValueError("operation_scope operation_class does not match effect_class")
    repository_value = value.get("repository")
    if not isinstance(repository_value, str):
        raise ValueError("operation_scope repository must be text")
    repository_path = Path(repository_value).expanduser()
    if not repository_path.is_absolute():
        raise ValueError("operation_scope repository must be absolute")
    repository = os.path.normpath(str(repository_path))
    resource_key = normalize_resource_key(value.get("resource_key"))
    resource_scope = _repository_resource_scope(resource_key, repository=repository)
    if (
        resource_scope is None
        or resource_scope["scope_kind"] != "operation"
        or resource_scope["repository"] != repository
    ):
        raise ValueError(
            "operation_scope resource_key must be an operation-scoped repository key"
        )
    branches = _normalize_operation_scope_strings(
        value.get("branches"), label="branches"
    )
    pull_requests = _normalize_operation_scope_pull_requests(
        value.get("pull_requests")
    )
    scope_complete = value.get("scope_complete")
    if not isinstance(scope_complete, bool):
        raise ValueError("operation_scope.scope_complete must be boolean")
    scope_value = str(resource_scope["scope_value"] or "")
    if effect_class == "publication":
        if scope_complete is not True:
            raise ValueError("publication operation_scope must be complete")
        expected_prefix = PUBLICATION_OPERATION_PREFIX_BY_CLASS[operation_class]
        if not (
            scope_value == expected_prefix
            or scope_value.startswith(expected_prefix + ":")
        ):
            raise ValueError(
                "publication operation_scope does not match the operation resource class"
            )
        if operation_class == "push":
            if not branches or pull_requests:
                raise ValueError(
                    "push operation_scope requires branches and forbids pull_requests"
                )
        elif not branches and not pull_requests:
            raise ValueError(
                "pr-publication operation_scope requires a branch or pull request"
            )
    elif branches or pull_requests:
        raise ValueError(
            "non-publication operation_scope may not declare publication scope"
        )
    return {
        "schema_version": OPERATION_SCOPE_SCHEMA_VERSION,
        "effect_class": effect_class,
        "operation_class": operation_class,
        "repository": repository,
        "resource_key": resource_key,
        "branches": branches,
        "pull_requests": pull_requests,
        "scope_complete": scope_complete,
    }


def operation_scope_contract(
    resource_key: str,
    *,
    repository: str,
    effect_class: str,
    operation_class: str,
    branches: Iterable[str] = (),
    pull_requests: Iterable[int] = (),
    scope_complete: bool = True,
) -> dict[str, Any]:
    """Build one canonical operation-scope contract for lease metadata."""
    return normalize_operation_scope(
        {
            "schema_version": OPERATION_SCOPE_SCHEMA_VERSION,
            "effect_class": effect_class,
            "operation_class": operation_class,
            "repository": repository,
            "resource_key": resource_key,
            "branches": list(branches),
            "pull_requests": list(pull_requests),
            "scope_complete": scope_complete,
        }
    )


def _operation_scope_from_metadata(
    metadata: dict[str, Any],
    *,
    resource_key: str,
    repository: str,
) -> dict[str, Any] | None:
    value = metadata.get(OPERATION_SCOPE_METADATA_KEY)
    if value is None:
        return None
    try:
        normalized = normalize_operation_scope(value)
    except ValueError:
        return None
    if (
        normalized["resource_key"] != resource_key
        or normalized["repository"] != repository
    ):
        return None
    return normalized


def _merge_guard_pull_request(metadata: dict[str, Any]) -> int | None:
    guard = metadata.get("merge_guard")
    if not isinstance(guard, dict):
        return None
    value = guard.get("pull_request")
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        return None
    return value


def _operation_merge_nonconflict_evidence(
    metadata: dict[str, Any],
    *,
    resource_key: str,
    repository: str,
    guarded_branches: set[str],
    merge_pull_request: int | None,
) -> dict[str, Any] | None:
    operation_scope = _operation_scope_from_metadata(
        metadata,
        resource_key=resource_key,
        repository=repository,
    )
    if (
        operation_scope is None
        or operation_scope["effect_class"] != "publication"
        or operation_scope["scope_complete"] is not True
    ):
        return None
    operation_branches = list(operation_scope["branches"])
    operation_pull_requests = list(operation_scope["pull_requests"])
    branch_overlap = sorted(set(operation_branches).intersection(guarded_branches))
    pull_request_overlap = (
        []
        if merge_pull_request is None
        else [
            item
            for item in operation_pull_requests
            if item == merge_pull_request
        ]
    )
    if branch_overlap or pull_request_overlap:
        return None
    if operation_pull_requests and merge_pull_request is None:
        return None
    material = {
        "schema_version": 1,
        "kind": "grabowski_operation_merge_nonconflict",
        "decision": "allow",
        "reason": "complete-publication-scope-disjoint",
        "resource_key": resource_key,
        "effect_class": operation_scope["effect_class"],
        "operation_class": operation_scope["operation_class"],
        "operation_branches": operation_branches,
        "operation_pull_requests": operation_pull_requests,
        "guarded_branches": sorted(guarded_branches),
        "guarded_pull_request": merge_pull_request,
        "branch_overlap": branch_overlap,
        "pull_request_overlap": pull_request_overlap,
        "operation_scope_sha256": hashlib.sha256(
            _canonical_json(operation_scope).encode("utf-8")
        ).hexdigest(),
    }
    return {
        **material,
        "evidence_sha256": hashlib.sha256(
            _canonical_json(material).encode("utf-8")
        ).hexdigest(),
    }


def _merge_guard_branch_names(metadata: dict[str, Any]) -> set[str] | None:
    guard = metadata.get("merge_guard")
    if not isinstance(guard, dict):
        return None
    names: set[str] = set()
    for field in ("base_branch", "head_branch"):
        value = guard.get(field)
        if (
            not isinstance(value, str)
            or not value
            or "\x00" in value
            or len(value.encode("utf-8")) > 1024
        ):
            return None
        names.add(value)
    return names


def _merge_guard_effect_resource_keys(
    metadata: dict[str, Any],
) -> set[str] | None:
    guard = metadata.get("merge_guard")
    if not isinstance(guard, dict):
        return None
    raw_keys = guard.get("effect_resource_keys")
    expected_sha256 = guard.get("effect_resource_keys_sha256")
    if not isinstance(raw_keys, list) or any(
        not isinstance(item, str) for item in raw_keys
    ):
        return None
    try:
        normalized = normalize_resource_keys(raw_keys)
    except ValueError:
        return None
    if normalized != raw_keys:
        return None
    observed_sha256 = hashlib.sha256(
        _canonical_json(normalized).encode("utf-8")
    ).hexdigest()
    if expected_sha256 != observed_sha256:
        return None
    return set(normalized)


def _repository_resource_overlaps_merge_guard(
    resource_key: str,
    *,
    repository: str,
    guarded_branches: set[str] | None,
) -> bool:
    scope = _repository_resource_scope(resource_key, repository=repository)
    if scope is None or scope["repository"] != repository:
        return False
    if scope["scope_kind"] == "branch" and guarded_branches is not None:
        return scope["scope_value"] in guarded_branches
    return True


def _scope_path_values(scope: dict[str, Any] | None) -> list[str]:
    if scope is None:
        return []
    return sorted(set(scope.get("paths", []) + scope.get("generated_artifacts", [])))


def _paths_overlap_any(paths: Iterable[str], changed_paths: Iterable[str]) -> bool:
    return any(
        _absolute_paths_overlap(path, changed)
        for path in paths
        for changed in changed_paths
    )


def _check_active_merge_guard_conflicts(
    connection: sqlite3.Connection,
    *,
    keys: list[str],
    metadata: dict[str, Any],
    now: int,
) -> list[dict[str, Any]]:
    requested_scope = _scope_manifest_from_metadata(metadata, required=False)
    requested_paths = [
        path for key in keys if (path := _resource_path_value(key)) is not None
    ]
    requested_paths.extend(_scope_path_values(requested_scope))
    rows = connection.execute(
        "SELECT * FROM leases WHERE resource_key LIKE 'gate:github-merge:%' "
        "AND expires_at_unix>? ORDER BY resource_key",
        (now,),
    ).fetchall()
    nonconflicts: list[dict[str, Any]] = []
    for row in rows:
        repository = _merge_guard_repository_from_row(row)
        row_metadata = _row_metadata(row)
        _, observed_metadata_sha256 = _metadata(row_metadata)
        if row["metadata_sha256"] != observed_metadata_sha256:
            raise ResourceConflict(
                row["resource_key"], row["owner_id"], row["expires_at_unix"]
            )
        # Global effects and metadata integrity matter for every active guard.
        # Repository-specific detail is validated only when work targets its repo.
        effect_resource_keys = _merge_guard_effect_resource_keys(row_metadata)
        if repository is None or effect_resource_keys is None:
            raise ResourceConflict(
                row["resource_key"], row["owner_id"], row["expires_at_unix"]
            )
        if set(keys).intersection(effect_resource_keys):
            raise ResourceConflict(
                row["resource_key"], row["owner_id"], row["expires_at_unix"]
            )
        requested_repo_scopes = [
            scope
            for key in keys
            if (
                scope := _repository_resource_scope(
                    key, repository=repository
                )
            )
            is not None
        ]
        repo_scope_same_repository = bool(requested_repo_scopes)
        same_repository = (
            repo_scope_same_repository
            or (
                requested_scope is not None
                and requested_scope["repository"] == repository
            )
            or any(
                _path_is_within_repository(f"path:{path}", repository)
                for path in requested_paths
            )
        )
        if not same_repository:
            continue
        changed_paths = _merge_guard_changed_paths_from_row(
            row, repository=repository
        )
        guarded_branches = _merge_guard_branch_names(row_metadata)
        if changed_paths is None or guarded_branches is None:
            raise ResourceConflict(
                row["resource_key"], row["owner_id"], row["expires_at_unix"]
            )
        repo_scope_overlap = False
        merge_pull_request = _merge_guard_pull_request(row_metadata)
        for key in keys:
            if not key.startswith("repo:"):
                continue
            key_scope = _repository_resource_scope(key, repository=repository)
            if key_scope is not None and key_scope["scope_kind"] == "operation":
                proof = _operation_merge_nonconflict_evidence(
                    metadata,
                    resource_key=key,
                    repository=repository,
                    guarded_branches=guarded_branches,
                    merge_pull_request=merge_pull_request,
                )
                if proof is not None:
                    nonconflicts.append(
                        {
                            **proof,
                            "direction": "late-operation-to-active-merge",
                            "merge_guard_resource_key": row["resource_key"],
                            "merge_guard_owner_id": row["owner_id"],
                            "merge_guard_metadata_sha256": row["metadata_sha256"],
                        }
                    )
                    continue
                repo_scope_overlap = True
                continue
            if _repository_resource_overlaps_merge_guard(
                key,
                repository=repository,
                guarded_branches=guarded_branches,
            ):
                repo_scope_overlap = True
        path_overlap = _paths_overlap_any(requested_paths, changed_paths)
        scope_mutating = (
            requested_scope is not None
            and bool(set(requested_scope.get("effects", [])) - {"read"})
        )
        scope_without_paths = (
            requested_scope is not None
            and requested_scope["repository"] == repository
            and not _scope_path_values(requested_scope)
            and scope_mutating
        )
        scope_unattested_mutation = (
            requested_scope is not None
            and requested_scope["repository"] == repository
            and scope_mutating
            and metadata.get("scope_manifest_complete") is not True
        )
        if (
            repo_scope_overlap
            or path_overlap
            or scope_without_paths
            or scope_unattested_mutation
        ):
            raise ResourceConflict(
                row["resource_key"], row["owner_id"], row["expires_at_unix"]
            )
    return nonconflicts




def _task_identifier(value: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{24}", value) is None:
        raise ValueError("task_id must be 24 lowercase hex characters")
    return value


def _task_lease_owner(task_id: str, owner_id: str) -> str:
    identifier = _task_identifier(task_id)
    owner = _owner(owner_id)
    if owner != f"task:{identifier}":
        raise ValueError("task lease owner does not match task_id")
    return owner


def _optional_resource_keys(values: Iterable[str]) -> list[str]:
    if isinstance(values, (str, bytes)):
        raise ValueError("resource_keys must be a list")
    raw = list(values)
    if not raw:
        return []
    return normalize_resource_keys(raw)


def _task_terminalization_public(
    row: sqlite3.Row | dict[str, Any], *, include_projection: bool = False
) -> dict[str, Any]:
    record = dict(row)
    result: dict[str, Any] = {
        "schema_version": TASK_TERMINALIZATION_SCHEMA_VERSION,
        "kind": TASK_TERMINALIZATION_KIND,
        "task_id": record["task_id"],
        "attempt": int(record["attempt"]),
        "lease_owner_id": record["lease_owner_id"],
        "terminal_state": record["terminal_state"],
        "phase": record["phase"],
        "task_projection_sha256": record["task_projection_sha256"],
        "requested_resource_keys": json.loads(record["requested_resource_keys_json"]),
        "requested_resource_keys_sha256": record["requested_resource_keys_sha256"],
        "prior_leases": json.loads(record["prior_leases_json"]),
        "prior_leases_sha256": record["prior_leases_sha256"],
        "revoked_resource_keys": json.loads(record["revoked_resource_keys_json"]),
        "missing_resource_keys": json.loads(record["missing_resource_keys_json"]),
        "observation_sha256": record["observation_sha256"],
        "prepared_at_unix": int(record["prepared_at_unix"]),
        "leases_revoked_at_unix": int(record["leases_revoked_at_unix"]),
        "projected_at_unix": (
            None if record["projected_at_unix"] is None else int(record["projected_at_unix"])
        ),
        "lifecycle_receipt_sha256": record["lifecycle_receipt_sha256"],
        "recovery_status": record["recovery_status"],
        "transition_sha256": record["transition_sha256"],
    }
    if include_projection:
        result["task_projection"] = json.loads(record["task_projection_json"])
    return result


def task_terminalization_record(
    task_id: str, *, include_projection: bool = False
) -> dict[str, Any] | None:
    identifier = _task_identifier(task_id)
    with closing(_database()) as connection:
        row = connection.execute(
            "SELECT * FROM task_terminalizations WHERE task_id=?",
            (identifier,),
        ).fetchone()
    return None if row is None else _task_terminalization_public(
        row, include_projection=include_projection
    )


def task_terminalization_records(
    task_ids: Iterable[str], *, include_projection: bool = False
) -> dict[str, dict[str, Any]]:
    identifiers: list[str] = []
    seen: set[str] = set()
    for task_id in task_ids:
        identifier = _task_identifier(task_id)
        if identifier in seen:
            continue
        if len(identifiers) >= 500:
            raise ValueError("task_ids must contain at most 500 unique task ids")
        seen.add(identifier)
        identifiers.append(identifier)
    if not identifiers:
        return {}
    placeholders = ",".join("?" for _ in identifiers)
    with closing(_database()) as connection:
        rows = connection.execute(
            f"SELECT * FROM task_terminalizations WHERE task_id IN ({placeholders})",
            identifiers,
        ).fetchall()
    return {
        str(row["task_id"]): _task_terminalization_public(
            row, include_projection=include_projection
        )
        for row in rows
    }


def _task_terminalization_cursor(
    value: tuple[int, str] | None,
    *,
    field: str,
) -> tuple[int, str] | None:
    if value is None:
        return None
    if (
        not isinstance(value, tuple)
        or len(value) != 2
        or isinstance(value[0], bool)
        or not isinstance(value[0], int)
        or value[0] < 0
        or not isinstance(value[1], str)
        or TASK_ID_RE.fullmatch(value[1]) is None
    ):
        raise ValueError(f"{field} is invalid")
    return value


def pending_task_terminalizations(
    *,
    limit: int,
    cursor: tuple[int, str] | None = None,
    high_water: tuple[int, str] | None = None,
) -> dict[str, Any]:
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or not 1 <= limit <= 500
    ):
        raise ValueError("limit must be between 1 and 500")
    after = _task_terminalization_cursor(cursor, field="cursor")
    boundary = _task_terminalization_cursor(high_water, field="high_water")
    if after is not None and boundary is None:
        raise ValueError("cursor requires high_water")
    if after is not None and after > boundary:
        raise ValueError("cursor cannot be greater than high_water")
    with closing(_database()) as connection, connection:
        if boundary is None:
            boundary_row = connection.execute(
                "SELECT prepared_at_unix, task_id FROM task_terminalizations "
                "WHERE phase='leases_revoked' "
                "ORDER BY prepared_at_unix DESC, task_id DESC LIMIT 1"
            ).fetchone()
            if boundary_row is None:
                return {
                    "terminalizations": [],
                    "limit": limit,
                    "examined": 0,
                    "cursor_before": after,
                    "cursor_after": None,
                    "high_water": None,
                    "cycle_completed": True,
                }
            boundary = (int(boundary_row[0]), str(boundary_row[1]))
        parameters: list[Any] = [boundary[0], boundary[0], boundary[1]]
        after_clause = ""
        if after is not None:
            after_clause = (
                "AND (prepared_at_unix > ? OR "
                "(prepared_at_unix = ? AND task_id > ?)) "
            )
            parameters.extend((after[0], after[0], after[1]))
        parameters.append(limit + 1)
        selected = list(
            connection.execute(
                "SELECT * FROM task_terminalizations "
                "WHERE phase='leases_revoked' "
                "AND (prepared_at_unix < ? OR "
                "(prepared_at_unix = ? AND task_id <= ?)) "
                f"{after_clause}"
                "ORDER BY prepared_at_unix, task_id LIMIT ?",
                parameters,
            ).fetchmany(limit + 1)
        )
    has_more = len(selected) > limit
    examined_rows = selected[:limit]
    cursor_after = (
        (
            int(examined_rows[-1]["prepared_at_unix"]),
            str(examined_rows[-1]["task_id"]),
        )
        if examined_rows and has_more
        else None
    )
    return {
        "terminalizations": [
            _task_terminalization_public(row, include_projection=True)
            for row in examined_rows
        ],
        "limit": limit,
        "examined": len(examined_rows),
        "cursor_before": after,
        "cursor_after": cursor_after,
        "high_water": boundary,
        "cycle_completed": not has_more,
    }


def pending_task_terminalizations_exist(
    *,
    cursor: tuple[int, str] | None = None,
    high_water: tuple[int, str] | None = None,
) -> bool:
    after = _task_terminalization_cursor(cursor, field="cursor")
    boundary = _task_terminalization_cursor(high_water, field="high_water")
    if after is not None and boundary is None:
        raise ValueError("cursor requires high_water")
    if after is not None and after > boundary:
        raise ValueError("cursor cannot be greater than high_water")
    with closing(_database()) as connection, connection:
        if boundary is None:
            return (
                connection.execute(
                    "SELECT 1 FROM task_terminalizations "
                    "WHERE phase='leases_revoked' LIMIT 1"
                ).fetchone()
                is not None
            )
        parameters: list[Any] = [boundary[0], boundary[0], boundary[1]]
        after_clause = ""
        if after is not None:
            after_clause = (
                "AND (prepared_at_unix > ? OR "
                "(prepared_at_unix = ? AND task_id > ?)) "
            )
            parameters.extend((after[0], after[0], after[1]))
        return (
            connection.execute(
                "SELECT 1 FROM task_terminalizations "
                "WHERE phase='leases_revoked' "
                "AND (prepared_at_unix < ? OR "
                "(prepared_at_unix = ? AND task_id <= ?)) "
                f"{after_clause}LIMIT 1",
                parameters,
            ).fetchone()
            is not None
        )


def begin_task_terminalization(
    task_id: str,
    attempt: int,
    lease_owner_id: str,
    terminal_state: str,
    resource_keys: Iterable[str],
    *,
    task_projection: dict[str, Any],
    observation_sha256: str,
    recovery_status: str = "not_recovered",
) -> dict[str, Any]:
    identifier = _task_identifier(task_id)
    if not isinstance(attempt, int) or isinstance(attempt, bool) or attempt < 1:
        raise ValueError("task attempt must be a positive integer")
    owner = _task_lease_owner(identifier, lease_owner_id)
    if terminal_state not in TASK_TERMINAL_STATES:
        raise ValueError("terminal_state is not terminal")
    requested_keys = _optional_resource_keys(resource_keys)
    if not isinstance(task_projection, dict):
        raise ValueError("task_projection must be an object")
    projection_json = _canonical_json(task_projection)
    if len(projection_json.encode("utf-8")) > 512 * 1024:
        raise ValueError("task_projection is too large")
    projection_sha256 = hashlib.sha256(projection_json.encode("utf-8")).hexdigest()
    if not isinstance(observation_sha256, str) or SHA256_RE.fullmatch(observation_sha256) is None:
        raise ValueError("observation_sha256 is invalid")
    if recovery_status not in {"not_recovered", "recovered_legacy_row_first", "recovered_after_revocation"}:
        raise ValueError("recovery_status is invalid")
    requested_json = _canonical_json(requested_keys)
    requested_sha256 = hashlib.sha256(requested_json.encode("utf-8")).hexdigest()
    now = _now()
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            connection.execute(
                "DELETE FROM task_authority_adoptions WHERE expires_at_unix<=? "
                "AND lease_owner_id NOT LIKE 'bureau-run:%'",
                (now,),
            )
            adoption = connection.execute(
                "SELECT * FROM task_authority_adoptions WHERE task_id=?",
                (identifier,),
            ).fetchone()
            retained = []
            if (adoption is not None and adoption["guard_owner_id"] == owner
                    and BUREAU_RUN_OWNER_RE.fullmatch(adoption["lease_owner_id"])):
                launcher = json.loads(task_projection.get("launcher_json") or "{}")
                if (attempt != 1 or task_projection.get("task_id") != identifier
                        or task_projection.get("state") != terminal_state
                        or launcher.get("bureau_executor_run") != adoption["lease_owner_id"][11:]):
                    raise PermissionError("Bureau executor terminal identity changed")
                parent = adoption["lease_owner_id"]
                snapshots = [_release_lease_snapshot(row) for row in connection.execute(
                    "SELECT * FROM leases WHERE owner_id=? ORDER BY resource_key", (parent,)
                )]
                # Expiry ends authority, not the duty to account for it. The
                # parent may already have released or replaced the generation.
                if adoption["expires_at_unix"] <= now:
                    snapshots = launcher.get("bureau_executor_snapshots", snapshots)
                binding = _executor_binding(owner, parent, snapshots)
                if (not snapshots or [s["resource_key"] for s in snapshots] != requested_keys
                        or binding != adoption["binding_sha256"]):
                    raise PermissionError("Bureau executor retirement scope changed")
                retained = [dict(s, retired_executor_binding=binding) for s in snapshots]
                # Terminalization retires only this executor's delegated use.
                # The original Bureau owner and all of its leases stay intact.
                connection.execute(
                    "DELETE FROM task_authority_adoptions WHERE task_id=?", (identifier,)
                )
            elif adoption is not None:
                raise ResourceConflict(
                    f"gate:task-authority:{identifier}",
                    adoption["guard_owner_id"],
                    int(adoption["expires_at_unix"]),
                )
            existing = connection.execute(
                "SELECT * FROM task_terminalizations WHERE task_id=?",
                (identifier,),
            ).fetchone()
            if existing is not None:
                immutable = {
                    "attempt": attempt,
                    "lease_owner_id": owner,
                    "terminal_state": terminal_state,
                    "task_projection_sha256": projection_sha256,
                    "requested_resource_keys_sha256": requested_sha256,
                    "observation_sha256": observation_sha256,
                }
                for field, expected in immutable.items():
                    if existing[field] != expected:
                        raise ValueError(
                            f"task terminalization replay drift: {field}"
                        )
                connection.commit()
                return _task_terminalization_public(
                    existing, include_projection=True
                )
            lease_rows = connection.execute(
                "SELECT * FROM leases WHERE owner_id=? ORDER BY resource_key",
                (owner,),
            ).fetchall()
            denied = False
            if (not retained and not lease_rows and attempt == 1 and terminal_state == "failed"
                    and "bureau_admission_denied" in (task_projection.get("launcher_json") or "")):
                launcher = json.loads(task_projection["launcher_json"])
                denied = _executor_denial(launcher, requested_keys)
            if retained and lease_rows:
                raise PermissionError("Bureau executor unexpectedly owns leases")
            prior_leases: list[dict[str, Any]] = retained
            revoked_keys: list[str] = []
            for row in lease_rows:
                snapshot = _public(row)
                metadata_integrity_valid = False
                task_binding_valid = False
                try:
                    metadata = _row_metadata(row)
                    _, observed_metadata_sha256 = _metadata(metadata)
                    metadata_integrity_valid = (
                        row["metadata_sha256"] == observed_metadata_sha256
                    )
                    task_binding_valid = metadata.get("task_id") == identifier
                except Exception:
                    metadata_integrity_valid = False
                    task_binding_valid = False
                prior_leases.append(
                    {
                        **snapshot,
                        "metadata_integrity_valid": metadata_integrity_valid,
                        "task_binding_valid": task_binding_valid,
                    }
                )
                revoked_keys.append(str(row["resource_key"]))
            revoked_keys = sorted(revoked_keys)
            missing_keys = [] if retained or denied else sorted(set(requested_keys) - set(revoked_keys))
            prior_json = _canonical_json(prior_leases)
            prior_sha256 = hashlib.sha256(prior_json.encode("utf-8")).hexdigest()
            if revoked_keys:
                connection.execute(
                    "DELETE FROM leases WHERE owner_id=?",
                    (owner,),
                )
            transition_material = {
                "schema_version": TASK_TERMINALIZATION_SCHEMA_VERSION,
                "kind": TASK_TERMINALIZATION_KIND,
                "task_id": identifier,
                "attempt": attempt,
                "lease_owner_id": owner,
                "terminal_state": terminal_state,
                "task_projection_sha256": projection_sha256,
                "requested_resource_keys_sha256": requested_sha256,
                "prior_leases_sha256": prior_sha256,
                "revoked_resource_keys": revoked_keys,
                "missing_resource_keys": missing_keys,
                "observation_sha256": observation_sha256,
                "prepared_at_unix": now,
                "leases_revoked_at_unix": now,
                "recovery_status": recovery_status,
            }
            transition_sha256 = hashlib.sha256(
                _canonical_json(transition_material).encode("utf-8")
            ).hexdigest()
            connection.execute(
                """
                INSERT INTO task_terminalizations(
                    task_id, attempt, lease_owner_id, terminal_state, phase,
                    task_projection_json, task_projection_sha256,
                    requested_resource_keys_json, requested_resource_keys_sha256,
                    prior_leases_json, prior_leases_sha256,
                    revoked_resource_keys_json, missing_resource_keys_json,
                    observation_sha256, prepared_at_unix, leases_revoked_at_unix,
                    projected_at_unix, lifecycle_receipt_sha256,
                    recovery_status, transition_sha256
                ) VALUES(?, ?, ?, ?, 'leases_revoked', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)
                """,
                (
                    identifier,
                    attempt,
                    owner,
                    terminal_state,
                    projection_json,
                    projection_sha256,
                    requested_json,
                    requested_sha256,
                    prior_json,
                    prior_sha256,
                    _canonical_json(revoked_keys),
                    _canonical_json(missing_keys),
                    observation_sha256,
                    now,
                    now,
                    recovery_status,
                    transition_sha256,
                ),
            )
            row = connection.execute(
                "SELECT * FROM task_terminalizations WHERE task_id=?",
                (identifier,),
            ).fetchone()
            connection.commit()
        except Exception:
            connection.rollback()
            raise
    if row is None:
        raise RuntimeError("task terminalization was not persisted")
    return _task_terminalization_public(row, include_projection=True)


def complete_task_terminalization(
    task_id: str,
    transition_sha256: str,
    lifecycle_receipt_sha256: str,
    *,
    recovered: bool = False,
) -> dict[str, Any]:
    identifier = _task_identifier(task_id)
    if not isinstance(transition_sha256, str) or SHA256_RE.fullmatch(transition_sha256) is None:
        raise ValueError("transition_sha256 is invalid")
    if not isinstance(lifecycle_receipt_sha256, str) or SHA256_RE.fullmatch(lifecycle_receipt_sha256) is None:
        raise ValueError("lifecycle_receipt_sha256 is invalid")
    now = _now()
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            row = connection.execute(
                "SELECT * FROM task_terminalizations WHERE task_id=?",
                (identifier,),
            ).fetchone()
            if row is None:
                raise ValueError("task terminalization is missing")
            if row["transition_sha256"] != transition_sha256:
                raise ValueError("task terminalization transition digest drift")
            existing_receipt = row["lifecycle_receipt_sha256"]
            if existing_receipt not in {None, lifecycle_receipt_sha256}:
                raise ValueError("task terminalization receipt digest drift")
            recovery_status = str(row["recovery_status"])
            if recovered and recovery_status == "not_recovered":
                recovery_status = "recovered_after_revocation"
            connection.execute(
                "UPDATE task_terminalizations SET phase='projected', "
                "projected_at_unix=COALESCE(projected_at_unix, ?), "
                "lifecycle_receipt_sha256=?, recovery_status=? WHERE task_id=?",
                (now, lifecycle_receipt_sha256, recovery_status, identifier),
            )
            updated = connection.execute(
                "SELECT * FROM task_terminalizations WHERE task_id=?",
                (identifier,),
            ).fetchone()
            connection.commit()
        except Exception:
            connection.rollback()
            raise
    if updated is None:
        raise RuntimeError("task terminalization completion disappeared")
    return _task_terminalization_public(updated, include_projection=True)


def release_task_authority_adoption(
    guard_owner_id: str, task_id: str
) -> dict[str, Any]:
    guard_owner = _owner(guard_owner_id)
    identifier = _task_identifier(task_id)
    released: dict[str, Any] | None = None
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            row = connection.execute(
                "SELECT * FROM task_authority_adoptions WHERE task_id=?",
                (identifier,),
            ).fetchone()
            if row is not None:
                if BUREAU_RUN_OWNER_RE.fullmatch(row["lease_owner_id"]):
                    raise PermissionError("Bureau executor requires task terminalization")
                if row["guard_owner_id"] != guard_owner:
                    raise PermissionError("task authority adoption belongs to another guard")
                released = dict(row)
                connection.execute(
                    "DELETE FROM task_authority_adoptions WHERE task_id=?",
                    (identifier,),
                )
            connection.commit()
        except Exception:
            connection.rollback()
            raise
    return {
        "schema_version": 1,
        "kind": TASK_AUTHORITY_ADOPTION_KIND,
        "task_id": identifier,
        "guard_owner_id": guard_owner,
        "released": released is not None,
        "binding_sha256": None if released is None else released["binding_sha256"],
    }


def task_lease_delegation_evidence(
    owner_id: str,
    task_id: str,
    resource_keys: Iterable[str],
    *,
    now_unix: int | None = None,
) -> dict[str, Any]:
    """Return integrity-bound evidence for one task owner's complete live lease set."""
    owner = _owner(owner_id)
    if not isinstance(task_id, str) or re.fullmatch(r"[0-9a-f]{24}", task_id) is None:
        raise ValueError("task_id is invalid")
    if owner != f"task:{task_id}":
        raise ValueError("task lease owner does not match task_id")
    keys = normalize_resource_keys(resource_keys)
    now = _now() if now_unix is None else int(now_unix)
    bindings: list[dict[str, str]] = []
    minimum_expiry: int | None = None
    with closing(_database()) as connection, connection:
        terminalization = connection.execute(
            "SELECT transition_sha256 FROM task_terminalizations WHERE task_id=?",
            (task_id,),
        ).fetchone()
        if terminalization is not None:
            raise ValueError("task authority has been terminalized")
        owner_rows = connection.execute(
            "SELECT * FROM leases WHERE owner_id=? ORDER BY resource_key",
            (owner,),
        ).fetchall()
        owner_keys = [str(row["resource_key"]) for row in owner_rows]
        missing_owner_keys = sorted(set(keys) - set(owner_keys))
        if missing_owner_keys:
            raise ValueError(f"task lease is not live: {missing_owner_keys[0]}")
        if owner_keys != keys:
            raise ValueError("task lease set does not match the complete current owner lease set")
        rows = owner_rows
        by_key = {row["resource_key"]: row for row in rows}
        for key in keys:
            row = by_key.get(key)
            if row is None or row["expires_at_unix"] <= now:
                raise ValueError(f"task lease is not live: {key}")
            if row["owner_id"] != owner:
                raise ValueError(f"task lease owner mismatch: {key}")
            metadata = _row_metadata(row)
            _, observed_metadata_sha256 = _metadata(metadata)
            if row["metadata_sha256"] != observed_metadata_sha256:
                raise ValueError(f"task lease metadata integrity mismatch: {key}")
            if metadata.get("task_id") != task_id:
                raise ValueError(f"task lease metadata task mismatch: {key}")
            bindings.append(
                {
                    "resource_key": key,
                    "metadata_sha256": row["metadata_sha256"],
                }
            )
            expiry = int(row["expires_at_unix"])
            minimum_expiry = expiry if minimum_expiry is None else min(minimum_expiry, expiry)
    return {
        "schema_version": 1,
        "kind": "grabowski_live_task_lease_evidence",
        "task_id": task_id,
        "lease_owner_id": owner,
        "resource_keys": keys,
        "resource_keys_sha256": hashlib.sha256(
            _canonical_json(keys).encode("utf-8")
        ).hexdigest(),
        "lease_bindings_sha256": hashlib.sha256(
            _canonical_json(bindings).encode("utf-8")
        ).hexdigest(),
        "minimum_expires_at_unix": minimum_expiry,
        "observed_at_unix": now,
    }



def operator_lease_delegation_evidence(
    owner_id: str,
    resource_keys: Iterable[str] | None = None,
    *,
    now_unix: int | None = None,
) -> dict[str, Any]:
    """Return the complete live lease snapshot for one direct Operator owner."""
    owner = _owner(owner_id)
    if DIRECT_OPERATOR_OWNER_RE.fullmatch(owner) is None:
        raise ValueError("direct Operator lease owner is invalid")
    now = _now() if now_unix is None else int(now_unix)
    with closing(_database()) as connection, connection:
        rows = connection.execute(
            "SELECT * FROM leases WHERE owner_id=? AND expires_at_unix>? ORDER BY resource_key",
            (owner, now),
        ).fetchall()
    owner_keys = [str(row["resource_key"]) for row in rows]
    if not owner_keys:
        raise ValueError("direct Operator owner has no live leases")
    if len(owner_keys) > 64:
        raise ValueError("direct Operator owner has more than 64 live leases")
    if any(key.startswith("gate:operator-lease-authority:") for key in owner_keys):
        raise ValueError(
            "direct Operator owner holds a reserved delegation authority gate"
        )
    keys = owner_keys if resource_keys is None else normalize_resource_keys(resource_keys)
    if keys != owner_keys:
        raise ValueError("direct Operator lease set does not match the complete current owner lease set")
    snapshots: list[dict[str, Any]] = []
    minimum_expiry: int | None = None
    for row in rows:
        metadata = _row_metadata(row)
        _, observed_metadata_sha256 = _metadata(metadata)
        if row["metadata_sha256"] != observed_metadata_sha256:
            raise ValueError("direct Operator lease metadata integrity mismatch")
        snapshot = {key: row[key] for key in LEASE_SNAPSHOT_KEYS}
        snapshots.append(snapshot)
        expiry = int(row["expires_at_unix"])
        minimum_expiry = expiry if minimum_expiry is None else min(minimum_expiry, expiry)
    return {
        "schema_version": 1,
        "kind": "grabowski_live_operator_lease_delegation_evidence",
        "lease_owner_id": owner,
        "resource_keys": keys,
        "resource_keys_sha256": hashlib.sha256(
            _canonical_json(keys).encode("utf-8")
        ).hexdigest(),
        "lease_snapshots": snapshots,
        "lease_bindings_sha256": hashlib.sha256(
            _canonical_json(snapshots).encode("utf-8")
        ).hexdigest(),
        "minimum_expires_at_unix": minimum_expiry,
        "observed_at_unix": now,
    }


def _require_no_bureau_executor(connection: sqlite3.Connection, owner: str) -> None:
    if connection.execute(
        "SELECT 1 FROM task_authority_adoptions WHERE lease_owner_id=? AND expires_at_unix>?",
        (owner, _now()),
    ).fetchone():
        raise RuntimeError("Bureau run already delegated to an executor")


def _protect_executor_leases(connection: sqlite3.Connection) -> None:
    # Preserve the claim-bound generation, including against older writers
    # and SQLite's INSERT OR REPLACE. No second set of resource leases.
    for event, columns in (("insert", "NEW"), ("update", "OLD,NEW"), ("delete", "OLD")):
        name = "resource_bureau_executor_" + event + "_v1"
        checks = [f"lease_owner_id={alias}.owner_id" for alias in columns.split(",")]
        if event != "delete":
            checks.append("lease_owner_id=(SELECT owner_id FROM leases "
                          "WHERE resource_key=NEW.resource_key)")
        sql = (
            f"CREATE TRIGGER {name} BEFORE {event.upper()} ON leases WHEN EXISTS "
            "(SELECT 1 FROM task_authority_adoptions WHERE lease_owner_id LIKE 'bureau-run:%' "
            "AND expires_at_unix>CAST(strftime('%s','now') AS INTEGER) AND ("
            + " OR ".join(checks) + ")) "
            "BEGIN SELECT RAISE(ABORT, 'Bureau executor active'); END"
        )
        row = connection.execute(
            "SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)
        ).fetchone()
        if row is None:
            connection.execute(sql)
        elif _normalize_reconcile_contract_sql(row["sql"]) != _normalize_reconcile_contract_sql(sql):
            raise RuntimeError("Bureau executor fence drift")


def _executor_binding(guard: str, parent: str, snapshots: list[dict]) -> str:
    return hashlib.sha256(_canonical_json([guard, parent, snapshots]).encode()).hexdigest()


def _executor_denial(launcher: dict, keys: list[str]) -> bool:
    snapshots = launcher.get("bureau_executor_snapshots")
    parent = "bureau-run:" + str(launcher.get("bureau_executor_run"))
    return bool(
        keys and BUREAU_RUN_OWNER_RE.fullmatch(parent)
        and launcher.get("bureau_admission_denied") is True
        and launcher.get("launch_not_dispatched") is True
        and launcher.get("pending") is False and launcher.get("returncode") == 1
        and isinstance(snapshots, list)
        and all(isinstance(s, dict) and s.get("owner_id") == parent for s in snapshots)
        and [s.get("resource_key") for s in snapshots] == keys
    )


def verified_executor_retirement(receipt: dict, run_id: str, keys: list[str]) -> bool:
    """Check the recorded delegation, independent of subsequent parent release."""
    parent = "bureau-run:" + run_id
    if not keys or not BUREAU_RUN_OWNER_RE.fullmatch(parent):
        return False
    try:
        guard = "task:" + receipt["task_id"]
        prior = receipt["prior_leases"]
        if (receipt["attempt"] != 1 or receipt["lease_owner_id"] != guard
                or receipt["requested_resource_keys"] != keys
                or receipt["missing_resource_keys"] != [] or receipt["revoked_resource_keys"] != []
                or hashlib.sha256(_canonical_json(prior).encode()).hexdigest()
                != receipt["prior_leases_sha256"]):
            return False
        projection = receipt["task_projection"]
        if hashlib.sha256(_canonical_json(projection).encode()).hexdigest() != receipt["task_projection_sha256"]:
            return False
        launcher = json.loads(projection["launcher_json"])
        if prior == []:
            return receipt["terminal_state"] == "failed" and _executor_denial(launcher, keys)
        snapshots = [_release_lease_snapshot(row) for row in prior]
        binding = _executor_binding(guard, parent, snapshots)
        return bool(
            [r["resource_key"] for r in snapshots] == keys
            and all(r["owner_id"] == parent for r in snapshots)
            and prior == [dict(s, retired_executor_binding=binding) for s in snapshots]
        )
    except (KeyError, ValueError, TypeError):
        return False


def adopt_bureau_execution(task_id: str, run_id: str, keys: list[str],
                           snapshots: list[dict], runtime: int) -> None:
    """Bind the existing task, without renewing or replacing any parent key."""
    guard = _task_lease_owner(task_id, "task:" + task_id)
    owner = "bureau-run:" + run_id
    if not BUREAU_RUN_OWNER_RE.fullmatch(owner) or not keys:
        raise ValueError("invalid Bureau executor owner or empty scope")
    with closing(_database()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        _require_no_bureau_executor(db, owner)
        _require_no_delegated_bureau_pr_guard(db, run_id)
        rows = db.execute(
            "SELECT * FROM leases WHERE owner_id=? ORDER BY resource_key", (owner,)
        ).fetchall()
        if ([r["resource_key"] for r in rows] != keys
                or [_release_lease_snapshot(r) for r in rows] != snapshots
                or any(_metadata(_row_metadata(r))[1] != r["metadata_sha256"] for r in rows)):
            raise RuntimeError("Bureau executor lease generation changed")
        expires = min(r["expires_at_unix"] for r in rows)
        _protect_executor_leases(db)
        now = _now()
        if (runtime <= 0 or expires < now + runtime + 300 or db.execute(
                "SELECT 1 FROM task_terminalizations WHERE task_id=?", (task_id,)
        ).fetchone()):
            raise RuntimeError("insufficient Bureau executor authority or remaining time")
        digest = _executor_binding(guard, owner, snapshots)
        db.execute(
            "INSERT INTO task_authority_adoptions "
            "(task_id,guard_owner_id,lease_owner_id,acquired_at_unix,expires_at_unix,binding_sha256) "
            "VALUES (?,?,?,?,?,?)", (task_id, guard, owner, now, expires, digest),
        )


def bureau_run_lease_delegation_evidence(
    owner_id: str,
    *,
    now_unix: int | None = None,
) -> dict[str, Any]:
    """Return the complete live lease snapshot for one Bureau run owner."""
    owner = _owner(owner_id)
    matched = BUREAU_RUN_OWNER_RE.fullmatch(owner)
    if matched is None:
        raise ValueError("Bureau run lease owner is invalid")
    now = _now() if now_unix is None else int(now_unix)
    with closing(_database()) as connection, connection:
        rows = connection.execute(
            "SELECT * FROM leases WHERE owner_id=? AND expires_at_unix>? "
            "ORDER BY resource_key",
            (owner, now),
        ).fetchall()
    resource_keys = [str(row["resource_key"]) for row in rows]
    if not resource_keys:
        raise ValueError("Bureau run owner has no live leases")
    if len(resource_keys) > 64:
        raise ValueError("Bureau run owner has more than 64 live leases")
    snapshots: list[dict[str, Any]] = []
    minimum_expiry: int | None = None
    for row in rows:
        metadata = _row_metadata(row)
        _, observed_metadata_sha256 = _metadata(metadata)
        if row["metadata_sha256"] != observed_metadata_sha256:
            raise ValueError("Bureau run lease metadata integrity mismatch")
        snapshot = {key: row[key] for key in LEASE_SNAPSHOT_KEYS}
        snapshots.append(snapshot)
        expiry = int(row["expires_at_unix"])
        minimum_expiry = (
            expiry if minimum_expiry is None else min(minimum_expiry, expiry)
        )
    return {
        "schema_version": 1,
        "kind": "grabowski_live_bureau_run_lease_delegation_evidence",
        "run_id": matched.group(1),
        "lease_owner_id": owner,
        "resource_keys": resource_keys,
        "resource_keys_sha256": hashlib.sha256(
            _canonical_json(resource_keys).encode("utf-8")
        ).hexdigest(),
        "lease_snapshots": snapshots,
        "lease_bindings_sha256": hashlib.sha256(
            _canonical_json(snapshots).encode("utf-8")
        ).hexdigest(),
        "minimum_expires_at_unix": minimum_expiry,
        "observed_at_unix": now,
    }


def reconcile_delegated_operator_leases(
    owner_id: str,
    expected_lease_snapshots: Iterable[Mapping[str, Any]],
    *,
    expected_lease_bindings_sha256: str,
    delegation_sha256: str,
    authority_resource_key: str,
    terminal_source: Mapping[str, Any],
) -> dict[str, Any]:
    """Release only unchanged delegated Operator leases after exact terminal evidence."""
    owner = _owner(owner_id)
    if DIRECT_OPERATOR_OWNER_RE.fullmatch(owner) is None:
        raise ValueError("direct Operator lease owner is invalid")
    snapshots = [dict(item) for item in expected_lease_snapshots]
    if (
        not snapshots
        or len(snapshots) > 64
        or any(set(item) != LEASE_SNAPSHOT_KEYS for item in snapshots)
        or [item["resource_key"] for item in snapshots]
        != sorted({str(item["resource_key"]) for item in snapshots})
    ):
        raise ValueError("delegated Operator lease snapshots are invalid")
    if any(item["owner_id"] != owner for item in snapshots):
        raise ValueError("delegated Operator lease snapshot owner mismatch")
    for snapshot in snapshots:
        if (
            not isinstance(snapshot["resource_key"], str)
            or not isinstance(snapshot["metadata_sha256"], str)
            or SHA256_RE.fullmatch(snapshot["metadata_sha256"]) is None
        ):
            raise ValueError("delegated Operator lease snapshot digest is invalid")
        for field in ("acquired_at_unix", "updated_at_unix", "expires_at_unix"):
            value = snapshot[field]
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError(
                    f"delegated Operator lease snapshot {field} is invalid"
                )
    observed_bindings_sha256 = hashlib.sha256(
        _canonical_json(snapshots).encode("utf-8")
    ).hexdigest()
    if (
        SHA256_RE.fullmatch(expected_lease_bindings_sha256) is None
        or observed_bindings_sha256 != expected_lease_bindings_sha256
    ):
        raise ValueError("delegated Operator lease binding digest mismatch")
    if SHA256_RE.fullmatch(delegation_sha256) is None:
        raise ValueError("delegated Operator delegation digest is invalid")
    expected_authority_key = (
        "gate:operator-lease-authority:"
        + hashlib.sha256(owner.encode("utf-8")).hexdigest()
    )
    if authority_resource_key != expected_authority_key:
        raise ValueError("delegated Operator authority resource is invalid")
    source = dict(terminal_source)
    required_source_keys = {
        "schema_version",
        "kind",
        "status",
        "guard_owner_id",
        "dispatch_called",
        "execution_invoked",
        "verification_passed",
        "observed_at_unix_ns",
        "terminal_evidence_sha256",
    }
    if set(source) != required_source_keys:
        raise ValueError("delegated Operator terminal evidence shape is invalid")
    if source.get("schema_version") != 1 or source.get("kind") != "grabowski_captain_operator_lease_terminal_evidence":
        raise ValueError("delegated Operator terminal evidence contract is invalid")
    if source.get("status") not in {"success", "authoritative_abort"}:
        raise ValueError("delegated Operator terminal evidence is not authoritative")
    if source.get("status") == "success" and source.get("verification_passed") is not True:
        raise ValueError("delegated Operator success evidence is inconsistent")
    if source.get("status") == "authoritative_abort" and (
        source.get("dispatch_called") is not False
        or source.get("verification_passed") is not False
    ):
        raise ValueError("delegated Operator abort evidence is inconsistent")
    if OWNER_RE.fullmatch(str(source.get("guard_owner_id", ""))) is None:
        raise ValueError("delegated Operator terminal guard owner is invalid")
    for field in ("dispatch_called", "execution_invoked", "verification_passed"):
        if not isinstance(source.get(field), bool):
            raise ValueError(f"delegated Operator terminal {field} is invalid")
    observed_at_unix_ns = source.get("observed_at_unix_ns")
    if not isinstance(observed_at_unix_ns, int) or isinstance(observed_at_unix_ns, bool) or observed_at_unix_ns < 1:
        raise ValueError("delegated Operator terminal observation time is invalid")
    unsigned_source = {key: source[key] for key in source if key != "terminal_evidence_sha256"}
    terminal_evidence_sha256 = hashlib.sha256(
        _canonical_json(unsigned_source).encode("utf-8")
    ).hexdigest()
    if source.get("terminal_evidence_sha256") != terminal_evidence_sha256:
        raise ValueError("delegated Operator terminal evidence digest is invalid")

    released: list[dict[str, Any]] = []
    already_absent: list[str] = []
    retained: list[dict[str, str]] = []
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            current_owner_rows = connection.execute(
                "SELECT * FROM leases WHERE owner_id=? ORDER BY resource_key",
                (owner,),
            ).fetchall()
            expected_keys = [str(item["resource_key"]) for item in snapshots]
            now = _now()
            current_live_owner_keys = [
                str(row["resource_key"])
                for row in current_owner_rows
                if int(row["expires_at_unix"]) > now
            ]
            unexpected_owner_keys = sorted(
                set(current_live_owner_keys) - set(expected_keys)
            )
            if unexpected_owner_keys:
                retained.extend(
                    {"resource_key": key, "reason": "owner_lease_set_changed"}
                    for key in expected_keys
                )
                connection.commit()
                return {
                    "schema_version": 1,
                    "kind": "grabowski_delegated_operator_lease_convergence",
                    "owner_id": owner,
                    "resource_keys_sha256": hashlib.sha256(
                        _canonical_json(expected_keys).encode("utf-8")
                    ).hexdigest(),
                    "lease_bindings_sha256": observed_bindings_sha256,
                    "delegation_sha256": delegation_sha256,
                    "authority_resource_key_sha256": hashlib.sha256(
                        authority_resource_key.encode("utf-8")
                    ).hexdigest(),
                    "terminal_evidence_sha256": terminal_evidence_sha256,
                    "released": [],
                    "already_absent": [],
                    "retained": retained,
                    "unexpected_owner_resource_keys_sha256": hashlib.sha256(
                        _canonical_json(unexpected_owner_keys).encode("utf-8")
                    ).hexdigest(),
                    "converged": False,
                    "idempotent_replay": False,
                    "does_not_establish": [
                        "identity_of_original_lease_creator",
                        "permission_to_release_changed_lease",
                        "permission_to_release_foreign_lease",
                    ],
                }
            for snapshot in snapshots:
                key = str(snapshot["resource_key"])
                row = connection.execute(
                    "SELECT * FROM leases WHERE resource_key=?", (key,)
                ).fetchone()
                if row is None:
                    already_absent.append(key)
                    continue
                current = {field: row[field] for field in LEASE_SNAPSHOT_KEYS}
                if row["owner_id"] != owner:
                    retained.append({"resource_key": key, "reason": "owner_changed"})
                    continue
                if current != snapshot:
                    retained.append({"resource_key": key, "reason": "lease_changed"})
                    continue
                released.append(_public(row))
            if released:
                authority_row = connection.execute(
                    "SELECT * FROM leases WHERE resource_key=?",
                    (authority_resource_key,),
                ).fetchone()
                if (
                    authority_row is None
                    or authority_row["owner_id"] != source["guard_owner_id"]
                    or int(authority_row["expires_at_unix"]) <= _now()
                ):
                    raise ValueError(
                        "delegated Operator authority gate is not live for the guard"
                    )
                authority_metadata = _row_metadata(authority_row)
                _, authority_metadata_sha256 = _metadata(authority_metadata)
                if authority_row["metadata_sha256"] != authority_metadata_sha256:
                    raise ValueError(
                        "delegated Operator authority gate metadata integrity mismatch"
                    )
                authority_binding = authority_metadata.get(
                    "operator_lease_delegation"
                )
                expected_authority_binding = {
                    "lease_owner_id_sha256": hashlib.sha256(
                        owner.encode("utf-8")
                    ).hexdigest(),
                    "resource_keys_sha256": hashlib.sha256(
                        _canonical_json(expected_keys).encode("utf-8")
                    ).hexdigest(),
                    "lease_bindings_sha256": observed_bindings_sha256,
                    "delegation_sha256": delegation_sha256,
                }
                if authority_binding != expected_authority_binding:
                    raise ValueError(
                        "delegated Operator authority gate binding mismatch"
                    )
                connection.executemany(
                    "DELETE FROM leases WHERE resource_key=? AND owner_id=?",
                    [(item["resource_key"], owner) for item in released],
                )
            connection.commit()
        except Exception:
            connection.rollback()
            raise
    return {
        "schema_version": 1,
        "kind": "grabowski_delegated_operator_lease_convergence",
        "owner_id": owner,
        "resource_keys_sha256": hashlib.sha256(
            _canonical_json([item["resource_key"] for item in snapshots]).encode("utf-8")
        ).hexdigest(),
        "lease_bindings_sha256": observed_bindings_sha256,
        "delegation_sha256": delegation_sha256,
        "authority_resource_key_sha256": hashlib.sha256(
            authority_resource_key.encode("utf-8")
        ).hexdigest(),
        "terminal_evidence_sha256": terminal_evidence_sha256,
        "released": released,
        "already_absent": already_absent,
        "retained": retained,
        "unexpected_owner_resource_keys_sha256": None,
        "converged": not retained,
        "idempotent_replay": not released and len(already_absent) == len(snapshots),
        "does_not_establish": [
            "identity_of_original_lease_creator",
            "permission_to_release_changed_lease",
            "permission_to_release_foreign_lease",
        ],
    }

def acquire_merge_guard_resources(
    guard_owner_id: str,
    lease_owner_id: str,
    resource_keys: Iterable[str],
    *,
    repository: str,
    changed_paths: Iterable[str],
    purpose: str,
    ttl_seconds: int = 300,
    metadata: dict[str, Any] | None = None,
    delegated_task: dict[str, Any] | None = None,
    delegated_operator: dict[str, Any] | None = None,
    delegated_bureau: dict[str, Any] | None = None,
) -> dict[str, Any]:
    guard_owner = _owner(guard_owner_id)
    lease_owner = _owner(lease_owner_id)
    if guard_owner == lease_owner:
        raise ValueError("merge guard owner must be distinct from lease owner")
    keys = normalize_resource_keys(resource_keys)
    effect_resource_keys = list(keys)
    lease_purpose = _purpose(purpose)
    ttl = _ttl(ttl_seconds)
    delegated_task_id: str | None = None
    delegated_resource_keys: list[str] = []
    delegated_bindings_sha256: str | None = None
    delegated_expires_at_unix: int | None = None
    delegated_operator_snapshots: list[dict[str, Any]] = []
    delegated_operator_authority_key: str | None = None
    delegated_operator_delegation_sha256: str | None = None
    delegated_bureau_run_id: str | None = None
    delegated_bureau_snapshots: list[dict[str, Any]] = []
    delegated_bureau_delegation_sha256: str | None = None
    if sum(value is not None for value in (delegated_task, delegated_operator, delegated_bureau)) > 1:
        raise ValueError("task, direct Operator and Bureau delegations are mutually exclusive")
    if delegated_task is not None:
        required = {
            "task_id",
            "lease_owner_id",
            "resource_keys",
            "resource_keys_sha256",
            "lease_bindings_sha256",
        }
        if not isinstance(delegated_task, dict) or not required.issubset(delegated_task):
            raise ValueError("delegated task binding is invalid")
        delegated_task_id = delegated_task.get("task_id")
        if (
            not isinstance(delegated_task_id, str)
            or re.fullmatch(r"[0-9a-f]{24}", delegated_task_id) is None
        ):
            raise ValueError("delegated task_id is invalid")
        if delegated_task.get("lease_owner_id") != lease_owner:
            raise ValueError("delegated task owner does not match lease owner")
        delegated_resource_keys = normalize_resource_keys(
            delegated_task.get("resource_keys")
        )
        expected_keys_sha256 = hashlib.sha256(
            _canonical_json(delegated_resource_keys).encode("utf-8")
        ).hexdigest()
        if delegated_task.get("resource_keys_sha256") != expected_keys_sha256:
            raise ValueError("delegated task resource key digest is invalid")
        delegated_bindings_sha256 = delegated_task.get("lease_bindings_sha256")
        if (
            not isinstance(delegated_bindings_sha256, str)
            or SHA256_RE.fullmatch(delegated_bindings_sha256) is None
        ):
            raise ValueError("delegated task lease binding digest is invalid")
        delegated_expiry = delegated_task.get(
            "expires_at_unix",
            delegated_task.get("minimum_expires_at_unix"),
        )
        if (
            not isinstance(delegated_expiry, int)
            or isinstance(delegated_expiry, bool)
            or delegated_expiry < 1
        ):
            raise ValueError("delegated task lease expiry is invalid")
        delegated_expires_at_unix = delegated_expiry
    if delegated_operator is not None:
        required = {
            "lease_owner_id",
            "resource_keys",
            "resource_keys_sha256",
            "lease_snapshots",
            "lease_bindings_sha256",
            "delegation_sha256",
        }
        if not isinstance(delegated_operator, dict) or not required.issubset(delegated_operator):
            raise ValueError("delegated Operator binding is invalid")
        if DIRECT_OPERATOR_OWNER_RE.fullmatch(lease_owner) is None:
            raise ValueError("delegated Operator owner is invalid")
        if delegated_operator.get("lease_owner_id") != lease_owner:
            raise ValueError("delegated Operator owner does not match lease owner")
        delegated_resource_keys = normalize_resource_keys(
            delegated_operator.get("resource_keys")
        )
        expected_keys_sha256 = hashlib.sha256(
            _canonical_json(delegated_resource_keys).encode("utf-8")
        ).hexdigest()
        if delegated_operator.get("resource_keys_sha256") != expected_keys_sha256:
            raise ValueError("delegated Operator resource key digest is invalid")
        raw_snapshots = delegated_operator.get("lease_snapshots")
        if (
            not isinstance(raw_snapshots, list)
            or len(raw_snapshots) != len(delegated_resource_keys)
            or any(not isinstance(item, dict) or set(item) != LEASE_SNAPSHOT_KEYS for item in raw_snapshots)
        ):
            raise ValueError("delegated Operator lease snapshots are invalid")
        delegated_operator_snapshots = [dict(item) for item in raw_snapshots]
        if [item["resource_key"] for item in delegated_operator_snapshots] != delegated_resource_keys:
            raise ValueError("delegated Operator lease snapshot keys are invalid")
        if any(item["owner_id"] != lease_owner for item in delegated_operator_snapshots):
            raise ValueError("delegated Operator lease snapshot owner mismatch")
        delegated_operator_delegation_sha256 = delegated_operator.get(
            "delegation_sha256"
        )
        if (
            not isinstance(delegated_operator_delegation_sha256, str)
            or SHA256_RE.fullmatch(delegated_operator_delegation_sha256) is None
        ):
            raise ValueError("delegated Operator delegation digest is invalid")
        delegated_bindings_sha256 = delegated_operator.get("lease_bindings_sha256")
        if (
            not isinstance(delegated_bindings_sha256, str)
            or SHA256_RE.fullmatch(delegated_bindings_sha256) is None
            or delegated_bindings_sha256
            != hashlib.sha256(
                _canonical_json(delegated_operator_snapshots).encode("utf-8")
            ).hexdigest()
        ):
            raise ValueError("delegated Operator lease binding digest is invalid")
        delegated_expiry = delegated_operator.get(
            "expires_at_unix",
            delegated_operator.get("minimum_expires_at_unix"),
        )
        if (
            not isinstance(delegated_expiry, int)
            or isinstance(delegated_expiry, bool)
            or delegated_expiry < 1
        ):
            raise ValueError("delegated Operator lease expiry is invalid")
        delegated_expires_at_unix = delegated_expiry
        delegated_operator_authority_key = (
            "gate:operator-lease-authority:"
            + hashlib.sha256(lease_owner.encode("utf-8")).hexdigest()
        )
        keys = normalize_resource_keys([*keys, delegated_operator_authority_key])
    if delegated_bureau is not None:
        required = {
            "run_id", "lease_owner_id", "resource_keys", "resource_keys_sha256",
            "lease_snapshots", "lease_bindings_sha256", "delegation_sha256",
        }
        if not isinstance(delegated_bureau, dict) or not required.issubset(delegated_bureau):
            raise ValueError("delegated Bureau binding is invalid")
        delegated_bureau_run_id = delegated_bureau.get("run_id")
        if (not isinstance(delegated_bureau_run_id, str)
            or lease_owner != f"bureau-run:{delegated_bureau_run_id}"):
            raise ValueError("delegated Bureau owner is invalid")
        delegated_resource_keys = normalize_resource_keys(delegated_bureau.get("resource_keys"))
        expected_keys_sha256 = hashlib.sha256(
            _canonical_json(delegated_resource_keys).encode("utf-8")
        ).hexdigest()
        if delegated_bureau.get("resource_keys_sha256") != expected_keys_sha256:
            raise ValueError("delegated Bureau resource key digest is invalid")
        raw_snapshots = delegated_bureau.get("lease_snapshots")
        if (not isinstance(raw_snapshots, list) or len(raw_snapshots) != len(delegated_resource_keys)
            or any(not isinstance(item, dict) or set(item) != LEASE_SNAPSHOT_KEYS for item in raw_snapshots)):
            raise ValueError("delegated Bureau lease snapshots are invalid")
        delegated_bureau_snapshots = [dict(item) for item in raw_snapshots]
        if ([item["resource_key"] for item in delegated_bureau_snapshots] != delegated_resource_keys
            or any(item["owner_id"] != lease_owner for item in delegated_bureau_snapshots)):
            raise ValueError("delegated Bureau lease snapshot binding is invalid")
        delegated_bureau_delegation_sha256 = delegated_bureau.get("delegation_sha256")
        if (not isinstance(delegated_bureau_delegation_sha256, str)
            or SHA256_RE.fullmatch(delegated_bureau_delegation_sha256) is None):
            raise ValueError("delegated Bureau delegation digest is invalid")
        delegated_bindings_sha256 = delegated_bureau.get("lease_bindings_sha256")
        if (not isinstance(delegated_bindings_sha256, str)
            or delegated_bindings_sha256 != hashlib.sha256(
                _canonical_json(delegated_bureau_snapshots).encode("utf-8")
            ).hexdigest()):
            raise ValueError("delegated Bureau lease binding digest is invalid")
        delegated_expiry = delegated_bureau.get("expires_at_unix", delegated_bureau.get("minimum_expires_at_unix"))
        if not isinstance(delegated_expiry, int) or isinstance(delegated_expiry, bool) or delegated_expiry < 1:
            raise ValueError("delegated Bureau lease expiry is invalid")
        delegated_expires_at_unix = delegated_expiry
    repository_path = Path(repository).expanduser()
    if not repository_path.is_absolute():
        raise ValueError("merge guard repository must be absolute")
    canonical_repository = os.path.normpath(str(repository_path))
    normalized_changed_paths = _normalize_merge_guard_changed_paths(
        changed_paths, repository=canonical_repository
    )
    relative_changed_paths = _merge_guard_relative_paths(
        normalized_changed_paths, repository=canonical_repository
    )
    repository_components = [
        key for key in keys if key.startswith("component:github-repository:")
    ]
    if len(repository_components) != 1:
        raise ValueError(
            "merge guard resources must include exactly one GitHub repository component"
        )
    gate_keys = [key for key in keys if key.startswith("gate:github-merge:")]
    if len(gate_keys) != 1:
        raise ValueError("merge guard resources must include exactly one GitHub merge gate")
    normalized_metadata: dict[str, Any] = {} if metadata is None else dict(metadata)
    guard_metadata = normalized_metadata.get("merge_guard")
    if not isinstance(guard_metadata, dict):
        raise ValueError("merge guard metadata is required")
    guard_metadata = dict(guard_metadata)
    guard_metadata["effect_resource_keys"] = effect_resource_keys
    guard_metadata["effect_resource_keys_sha256"] = hashlib.sha256(
        _canonical_json(effect_resource_keys).encode("utf-8")
    ).hexdigest()
    guard_metadata["local_resource_repository"] = canonical_repository
    relative_changed_paths_json = _canonical_json(relative_changed_paths).encode("utf-8")
    relative_changed_paths_sha256 = hashlib.sha256(
        relative_changed_paths_json
    ).hexdigest()
    declared_changed_paths_sha256 = guard_metadata.get("changed_paths_sha256")
    if (
        declared_changed_paths_sha256 is not None
        and declared_changed_paths_sha256 != relative_changed_paths_sha256
    ):
        raise ValueError("merge guard changed path digest does not match local scope")
    guard_metadata["local_changed_path_count"] = len(relative_changed_paths)
    guard_metadata["local_changed_paths_sha256"] = relative_changed_paths_sha256
    if (
        len(relative_changed_paths) <= _MERGE_GUARD_EXACT_METADATA_MAX_PATHS
        and len(relative_changed_paths_json) <= _MERGE_GUARD_EXACT_METADATA_MAX_BYTES
    ):
        guard_metadata["local_changed_paths_mode"] = "exact"
        guard_metadata["local_changed_paths"] = relative_changed_paths
    else:
        guard_metadata["local_changed_paths_mode"] = "repository_wide"
        guard_metadata.pop("local_changed_paths", None)
    normalized_metadata["merge_guard"] = guard_metadata
    if delegated_operator is not None:
        normalized_metadata["operator_lease_delegation"] = {
            "lease_owner_id_sha256": hashlib.sha256(
                lease_owner.encode("utf-8")
            ).hexdigest(),
            "resource_keys_sha256": hashlib.sha256(
                _canonical_json(delegated_resource_keys).encode("utf-8")
            ).hexdigest(),
            "lease_bindings_sha256": delegated_bindings_sha256,
            "delegation_sha256": delegated_operator_delegation_sha256,
        }
    if delegated_bureau is not None:
        normalized_metadata["bureau_run_lease_delegation"] = {
            "run_id_sha256": hashlib.sha256(str(delegated_bureau_run_id).encode("utf-8")).hexdigest(),
            "resource_keys_sha256": hashlib.sha256(
                _canonical_json(delegated_resource_keys).encode("utf-8")
            ).hexdigest(),
            "lease_bindings_sha256": delegated_bindings_sha256,
            "delegation_sha256": delegated_bureau_delegation_sha256,
        }
    guarded_branches = _merge_guard_branch_names(normalized_metadata)
    if guarded_branches is None:
        raise ValueError(
            "merge guard metadata must bind valid base_branch and head_branch"
        )
    if "scope_manifest" in normalized_metadata:
        normalized_metadata["scope_manifest"] = nonconflict.normalize_scope_manifest(
            normalized_metadata["scope_manifest"]
        )
    metadata_json, metadata_sha256 = _metadata(normalized_metadata)
    now = _now()
    expires = now + ttl
    if delegated_expires_at_unix is not None and delegated_expires_at_unix <= now:
        raise ValueError("delegated lease authority is expired")
    task_adoption_expires = (
        expires
        if delegated_expires_at_unix is None
        else min(expires, delegated_expires_at_unix)
    )
    observed: list[dict[str, Any]] = []
    operation_nonconflicts: list[dict[str, Any]] = []
    acquired_rows: list[sqlite3.Row] = []
    held_keys: list[str] = []
    task_adoption: dict[str, Any] | None = None
    observed_at_unix_ns = 0
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            observed_at_unix_ns = time.time_ns()
            connection.execute(
                "DELETE FROM task_authority_adoptions WHERE expires_at_unix<=? "
                "AND lease_owner_id NOT LIKE 'bureau-run:%'",
                (now,),
            )
            if delegated_task_id is not None:
                terminalization = connection.execute(
                    "SELECT transition_sha256 FROM task_terminalizations WHERE task_id=?",
                    (delegated_task_id,),
                ).fetchone()
                if terminalization is not None:
                    raise ValueError("delegated task authority has been terminalized")
                existing_adoption = connection.execute(
                    "SELECT * FROM task_authority_adoptions WHERE task_id=?",
                    (delegated_task_id,),
                ).fetchone()
                adoption_material = {
                    "schema_version": 1,
                    "kind": TASK_AUTHORITY_ADOPTION_KIND,
                    "task_id": delegated_task_id,
                    "guard_owner_id": guard_owner,
                    "lease_owner_id": lease_owner,
                    "resource_keys_sha256": hashlib.sha256(
                        _canonical_json(delegated_resource_keys).encode("utf-8")
                    ).hexdigest(),
                    "lease_bindings_sha256": delegated_bindings_sha256,
                    "acquired_at_unix": now,
                    "expires_at_unix": task_adoption_expires,
                }
                adoption_sha256 = hashlib.sha256(
                    _canonical_json(adoption_material).encode("utf-8")
                ).hexdigest()
                if existing_adoption is not None:
                    if existing_adoption["guard_owner_id"] != guard_owner:
                        raise ResourceConflict(
                            f"gate:task-authority:{delegated_task_id}",
                            existing_adoption["guard_owner_id"],
                            int(existing_adoption["expires_at_unix"]),
                        )
                    if existing_adoption["binding_sha256"] != adoption_sha256:
                        raise ValueError("task authority adoption replay drift")
                else:
                    connection.execute(
                        "INSERT INTO task_authority_adoptions("
                        "task_id, guard_owner_id, lease_owner_id, acquired_at_unix, "
                        "expires_at_unix, binding_sha256) VALUES(?, ?, ?, ?, ?, ?)",
                        (
                            delegated_task_id,
                            guard_owner,
                            lease_owner,
                            now,
                            task_adoption_expires,
                            adoption_sha256,
                        ),
                    )
                task_adoption = {**adoption_material, "binding_sha256": adoption_sha256}
            rows = connection.execute(
                "SELECT * FROM leases WHERE expires_at_unix>? ORDER BY resource_key",
                (now,),
            ).fetchall()
            if delegated_task_id is not None:
                delegated_rows = {
                    row["resource_key"]: row
                    for row in rows
                    if row["resource_key"] in delegated_resource_keys
                }
                bindings: list[dict[str, str]] = []
                for delegated_key in delegated_resource_keys:
                    delegated_row = delegated_rows.get(delegated_key)
                    if delegated_row is None:
                        raise ValueError(
                            f"delegated task lease is not live: {delegated_key}"
                        )
                    if delegated_row["owner_id"] != lease_owner:
                        raise ResourceConflict(
                            delegated_key,
                            delegated_row["owner_id"],
                            delegated_row["expires_at_unix"],
                        )
                    delegated_metadata = _row_metadata(delegated_row)
                    _, observed_delegated_sha256 = _metadata(delegated_metadata)
                    if delegated_row["metadata_sha256"] != observed_delegated_sha256:
                        raise ValueError(
                            f"delegated task lease metadata integrity mismatch: {delegated_key}"
                        )
                    if delegated_metadata.get("task_id") != delegated_task_id:
                        raise ValueError(
                            f"delegated task lease metadata task mismatch: {delegated_key}"
                        )
                    bindings.append(
                        {
                            "resource_key": delegated_key,
                            "metadata_sha256": delegated_row["metadata_sha256"],
                        }
                    )
                observed_bindings_sha256 = hashlib.sha256(
                    _canonical_json(bindings).encode("utf-8")
                ).hexdigest()
                if observed_bindings_sha256 != delegated_bindings_sha256:
                    raise ValueError("delegated task lease bindings changed")
            if delegated_operator is not None:
                operator_rows = [row for row in rows if row["owner_id"] == lease_owner]
                operator_keys = [str(row["resource_key"]) for row in operator_rows]
                if operator_keys != delegated_resource_keys:
                    raise ValueError(
                        "delegated Operator lease set changed after signing"
                    )
                operator_by_key = {row["resource_key"]: row for row in operator_rows}
                observed_operator_snapshots: list[dict[str, Any]] = []
                for expected_snapshot in delegated_operator_snapshots:
                    delegated_key = str(expected_snapshot["resource_key"])
                    delegated_row = operator_by_key.get(delegated_key)
                    if delegated_row is None:
                        raise ValueError(
                            f"delegated Operator lease is not live: {delegated_key}"
                        )
                    delegated_metadata = _row_metadata(delegated_row)
                    _, observed_delegated_sha256 = _metadata(delegated_metadata)
                    if delegated_row["metadata_sha256"] != observed_delegated_sha256:
                        raise ValueError(
                            f"delegated Operator lease metadata integrity mismatch: {delegated_key}"
                        )
                    observed_snapshot = {
                        field: delegated_row[field] for field in LEASE_SNAPSHOT_KEYS
                    }
                    if observed_snapshot != expected_snapshot:
                        raise ValueError(
                            f"delegated Operator lease snapshot changed: {delegated_key}"
                        )
                    observed_operator_snapshots.append(observed_snapshot)
                observed_bindings_sha256 = hashlib.sha256(
                    _canonical_json(observed_operator_snapshots).encode("utf-8")
                ).hexdigest()
                if observed_bindings_sha256 != delegated_bindings_sha256:
                    raise ValueError("delegated Operator lease bindings changed")
            if delegated_bureau is not None:
                _require_unretired_bureau_owner(connection, lease_owner)
                _require_no_bureau_executor(connection, lease_owner)
                bureau_rows = [row for row in rows if row["owner_id"] == lease_owner]
                bureau_keys = [str(row["resource_key"]) for row in bureau_rows]
                if bureau_keys != delegated_resource_keys:
                    raise ValueError("delegated Bureau lease set changed after signing")
                bureau_by_key = {row["resource_key"]: row for row in bureau_rows}
                observed_bureau_snapshots: list[dict[str, Any]] = []
                for expected_snapshot in delegated_bureau_snapshots:
                    delegated_key = str(expected_snapshot["resource_key"])
                    delegated_row = bureau_by_key.get(delegated_key)
                    if delegated_row is None:
                        raise ValueError(f"delegated Bureau lease is not live: {delegated_key}")
                    observed_snapshot = {field: delegated_row[field] for field in LEASE_SNAPSHOT_KEYS}
                    if observed_snapshot != expected_snapshot:
                        raise ValueError(f"delegated Bureau lease snapshot changed: {delegated_key}")
                    observed_bureau_snapshots.append(observed_snapshot)
                if hashlib.sha256(_canonical_json(observed_bureau_snapshots).encode("utf-8")).hexdigest() != delegated_bindings_sha256:
                    raise ValueError("delegated Bureau lease bindings changed")
            existing_owned_keys: set[str] = set()
            delegated_operator_target_keys: set[str] = set()
            delegated_bureau_target_keys: set[str] = set()
            for row in rows:
                row_key = row["resource_key"]
                row_metadata = _row_metadata(row)
                _, observed_metadata_sha256 = _metadata(row_metadata)
                if row["metadata_sha256"] != observed_metadata_sha256:
                    raise ResourceConflict(
                        row_key, row["owner_id"], row["expires_at_unix"]
                    )
                row_scope = _scope_manifest_from_metadata(row_metadata, required=False)
                row_path = _resource_path_value(row_key)
                row_repo_scope = _repository_resource_scope(
                    row_key, repository=canonical_repository
                )
                operation_nonconflict = None
                if (
                    row_repo_scope is not None
                    and row_repo_scope["repository"] == canonical_repository
                    and row_repo_scope["scope_kind"] == "operation"
                ):
                    operation_nonconflict = _operation_merge_nonconflict_evidence(
                        row_metadata,
                        resource_key=row_key,
                        repository=canonical_repository,
                        guarded_branches=guarded_branches,
                        merge_pull_request=_merge_guard_pull_request(normalized_metadata),
                    )
                    if operation_nonconflict is not None:
                        operation_nonconflicts.append(
                            {
                                **operation_nonconflict,
                                "direction": "existing-operation-to-merge",
                                "lease_owner_id": row["owner_id"],
                                "lease_metadata_sha256": row["metadata_sha256"],
                            }
                        )
                repo_resource_relevant = (
                    row_repo_scope is not None
                    and row_repo_scope["repository"] == canonical_repository
                    and operation_nonconflict is None
                    and (
                        row_repo_scope["scope_kind"] != "branch"
                        or guarded_branches is None
                        or row_repo_scope["scope_value"] in guarded_branches
                    )
                )
                same_scope_repository = (
                    row_scope is not None
                    and row_scope["repository"] == canonical_repository
                )
                scoped_paths = _scope_path_values(row_scope)
                scope_is_mutating = (
                    row_scope is not None
                    and bool(set(row_scope.get("effects", [])) - {"read"})
                )
                scope_is_broad_mutation = (
                    same_scope_repository
                    and not scoped_paths
                    and scope_is_mutating
                )
                scope_is_unattested_mutation = (
                    same_scope_repository
                    and scope_is_mutating
                    and row_metadata.get("scope_manifest_complete") is not True
                )
                relevant = (
                    row_key in keys
                    or repo_resource_relevant
                    or (
                        row_path is not None
                        and _paths_overlap_any([row_path], normalized_changed_paths)
                    )
                    or (
                        same_scope_repository
                        and _paths_overlap_any(scoped_paths, normalized_changed_paths)
                    )
                    or scope_is_broad_mutation
                    or scope_is_unattested_mutation
                )
                if not relevant:
                    continue
                snapshot = _public(row)
                observed.append(snapshot)
                same_lease_owner = row["owner_id"] == lease_owner
                if (
                    delegated_operator is not None
                    and same_lease_owner
                    and row_key in delegated_resource_keys
                ):
                    delegated_operator_target_keys.add(str(row_key))
                if (
                    delegated_bureau is not None
                    and same_lease_owner
                    and row_key in delegated_resource_keys
                ):
                    delegated_bureau_target_keys.add(str(row_key))
                if same_lease_owner:
                    if (
                        delegated_operator_authority_key is not None
                        and row_key == delegated_operator_authority_key
                    ):
                        raise ResourceConflict(
                            row_key, row["owner_id"], row["expires_at_unix"]
                        )
                    if row_key.startswith("gate:github-merge:"):
                        raise ResourceConflict(
                            row_key, row["owner_id"], row["expires_at_unix"]
                        )
                    if (
                        (delegated_task_id is not None or delegated_operator is not None or delegated_bureau is not None)
                        and row_key not in delegated_resource_keys
                    ):
                        raise ResourceConflict(
                            row_key, row["owner_id"], row["expires_at_unix"]
                        )
                    if row_key in keys:
                        existing_owned_keys.add(row_key)
                    continue
                raise ResourceConflict(
                    row_key, row["owner_id"], row["expires_at_unix"]
                )

            if delegated_operator is not None and not delegated_operator_target_keys:
                raise ValueError(
                    "delegated Operator leases do not bind the merge target"
                )
            if delegated_bureau is not None and not delegated_bureau_target_keys:
                raise ValueError(
                    "delegated Bureau leases do not bind the merge target"
                )
            keys_to_acquire = [
                key for key in keys if key not in existing_owned_keys
            ]
            for key in keys_to_acquire:
                connection.execute(
                    """
                    INSERT INTO leases(
                        resource_key, owner_id, purpose, acquired_at_unix,
                        updated_at_unix, expires_at_unix, metadata_sha256,
                        metadata_json, reclaimed_from_owner
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, NULL)
                    ON CONFLICT(resource_key) DO UPDATE SET
                        owner_id=excluded.owner_id,
                        purpose=excluded.purpose,
                        acquired_at_unix=excluded.acquired_at_unix,
                        updated_at_unix=excluded.updated_at_unix,
                        expires_at_unix=excluded.expires_at_unix,
                        metadata_sha256=excluded.metadata_sha256,
                        metadata_json=excluded.metadata_json,
                        reclaimed_from_owner=leases.owner_id
                    """,
                    (
                        key,
                        guard_owner,
                        lease_purpose,
                        now,
                        now,
                        expires,
                        metadata_sha256,
                        metadata_json,
                    ),
                )
            if keys_to_acquire:
                acquired_rows = connection.execute(
                    f"SELECT * FROM leases WHERE resource_key IN ({','.join('?' for _ in keys_to_acquire)}) "
                    "ORDER BY resource_key",
                    keys_to_acquire,
                ).fetchall()
            held_keys = sorted(keys_to_acquire)
            connection.commit()
        except Exception:
            connection.rollback()
            raise
    return {
        "guard_owner_id": guard_owner,
        "lease_owner_id": lease_owner,
        "repository": canonical_repository,
        "changed_paths": normalized_changed_paths,
        "relative_changed_paths": relative_changed_paths,
        "changed_paths_sha256": hashlib.sha256(
            _canonical_json(relative_changed_paths).encode("utf-8")
        ).hexdigest(),
        "observed_at_unix": now,
        "observed_at_unix_ns": observed_at_unix_ns,
        "expires_at_unix": expires,
        "observed_leases": observed,
        "operation_nonconflicts": operation_nonconflicts,
        "operation_nonconflicts_sha256": hashlib.sha256(
            _canonical_json(operation_nonconflicts).encode("utf-8")
        ).hexdigest(),
        "acquired_leases": [_public(row) for row in acquired_rows],
        "held_resource_keys": held_keys,
        "resource_keys": keys,
        "delegated_task_id": delegated_task_id,
        "delegated_task_resource_keys": (
            delegated_resource_keys if delegated_task_id is not None else []
        ),
        "task_authority_adoption": task_adoption,
        "delegated_operator_lease_owner_id": (
            lease_owner if delegated_operator is not None else None
        ),
        "delegated_operator_resource_keys": (
            delegated_resource_keys if delegated_operator is not None else []
        ),
        "delegated_operator_target_resource_keys": (
            sorted(delegated_operator_target_keys)
            if delegated_operator is not None
            else []
        ),
        "delegated_operator_lease_snapshots": (
            delegated_operator_snapshots if delegated_operator is not None else []
        ),
        "delegated_operator_lease_bindings_sha256": (
            delegated_bindings_sha256 if delegated_operator is not None else None
        ),
        "delegated_operator_delegation_sha256": (
            delegated_operator_delegation_sha256
            if delegated_operator is not None
            else None
        ),
        "delegated_operator_authority_key": delegated_operator_authority_key,
        "delegated_bureau_run_id": delegated_bureau_run_id,
        "delegated_bureau_resource_keys": (
            delegated_resource_keys if delegated_bureau is not None else []
        ),
        "delegated_bureau_target_resource_keys": (
            sorted(delegated_bureau_target_keys)
            if delegated_bureau is not None
            else []
        ),
        "delegated_bureau_lease_snapshots": (
            delegated_bureau_snapshots if delegated_bureau is not None else []
        ),
        "delegated_bureau_lease_bindings_sha256": (
            delegated_bindings_sha256 if delegated_bureau is not None else None
        ),
        "delegated_bureau_delegation_sha256": (
            delegated_bureau_delegation_sha256 if delegated_bureau is not None else None
        ),
    }


def _validate_user_systemd_uncertainty_fence(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise RuntimeError("user-systemd uncertainty fence is malformed")
    required = {
        "schema_version", "kind", "fence_id", "owner_id", "unit", "action",
        "phase", "resource_keys", "resource_keys_sha256", "lease_snapshots",
        "lease_bindings_sha256", "created_at_unix", "updated_at_unix",
        "cleared_at_unix", "clearance",
    }
    if set(value) != required:
        raise RuntimeError("user-systemd uncertainty fence shape is invalid")
    if value.get("schema_version") != 1 or value.get("kind") != USER_SYSTEMD_UNCERTAINTY_KIND:
        raise RuntimeError("user-systemd uncertainty fence contract is invalid")
    fence_id = value.get("fence_id")
    if not isinstance(fence_id, str) or re.fullmatch(r"[0-9a-f]{32}", fence_id) is None:
        raise RuntimeError("user-systemd uncertainty fence id is invalid")
    owner = _owner(value.get("owner_id"))
    if DIRECT_OPERATOR_OWNER_RE.fullmatch(owner) is None:
        raise RuntimeError("user-systemd uncertainty fence owner is invalid")
    unit = value.get("unit")
    action = value.get("action")
    phase = value.get("phase")
    if not isinstance(unit, str) or SERVICE_RE.fullmatch(unit) is None:
        raise RuntimeError("user-systemd uncertainty fence unit is invalid")
    if not isinstance(action, str) or SERVICE_RE.fullmatch(action) is None:
        raise RuntimeError("user-systemd uncertainty fence action is invalid")
    if phase not in USER_SYSTEMD_UNCERTAINTY_PHASES:
        raise RuntimeError("user-systemd uncertainty fence phase is invalid")
    raw_keys = value.get("resource_keys")
    if not isinstance(raw_keys, list):
        raise RuntimeError("user-systemd uncertainty resource keys are invalid")
    keys = normalize_resource_keys(raw_keys)
    if keys != raw_keys:
        raise RuntimeError("user-systemd uncertainty resource keys are not canonical")
    service_key = f"service:user-systemd:{unit}"
    if service_key not in keys:
        raise RuntimeError("user-systemd uncertainty fence is missing exact unit authority")
    if "component:user-systemd-manager" in keys:
        raise RuntimeError("user-systemd uncertainty fence must not use global manager authority")
    extra_keys = [key for key in keys if key != service_key]
    max_path_keys = 2 if action in USER_SYSTEMD_UNIT_FILE_ACTIONS else 1
    if phase == "stop_recovery":
        max_path_keys += 1
    if len(extra_keys) > max_path_keys or any(
        not key.startswith("path:") for key in extra_keys
    ):
        raise RuntimeError("user-systemd uncertainty fence has unsupported authority keys")
    if value.get("resource_keys_sha256") != hashlib.sha256(
        _canonical_json(keys).encode("utf-8")
    ).hexdigest():
        raise RuntimeError("user-systemd uncertainty resource digest is invalid")
    snapshots = _normalize_mutation_lease_snapshots(
        value.get("lease_snapshots"),
        expected_owner_id=owner,
        resource_keys=keys,
    )
    if value.get("lease_bindings_sha256") != hashlib.sha256(
        _canonical_json(snapshots).encode("utf-8")
    ).hexdigest():
        raise RuntimeError("user-systemd uncertainty lease digest is invalid")
    for field in ("created_at_unix", "updated_at_unix"):
        item = value.get(field)
        if not isinstance(item, int) or isinstance(item, bool) or item < 0:
            raise RuntimeError(f"user-systemd uncertainty {field} is invalid")
    if value["updated_at_unix"] < value["created_at_unix"]:
        raise RuntimeError("user-systemd uncertainty timestamps are invalid")
    cleared_at = value.get("cleared_at_unix")
    clearance = value.get("clearance")
    if cleared_at is None:
        if clearance is not None:
            raise RuntimeError("active user-systemd uncertainty has clearance data")
    else:
        if (
            not isinstance(cleared_at, int)
            or isinstance(cleared_at, bool)
            or cleared_at < value["created_at_unix"]
            or cleared_at > value["updated_at_unix"]
            or not isinstance(clearance, dict)
        ):
            raise RuntimeError("user-systemd uncertainty clearance is invalid")
        if set(clearance) != {"outcome", "evidence_sha256", "cleared_at_unix"}:
            raise RuntimeError("user-systemd uncertainty clearance shape is invalid")
        if clearance.get("outcome") not in {
            "definite_action_result", "terminal_readback", "pre_effect_abort"
        }:
            raise RuntimeError("user-systemd uncertainty clearance outcome is invalid")
        evidence_sha256 = clearance.get("evidence_sha256")
        if (
            not isinstance(evidence_sha256, str)
            or SHA256_RE.fullmatch(evidence_sha256) is None
            or clearance.get("cleared_at_unix") != cleared_at
        ):
            raise RuntimeError("user-systemd uncertainty clearance evidence is invalid")
    return {
        **value,
        "owner_id": owner,
        "resource_keys": keys,
        "lease_snapshots": snapshots,
    }


def _user_systemd_uncertainty_metadata_key(unit: str) -> str:
    if not isinstance(unit, str) or SERVICE_RE.fullmatch(unit) is None:
        raise ValueError("user-systemd uncertainty unit is invalid")
    service_key = f"service:user-systemd:{unit}"
    digest = hashlib.sha256(service_key.encode("utf-8")).hexdigest()
    return f"{USER_SYSTEMD_UNCERTAINTY_METADATA_PREFIX}{digest}"


def _user_systemd_uncertainties_from_connection(
    connection: sqlite3.Connection,
) -> list[tuple[str, dict[str, Any]]]:
    rows = connection.execute(
        "SELECT key, value FROM metadata WHERE key GLOB ? ORDER BY key",
        (f"{USER_SYSTEMD_UNCERTAINTY_METADATA_PREFIX}*",),
    ).fetchall()
    fences: list[tuple[str, dict[str, Any]]] = []
    for row in rows:
        metadata_key = str(row[0])
        try:
            decoded = json.loads(str(row[1]))
        except json.JSONDecodeError as exc:
            raise RuntimeError("user-systemd uncertainty metadata is not JSON") from exc
        fence = _validate_user_systemd_uncertainty_fence(decoded)
        if metadata_key != _user_systemd_uncertainty_metadata_key(fence["unit"]):
            raise RuntimeError("user-systemd uncertainty metadata key is invalid")
        fences.append((metadata_key, fence))
    return fences


def _user_systemd_uncertainty_by_id(
    connection: sqlite3.Connection,
    fence_id: str,
) -> tuple[str, dict[str, Any]] | None:
    matches = [
        (metadata_key, fence)
        for metadata_key, fence in _user_systemd_uncertainties_from_connection(connection)
        if fence["fence_id"] == fence_id
    ]
    if len(matches) > 1:
        raise RuntimeError("user-systemd uncertainty fence id is duplicated")
    return matches[0] if matches else None


def _user_systemd_uncertainty_history_metadata_key(fence_id: str) -> str:
    if (
        not isinstance(fence_id, str)
        or re.fullmatch(r"[0-9a-f]{32}", fence_id) is None
    ):
        raise ValueError("user-systemd uncertainty fence id is invalid")
    return f"{USER_SYSTEMD_UNCERTAINTY_HISTORY_METADATA_PREFIX}{fence_id}"


def _user_systemd_uncertainty_history_by_id(
    connection: sqlite3.Connection,
    fence_id: str,
) -> dict[str, Any] | None:
    metadata_key = _user_systemd_uncertainty_history_metadata_key(fence_id)
    row = connection.execute(
        "SELECT value FROM metadata WHERE key=?",
        (metadata_key,),
    ).fetchone()
    if row is None:
        return None
    try:
        decoded = json.loads(str(row[0]))
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            "user-systemd uncertainty history metadata is not JSON"
        ) from exc
    fence = _validate_user_systemd_uncertainty_fence(decoded)
    if fence["fence_id"] != fence_id or fence["cleared_at_unix"] is None:
        raise RuntimeError("user-systemd uncertainty history binding is invalid")
    return fence


def user_systemd_uncertainty_status(
    resource_keys: Iterable[str] = (),
) -> dict[str, Any] | None:
    raw_keys = list(resource_keys)
    wanted = normalize_resource_keys(raw_keys) if raw_keys else []
    with closing(_database()) as connection, connection:
        active = [
            fence
            for _, fence in _user_systemd_uncertainties_from_connection(connection)
            if fence["cleared_at_unix"] is None
            and (
                not wanted
                or set(wanted).intersection(fence["resource_keys"])
            )
        ]
    if not active:
        return None
    if len(active) > 1:
        raise RuntimeError(
            "multiple active user-systemd uncertainty fences require exact resource keys"
        )
    return active[0]


def _user_systemd_uncertainty_overlap(
    fence: dict[str, Any],
    *,
    requested: set[str],
    requested_exact_paths: list[str],
    requested_scope: dict[str, Any] | None,
) -> str | None:
    """Return the same conflict key for discovery and atomic acquisition."""
    overlap = sorted(requested.intersection(fence["resource_keys"]))
    if overlap:
        return overlap[0]
    fence_paths = [
        key.removeprefix("path:")
        for key in fence["resource_keys"]
        if key.startswith("path:")
    ]
    if fence["action"] in USER_SYSTEMD_UNIT_FILE_ACTIONS:
        for requested_path in requested_exact_paths:
            for fence_path in fence_paths:
                if _path_scope_contains(fence_path, requested_path):
                    return f"path:{fence_path}"
    if requested_scope is not None:
        for scope_path in requested_scope["paths"]:
            for fence_path in fence_paths:
                if _path_scope_contains(scope_path, fence_path):
                    return f"path:{fence_path}"
    return None


def user_systemd_uncertainties_for_acquisition(
    resource_keys: Iterable[str],
    *,
    owner_id: str,
    metadata: dict[str, Any],
) -> list[dict[str, Any]]:
    """Observe exactly the fences that would conflict with the proposed scope.

    This is advisory only. Acquisition repeats the same predicate under its
    writer transaction, including fences created after this observation.
    """
    keys = normalize_resource_keys(resource_keys)
    owner = _owner(owner_id)
    requested = set(keys)
    exact_paths = [key.removeprefix("path:") for key in keys if key.startswith("path:")]
    scope = _hierarchical_path_scope(keys, metadata, owner_id=owner)
    with closing(_database()) as connection, connection:
        return [
            fence
            for _, fence in _user_systemd_uncertainties_from_connection(connection)
            if fence["cleared_at_unix"] is None
            and _user_systemd_uncertainty_overlap(
                fence, requested=requested, requested_exact_paths=exact_paths,
                requested_scope=scope,
            ) is not None
        ]


def _check_user_systemd_uncertainty_conflicts(
    connection: sqlite3.Connection,
    *,
    keys: list[str],
    owner: str | None = None,
    metadata: dict[str, Any] | None = None,
    allowed_stop_recovery_fence_id: str | None = None,
) -> bool:
    requested = set(keys)
    requested_exact_paths = [
        key.removeprefix("path:") for key in keys if key.startswith("path:")
    ]
    requested_scope = (
        _hierarchical_path_scope(keys, metadata, owner_id=owner)
        if owner is not None and metadata is not None
        else None
    )
    allowed_stop_recovery_seen = False
    for _, fence in _user_systemd_uncertainties_from_connection(connection):
        if fence["cleared_at_unix"] is not None:
            continue
        stop_recovery_allowed = (
            allowed_stop_recovery_fence_id is not None
            and fence["fence_id"] == allowed_stop_recovery_fence_id
            and owner is not None
            and DIRECT_OPERATOR_OWNER_RE.fullmatch(owner) is not None
            and metadata is not None
            and metadata.get("unit") == fence["unit"]
            and metadata.get("action") == "stop"
            and set(fence["resource_keys"]).issubset(requested)
            and all(
                key == f"service:user-systemd:{fence['unit']}"
                or key.startswith("path:")
                for key in requested
            )
        )
        if stop_recovery_allowed:
            allowed_stop_recovery_seen = True
            continue
        overlap = _user_systemd_uncertainty_overlap(
            fence, requested=requested,
            requested_exact_paths=requested_exact_paths,
            requested_scope=requested_scope,
        )
        if overlap is not None:
            raise ResourceUncertaintyConflict(
                overlap, fence["fence_id"], fence["unit"], fence["phase"]
            )
    return allowed_stop_recovery_seen


def prepare_user_systemd_uncertainty_fence(
    owner_id: str,
    resource_keys: Iterable[str],
    *,
    expected_leases: list[dict[str, Any]],
    unit: str,
    action: str,
) -> dict[str, Any]:
    owner = _owner(owner_id)
    if DIRECT_OPERATOR_OWNER_RE.fullmatch(owner) is None:
        raise ValueError("user-systemd uncertainty requires a direct Operator owner")
    keys = normalize_resource_keys(resource_keys)
    if not isinstance(unit, str) or SERVICE_RE.fullmatch(unit) is None:
        raise ValueError("user-systemd uncertainty unit is invalid")
    if not isinstance(action, str) or SERVICE_RE.fullmatch(action) is None:
        raise ValueError("user-systemd uncertainty action is invalid")
    service_key = f"service:user-systemd:{unit}"
    if service_key not in keys:
        raise ValueError("user-systemd uncertainty requires exact unit authority")
    if "component:user-systemd-manager" in keys:
        raise ValueError("user-systemd uncertainty must not use global manager authority")
    extra_keys = [key for key in keys if key != service_key]
    max_path_keys = 2 if action in USER_SYSTEMD_UNIT_FILE_ACTIONS else 1
    if len(extra_keys) > max_path_keys or any(
        not key.startswith("path:") for key in extra_keys
    ):
        raise ValueError("user-systemd uncertainty has unsupported authority keys")
    snapshots = _normalize_mutation_lease_snapshots(
        expected_leases,
        expected_owner_id=owner,
        resource_keys=keys,
    )
    now = _now()
    material = {
        "schema_version": 1,
        "kind": USER_SYSTEMD_UNCERTAINTY_KIND,
        "fence_id": os.urandom(16).hex(),
        "owner_id": owner,
        "unit": unit,
        "action": action,
        "phase": "prepared",
        "resource_keys": keys,
        "resource_keys_sha256": hashlib.sha256(
            _canonical_json(keys).encode("utf-8")
        ).hexdigest(),
        "lease_snapshots": snapshots,
        "lease_bindings_sha256": hashlib.sha256(
            _canonical_json(snapshots).encode("utf-8")
        ).hexdigest(),
        "created_at_unix": now,
        "updated_at_unix": now,
        "cleared_at_unix": None,
        "clearance": None,
    }
    metadata_key = _user_systemd_uncertainty_metadata_key(unit)
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            _check_user_systemd_uncertainty_conflicts(connection, keys=keys)
            placeholders = ",".join("?" for _ in keys)
            rows = connection.execute(
                f"SELECT * FROM leases WHERE resource_key IN ({placeholders}) ORDER BY resource_key",
                keys,
            ).fetchall()
            observed = [_release_lease_snapshot(row) for row in rows]
            if observed != snapshots:
                raise RuntimeError(
                    "user-systemd lease set changed before uncertainty fence persistence"
                )
            connection.execute(
                "INSERT INTO metadata(key, value) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (metadata_key, _canonical_json(material)),
            )
            connection.commit()
        except Exception:
            connection.rollback()
            raise
    return _validate_user_systemd_uncertainty_fence(material)


def update_user_systemd_uncertainty_fence(
    fence_id: str,
    *,
    phase: str,
) -> dict[str, Any]:
    if not isinstance(fence_id, str) or re.fullmatch(r"[0-9a-f]{32}", fence_id) is None:
        raise ValueError("user-systemd uncertainty fence id is invalid")
    if phase not in USER_SYSTEMD_UNCERTAINTY_PHASES:
        raise ValueError("user-systemd uncertainty phase is invalid")
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            found = _user_systemd_uncertainty_by_id(connection, fence_id)
            if found is None:
                raise RuntimeError("active user-systemd uncertainty fence changed")
            metadata_key, fence = found
            if fence["cleared_at_unix"] is not None:
                raise RuntimeError("active user-systemd uncertainty fence changed")
            updated = {**fence, "phase": phase, "updated_at_unix": _now()}
            connection.execute(
                "UPDATE metadata SET value=? WHERE key=?",
                (_canonical_json(updated), metadata_key),
            )
            connection.commit()
        except Exception:
            connection.rollback()
            raise
    return _validate_user_systemd_uncertainty_fence(updated)


def rebind_user_systemd_stop_recovery_fence(
    fence_id: str,
    owner_id: str,
    resource_keys: Iterable[str],
    *,
    expected_leases: list[dict[str, Any]],
) -> dict[str, Any]:
    """Atomically bind an active uncertainty fence to exact stop-recovery authority."""
    if not isinstance(fence_id, str) or re.fullmatch(r"[0-9a-f]{32}", fence_id) is None:
        raise ValueError("user-systemd uncertainty fence id is invalid")
    owner = _owner(owner_id)
    if DIRECT_OPERATOR_OWNER_RE.fullmatch(owner) is None:
        raise ValueError("user-systemd stop recovery requires a direct Operator owner")
    keys = normalize_resource_keys(resource_keys)
    snapshots = _normalize_mutation_lease_snapshots(
        expected_leases,
        expected_owner_id=owner,
        resource_keys=keys,
    )
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            found = _user_systemd_uncertainty_by_id(connection, fence_id)
            if found is None:
                raise RuntimeError("active user-systemd uncertainty fence changed")
            metadata_key, fence = found
            if fence["cleared_at_unix"] is not None:
                raise RuntimeError("active user-systemd uncertainty fence changed")
            prior_keys = set(fence["resource_keys"])
            requested_keys = set(keys)
            if not prior_keys.issubset(requested_keys):
                raise RuntimeError(
                    "stop recovery may not drop prior user-systemd fence authority"
                )
            added_keys = sorted(requested_keys - prior_keys)
            if len(added_keys) > 1 or any(
                not key.startswith("path:") for key in added_keys
            ):
                raise RuntimeError(
                    "stop recovery may add at most one exact fragment path authority"
                )
            allowed = _check_user_systemd_uncertainty_conflicts(
                connection,
                keys=keys,
                owner=owner,
                metadata={"unit": fence["unit"], "action": "stop"},
                allowed_stop_recovery_fence_id=fence_id,
            )
            if not allowed:
                raise RuntimeError("stop recovery fence binding changed")
            placeholders = ",".join("?" for _ in keys)
            rows = connection.execute(
                f"SELECT * FROM leases WHERE resource_key IN ({placeholders}) ORDER BY resource_key",
                keys,
            ).fetchall()
            observed = [_release_lease_snapshot(row) for row in rows]
            if observed != snapshots:
                raise RuntimeError(
                    "stop recovery lease set changed before fence rebind"
                )
            updated = {
                **fence,
                "owner_id": owner,
                "phase": "stop_recovery",
                "resource_keys": keys,
                "resource_keys_sha256": hashlib.sha256(
                    _canonical_json(keys).encode("utf-8")
                ).hexdigest(),
                "lease_snapshots": snapshots,
                "lease_bindings_sha256": hashlib.sha256(
                    _canonical_json(snapshots).encode("utf-8")
                ).hexdigest(),
                "updated_at_unix": _now(),
            }
            updated = _validate_user_systemd_uncertainty_fence(updated)
            connection.execute(
                "UPDATE metadata SET value=? WHERE key=?",
                (_canonical_json(updated), metadata_key),
            )
            connection.commit()
        except Exception:
            connection.rollback()
            raise
    return updated


def clear_user_systemd_uncertainty_fence(
    fence_id: str,
    *,
    outcome: str,
    evidence_sha256: str,
    expected_reconciliation_fence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if not isinstance(fence_id, str) or re.fullmatch(r"[0-9a-f]{32}", fence_id) is None:
        raise ValueError("user-systemd uncertainty fence id is invalid")
    if outcome not in {"definite_action_result", "terminal_readback", "pre_effect_abort"}:
        raise ValueError("user-systemd uncertainty clearance outcome is invalid")
    if not isinstance(evidence_sha256, str) or SHA256_RE.fullmatch(evidence_sha256) is None:
        raise ValueError("user-systemd uncertainty evidence digest is invalid")
    if expected_reconciliation_fence is not None:
        expected_reconciliation_fence = _validate_user_systemd_uncertainty_fence(
            expected_reconciliation_fence
        )
        if (
            outcome != "terminal_readback"
            or expected_reconciliation_fence["fence_id"] != fence_id
            or expected_reconciliation_fence["cleared_at_unix"] is not None
        ):
            raise ValueError("invalid unowned terminal reconciliation binding")
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            found = _user_systemd_uncertainty_by_id(connection, fence_id)
            if found is None:
                if expected_reconciliation_fence is not None:
                    raise RuntimeError("user-systemd reconciliation fence changed")
                historical = _user_systemd_uncertainty_history_by_id(
                    connection, fence_id
                )
                if historical is None:
                    raise RuntimeError("user-systemd uncertainty fence changed")
                connection.commit()
                return historical
            metadata_key, fence = found
            if expected_reconciliation_fence is not None:
                if fence != expected_reconciliation_fence:
                    raise RuntimeError("user-systemd reconciliation fence changed")
                keys = fence["resource_keys"]
                placeholders = ",".join("?" for _ in keys)
                rows = connection.execute(
                    f"SELECT expires_at_unix FROM leases WHERE resource_key IN ({placeholders})",
                    keys,
                ).fetchall()
                now = _now()
                if any(
                    _is_live_lease(expires_at_unix=row["expires_at_unix"], now_unix=now)
                    for row in rows
                ):
                    raise RuntimeError("user-systemd reconciliation acquired live authority")
            if fence["cleared_at_unix"] is None:
                now = _now()
                updated = {
                    **fence,
                    "updated_at_unix": now,
                    "cleared_at_unix": now,
                    "clearance": {
                        "outcome": outcome,
                        "evidence_sha256": evidence_sha256,
                        "cleared_at_unix": now,
                    },
                }
            else:
                updated = fence
            updated = _validate_user_systemd_uncertainty_fence(updated)
            history_key = _user_systemd_uncertainty_history_metadata_key(fence_id)
            existing_history = connection.execute(
                "SELECT value FROM metadata WHERE key=?",
                (history_key,),
            ).fetchone()
            if existing_history is None:
                connection.execute(
                    "INSERT INTO metadata(key, value) VALUES(?, ?)",
                    (history_key, _canonical_json(updated)),
                )
            else:
                try:
                    historical = _validate_user_systemd_uncertainty_fence(
                        json.loads(str(existing_history[0]))
                    )
                except json.JSONDecodeError as exc:
                    raise RuntimeError(
                        "user-systemd uncertainty history metadata is not JSON"
                    ) from exc
                if historical != updated:
                    raise RuntimeError(
                        "user-systemd uncertainty history binding changed"
                    )
            connection.execute(
                "DELETE FROM metadata WHERE key=?",
                (metadata_key,),
            )
            connection.commit()
        except Exception:
            connection.rollback()
            raise
    return updated

def _check_active_scope_parent(connection, owner, keys, parent, metadata, purpose):
    """Fence the complete live file generation inside the acquisition transaction."""
    added, prior_digest, snapshots = parent
    if (
        added not in keys or len(keys) < 2 or not all(k.startswith("path:") for k in keys)
        or not SHA256_RE.fullmatch(prior_digest)
        or not SHA256_RE.fullmatch(metadata.get("claim_intent_sha256", ""))
        or metadata["claim_intent_sha256"] == prior_digest
        or owner != "bureau-run:" + metadata.get("run_id", "")
        or not metadata.get("task_id") or metadata.get("pickup_group") != "other"
        or purpose != f"Bureau coordinated pickup {metadata['run_id']} group other"
    ):
        raise ValueError("invalid active scope successor")
    expected = _normalize_mutation_lease_snapshots(
        snapshots, expected_owner_id=owner, resource_keys=sorted(set(keys) - {added})
    )
    rows = connection.execute(
        "SELECT * FROM leases WHERE owner_id=? ORDER BY resource_key", (owner,)
    ).fetchall()
    now = _now()
    if (
        [_release_lease_snapshot(r) for r in rows] != expected
        or connection.execute("SELECT 1 FROM leases WHERE resource_key=?", (added,)).fetchone()
        or any(r["expires_at_unix"] <= now for r in rows)
    ):
        raise RuntimeError("active scope lease generation changed")
    old = dict(metadata, claim_intent_sha256=prior_digest)
    old.pop(SERVER_LEASE_GENERATION_NONCE_KEY)
    for row in rows:
        observed = _row_metadata(row)
        # Normal pickup has no nonce. A recovered parent's nonce is already
        # bound by the exact snapshot and the metadata integrity check below.
        observed.pop(SERVER_LEASE_GENERATION_NONCE_KEY, None)
        if observed != old or row["purpose"] != purpose:
            raise RuntimeError("active scope parent metadata changed")


def acquire_resources(
    owner_id: str,
    resource_keys: Iterable[str],
    *,
    purpose: str,
    ttl_seconds: int = 3600,
    metadata: dict[str, Any] | None = None,
    nonconflict_proof: dict[str, Any] | None = None,
    admission_assessor: Any | None = None,
    _work_admission_mode: str = "normal",
    _preserve_live_same_owner: bool = False,
    _work_lane_no_renew_preserved: bool = False,
    _commit_precondition: Any | None = None,
    _user_systemd_stop_recovery_fence_id: str | None = None,
    _bureau_scope_generation: bool = False,
    _active_scope_journal: Any | None = None,
    _active_scope_parent: tuple[str, str, list[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    owner = _owner(owner_id)
    if _active_scope_parent is not None and (
        not _bureau_scope_generation or not callable(_active_scope_journal)
    ):
        raise ValueError("active scope requires guarded generation")
    if _bureau_scope_generation and (
        BUREAU_RUN_OWNER_RE.fullmatch(owner) is None or not callable(_commit_precondition)
    ):
        raise ValueError("scope generation requires a guarded Bureau run")
    task_owner_match = re.fullmatch(r"task:([0-9a-f]{24})", owner)
    keys = normalize_resource_keys(resource_keys)
    if any(key.startswith("gate:github-merge:") for key in keys):
        raise PermissionError(
            "GitHub merge gates require acquire_merge_guard_resources; "
            "generic acquisitions cannot create unbound merge guards"
        )
    lease_purpose = _purpose(purpose)
    ttl = _ttl(ttl_seconds)
    if metadata is not None and not isinstance(metadata, dict):
        raise ValueError("metadata must be an object")
    if _work_admission_mode not in {"normal", "convergence"}:
        raise ValueError("_work_admission_mode must be normal or convergence")
    if not isinstance(_preserve_live_same_owner, bool):
        raise ValueError("_preserve_live_same_owner must be boolean")
    if _commit_precondition is not None and not callable(_commit_precondition):
        raise ValueError("_commit_precondition must be callable")
    if _preserve_live_same_owner and task_owner_match is None:
        raise PermissionError("live lease preservation requires a task owner")
    if not isinstance(_work_lane_no_renew_preserved, bool):
        raise ValueError("_work_lane_no_renew_preserved must be boolean")
    if _work_lane_no_renew_preserved and re.fullmatch(r"lane:[0-9a-f]{32}", owner) is None:
        raise PermissionError("non-renewing Work Lane acquisition requires a lane owner")
    normalized_metadata: dict[str, Any] = {} if metadata is None else dict(metadata)
    if _user_systemd_stop_recovery_fence_id is not None:
        if (
            not isinstance(_user_systemd_stop_recovery_fence_id, str)
            or re.fullmatch(r"[0-9a-f]{32}", _user_systemd_stop_recovery_fence_id)
            is None
        ):
            raise ValueError("user-systemd stop recovery fence id is invalid")
        if DIRECT_OPERATOR_OWNER_RE.fullmatch(owner) is None:
            raise PermissionError(
                "user-systemd stop recovery requires a direct Operator owner"
            )
        recovery_unit = normalized_metadata.get("unit")
        if (
            normalized_metadata.get("action") != "stop"
            or not isinstance(recovery_unit, str)
            or SERVICE_RE.fullmatch(recovery_unit) is None
        ):
            raise PermissionError(
                "user-systemd stop recovery requires exact stop metadata"
            )
    if "lease_mode" in normalized_metadata:
        raise ValueError("metadata.lease_mode is not an authority surface")
    if SERVER_LEASE_GENERATION_NONCE_KEY in normalized_metadata:
        raise ValueError("metadata lease generation nonce is server-owned")
    if "work_admission" in normalized_metadata:
        raise ValueError("metadata.work_admission is not a public authority surface")
    if "scope_manifest" in normalized_metadata:
        normalized_metadata["scope_manifest"] = nonconflict.normalize_scope_manifest(
            normalized_metadata["scope_manifest"]
        )
    if OPERATION_SCOPE_METADATA_KEY in normalized_metadata:
        normalized_operation_scope = normalize_operation_scope(
            normalized_metadata[OPERATION_SCOPE_METADATA_KEY]
        )
        if normalized_operation_scope["resource_key"] not in keys:
            raise ValueError(
                "operation_scope resource_key must be part of the acquisition"
            )
        same_repository_operations = [
            key
            for key in keys
            if (
                scope := _repository_resource_scope(
                    key,
                    repository=normalized_operation_scope["repository"],
                )
            )
            is not None
            and scope["scope_kind"] == "operation"
        ]
        if same_repository_operations != [normalized_operation_scope["resource_key"]]:
            raise ValueError(
                "operation_scope must bind the acquisition's exact operation resource"
            )
        normalized_metadata[OPERATION_SCOPE_METADATA_KEY] = normalized_operation_scope
    bureau_contract = bureau_leases.enforce_bureau_lease_contract(
        keys, ttl_seconds=ttl, metadata=normalized_metadata
    )
    contract_emergency = (
        isinstance(bureau_contract, dict)
        and bureau_contract.get("phase") == "emergency-recovery"
    )
    bureau_emergency = (
        contract_emergency
        and keys == [bureau_leases.BROAD_BUREAU_REPOSITORY_KEY]
    )
    if contract_emergency and not bureau_emergency:
        raise ValueError(
            "emergency-recovery mode requires the exact broad Bureau repository key"
        )
    lease_mode = "emergency-recovery" if bureau_emergency else "normal"
    sanitized_value = bureau_leases.sanitize_bureau_metadata(keys, normalized_metadata)
    sanitized_metadata: dict[str, Any] = {} if sanitized_value is None else sanitized_value
    if bureau_emergency:
        sanitized_metadata["lease_mode"] = "emergency-recovery"
    now = _now()
    admission_evidence: list[dict[str, Any]] = []
    expired_reentry_expectations: dict[str, dict[str, Any]] = {}
    if "work_admission_mode" in normalized_metadata:
        raise ValueError(
            "metadata.work_admission_mode is not a public authority surface"
        )
    admission_mode = _work_admission_mode
    scope = normalized_metadata.get("scope_manifest")
    broad_repository_keys = [
        key
        for key in keys
        if key.startswith("repo:")
        and scoped_repository_resource_root(key) is None
    ]
    if lease_mode != "emergency-recovery":
        for broad_key in broad_repository_keys:
            repository = broad_key.removeprefix("repo:")
            if not os.path.lexists(os.path.join(repository, ".git")):
                continue
            existing = inspect_resource(broad_key)
            if (
                isinstance(existing, dict)
                and existing.get("owner_id") == owner
                and isinstance(existing.get("expires_at_unix"), int)
                and existing["expires_at_unix"] > now
            ):
                admission_evidence.append(
                    {
                        "repository": repository,
                        "decision": "allow",
                        "reason": "same-owner-live-lease-reentry",
                        "read_only": True,
                    }
                )
            elif not (
                isinstance(existing, dict)
                and isinstance(existing.get("expires_at_unix"), int)
                and existing["expires_at_unix"] > now
                and existing.get("owner_id") != owner
            ):
                requested_repository_scope = (
                    scope
                    if isinstance(scope, dict)
                    and f"repo:{scope.get('repository')}" == broad_key
                    else None
                )
                reentry_binding = _expired_same_owner_repository_reentry(
                    broad_key,
                    owner_id=owner,
                    purpose=lease_purpose,
                    metadata=sanitized_metadata,
                    now=now,
                )
                if reentry_binding is not None:
                    expired_reentry_expectations[broad_key] = reentry_binding[
                        "expected_lease"
                    ]
                if (
                    requested_repository_scope is not None
                    and set(requested_repository_scope["effects"]) == {"read"}
                ):
                    admission_evidence.append(
                        {
                            "repository": repository,
                            "decision": "allow",
                            "reason": "attested-read-only-scope",
                            "read_only": True,
                        }
                    )
                    continue
                assessor = admission_assessor or work_admission.require_repository_admission
                assessment = assessor(
                    mode=admission_mode,
                    repo=repository,
                    owner_id=owner,
                    operation="broad_repository_lease",
                    requested_scope=requested_repository_scope,
                    **(
                        {}
                        if reentry_binding is None
                        else {
                            key: reentry_binding[key]
                            for key in (
                                "target_path",
                                "branch",
                                "source_kind",
                                "source_id",
                            )
                        }
                    ),
                )
                if not isinstance(assessment, dict):
                    raise RuntimeError("work admission assessor returned invalid evidence")
                admission_decision = assessment.get("decision")
                convergence_blockers = assessment.get("blockers")
                terminal_convergence_only = (
                    admission_mode == "convergence"
                    and admission_decision == "converge_first"
                    and isinstance(convergence_blockers, list)
                    and bool(convergence_blockers)
                    and all(
                        isinstance(item, dict)
                        and item.get("code")
                        in {
                            "foreign-lifecycle-owner",
                            "worktree-convergence-required",
                        }
                        and item.get("state")
                        in work_admission.FOREIGN_LIFECYCLE_OWNER_CONVERGENCE_STATES
                        for item in convergence_blockers
                    )
                )
                if admission_decision != "allow" and not terminal_convergence_only:
                    raise work_admission.WorkAdmissionBlocked(assessment)
                if assessment.get("read_only") is not True:
                    raise RuntimeError(
                        "work admission assessor did not return read-only evidence"
                    )
                admission_evidence.append(assessment)
    if admission_evidence:
        sanitized_metadata["work_admission"] = _work_admission_metadata(
            admission_evidence
        )
    expires = now + ttl
    reclaimed: list[dict[str, Any]] = []
    preserved: list[str] = []
    # Releasing the SQLite connection is distinct from committing its transaction.
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            _require_unretired_bureau_owner(connection, owner)
            if task_owner_match is not None:
                terminalization = connection.execute(
                    "SELECT transition_sha256 FROM task_terminalizations WHERE task_id=?",
                    (task_owner_match.group(1),),
                ).fetchone()
                if terminalization is not None:
                    raise ValueError("terminalized task owner cannot acquire resources")
            stop_recovery_fence_matched = _check_user_systemd_uncertainty_conflicts(
                connection,
                keys=keys,
                owner=owner,
                metadata=sanitized_metadata,
                allowed_stop_recovery_fence_id=(
                    _user_systemd_stop_recovery_fence_id
                ),
            )
            if (
                _user_systemd_stop_recovery_fence_id is not None
                and not stop_recovery_fence_matched
            ):
                raise RuntimeError(
                    "user-systemd stop recovery fence changed before acquisition"
                )
            merge_guard_nonconflicts = _check_active_merge_guard_conflicts(
                connection, keys=keys, metadata=sanitized_metadata, now=now
            )
            _check_bureau_semantic_conflicts(
                connection,
                keys=keys,
                owner=owner,
                now=now,
                bureau_contract=bureau_contract,
            )
            _check_work_lane_path_scope_conflicts(
                connection,
                keys=keys,
                owner=owner,
                metadata=sanitized_metadata,
                now=now,
            )
            existing: dict[str, sqlite3.Row] = {}
            placeholders = ",".join("?" for _ in keys)
            rows = connection.execute(
                f"SELECT * FROM leases WHERE resource_key IN ({placeholders})", list(keys)
            ).fetchall()
            existing_by_key = {row["resource_key"]: row for row in rows}

            for key in keys:
                row = existing_by_key.get(key)
                if row is not None:
                    existing[key] = row
                    expected_reentry = expired_reentry_expectations.get(key)
                    if (
                        expected_reentry is not None
                        and _expired_same_owner_reentry_snapshot(row)
                        != expected_reentry
                    ):
                        raise RuntimeError(
                            f"Expired same-owner lease changed before reacquisition: {key}"
                        )
                    live = row["expires_at_unix"] > now
                    if live and key.startswith("path:") and (
                        _bound_connector(row) != sanitized_metadata.get("path_connector_id")
                    ):
                        raise ResourceConflict(key, row["owner_id"], row["expires_at_unix"])
                    critical_reentry = live and any(
                        key.startswith(prefix)
                        for prefix in NONRENEWABLE_CRITICAL_RESOURCE_PREFIXES
                    )
                    if live and (row["owner_id"] != owner or critical_reentry):
                        raise ResourceConflict(
                            key, row["owner_id"], row["expires_at_unix"]
                        )
            nonconflict_exception = _check_repository_semantic_conflicts(
                connection,
                keys=keys,
                owner=owner,
                purpose=lease_purpose,
                ttl_seconds=ttl,
                metadata=sanitized_metadata,
                nonconflict_proof=nonconflict_proof,
                now=now,
            )
            persisted_metadata = dict(sanitized_metadata)
            if nonconflict_exception is not None:
                persisted_metadata["nonconflict_exception"] = nonconflict_exception
            if _bureau_scope_generation:
                # A released group may be reacquired by the same run in the
                # same second. Keep a single fresh server nonce per group.
                # Live reentry below preserves the stored metadata and hash.
                persisted_metadata[SERVER_LEASE_GENERATION_NONCE_KEY] = os.urandom(16).hex()
            metadata_json, metadata_sha256 = _metadata(persisted_metadata)
            requested_identity_metadata = _lease_identity_metadata(
                persisted_metadata,
                preserve_task_attempt=_preserve_live_same_owner,
            )
            pair, attempt = _competition_pair.get()
            if attempt is not None and attempt.assignment is not None:
                required_keys, snapshot, seconds = attempt.assignment
                if tuple(keys) != required_keys or pair != required_keys:
                    raise PermissionError("conditional competition reservation changed")
                try:
                    _check_bureau_generation(connection, snapshot, seconds)
                except BureauLeaseChanged as error:
                    # Only this exact refusal precedes the initial task write.
                    # The competition still requires a separate no-match readback.
                    note_competition_refusal(keys, error)
                    raise
                attempt.generation_checked = True
            if _commit_precondition is not None:
                _commit_precondition()
            if _active_scope_parent is not None:
                _check_active_scope_parent(
                    connection, owner, keys, _active_scope_parent, persisted_metadata, lease_purpose
                )
            for key in keys:
                row = existing.get(key)
                live_same_owner = (
                    row is not None
                    and row["owner_id"] == owner
                    and int(row["expires_at_unix"]) > now
                )
                previous_owner = None
                reclaimed_from_owner = None
                stored_purpose = lease_purpose
                stored_metadata_json = metadata_json
                stored_metadata_sha256 = metadata_sha256
                if live_same_owner:
                    observed_metadata = _row_metadata(row)
                    _, observed_metadata_sha256 = _metadata(observed_metadata)
                    if row["metadata_sha256"] != observed_metadata_sha256:
                        raise RuntimeError(
                            f"Resource lease metadata integrity mismatch: {key}"
                        )
                    if "nonconflict_exception" in observed_metadata:
                        raise RuntimeError(
                            "non-conflict exception leases are non-renewable; reassess and reacquire"
                        )
                    observed_attempt = observed_metadata.get(
                        BRANCH_MUTATION_ATTEMPT_METADATA_KEY
                    )
                    requested_attempt = persisted_metadata.get(
                        BRANCH_MUTATION_ATTEMPT_METADATA_KEY
                    )
                    if isinstance(observed_attempt, dict) and isinstance(
                        requested_attempt, dict
                    ):
                        observed_binding = observed_attempt.get("binding_sha256")
                        requested_binding = requested_attempt.get("binding_sha256")
                        if (
                            not isinstance(observed_binding, str)
                            or SHA256_RE.fullmatch(observed_binding) is None
                            or not isinstance(requested_binding, str)
                            or SHA256_RE.fullmatch(requested_binding) is None
                        ):
                            raise RuntimeError(
                                "branch mutation attempt binding metadata is invalid"
                            )
                        raise SameOwnerBranchAttemptConflict(
                            key, owner, observed_binding, requested_binding
                        )
                    observed_identity_metadata = _lease_identity_metadata(
                        observed_metadata,
                        preserve_task_attempt=_preserve_live_same_owner,
                    )
                    if (
                        row["purpose"] != lease_purpose
                        or (_active_scope_parent is None and observed_identity_metadata != requested_identity_metadata)
                    ):
                        raise RuntimeError(
                            "Live same-owner lease identity changed; release and "
                            f"reacquire: {key}"
                        )
                    acquired = int(row["acquired_at_unix"])
                    current_expires = int(row["expires_at_unix"])
                    # Across multiple atomic Work Lane batches, a preserved
                    # same-owner lease cannot be extended and left behind by
                    # compensation when a subsequent batch conflicts.
                    lease_expires = (
                        current_expires
                        if _work_lane_no_renew_preserved
                        else max(current_expires, expires)
                    )
                    updated = (
                        now
                        if lease_expires > current_expires
                        else int(row["updated_at_unix"])
                    )
                    reclaimed_from_owner = row["reclaimed_from_owner"]
                    stored_purpose = str(row["purpose"])
                    if _active_scope_parent is None:
                        stored_metadata_json = str(row["metadata_json"])
                        stored_metadata_sha256 = observed_metadata_sha256
                        preserved.append(key)
                    else:
                        updated = now
                else:
                    acquired = now
                    updated = now
                    lease_expires = expires
                    # Detect same-owner release/reacquire within one clock second.
                    # Keep the generation in server metadata, never caller input.
                    # A live same-owner reentry preserves its exact prior hash.
                    if WORK_LANE_OWNER_RE.fullmatch(owner) is not None:
                        stored_metadata_json, stored_metadata_sha256 = _metadata({
                            **persisted_metadata,
                            SERVER_LEASE_GENERATION_NONCE_KEY: os.urandom(16).hex(),
                        })
                    if row is not None:
                        previous_owner = row["owner_id"]
                        reclaimed_from_owner = previous_owner
                        reclaimed.append(
                            {
                                "resource_key": key,
                                "previous_owner_id": previous_owner,
                                "previous_expires_at_unix": row["expires_at_unix"],
                            }
                        )
                connection.execute(
                    """
                    INSERT INTO leases(
                        resource_key, owner_id, purpose, acquired_at_unix,
                        updated_at_unix, expires_at_unix, metadata_sha256,
                        metadata_json, reclaimed_from_owner
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(resource_key) DO UPDATE SET
                        owner_id=excluded.owner_id,
                        purpose=excluded.purpose,
                        acquired_at_unix=excluded.acquired_at_unix,
                        updated_at_unix=excluded.updated_at_unix,
                        expires_at_unix=excluded.expires_at_unix,
                        metadata_sha256=excluded.metadata_sha256,
                        metadata_json=excluded.metadata_json,
                        reclaimed_from_owner=excluded.reclaimed_from_owner
                    """,
                    (
                        key,
                        owner,
                        stored_purpose,
                        acquired,
                        updated,
                        lease_expires,
                        stored_metadata_sha256,
                        stored_metadata_json,
                        reclaimed_from_owner,
                    ),
                )
            rows = connection.execute(
                f"SELECT * FROM leases WHERE resource_key IN ({','.join('?' for _ in keys)}) "
                "ORDER BY resource_key",
                keys,
            ).fetchall()
            for acquired_row in rows:
                _track_pr_reentry(connection, existing.get(acquired_row["resource_key"]), acquired_row)
            result = {
                "owner_id": owner,
                "acquired_at_unix": now,
                "requested_expires_at_unix": expires,
                "expires_at_unix": min(int(row["expires_at_unix"]) for row in rows),
                "leases": [_public(row) for row in rows],
                "reclaimed": reclaimed,
                "preserved": preserved,
                "bureau_contract": bureau_contract,
                "nonconflict_exception": nonconflict_exception,
                "merge_guard_nonconflicts": merge_guard_nonconflicts,
                "work_admission": admission_evidence,
            }
            if _active_scope_parent is not None:
                # A prepared journal record proves no effect until the exact
                # generation is independently visible after SQLite commits.
                _active_scope_journal(result)
            connection.commit()
        except Exception:
            connection.rollback()
            raise
    return result


def _overlay_live_same_owner_branch_attempt(
    *,
    owner: str,
    branch_key: str,
    binding: dict[str, Any],
    now: int,
    required_expires_at_unix: int,
) -> dict[str, Any] | None:
    """Overlay one attempt binding onto an existing same-owner branch lease.

    The existing lease remains the authority surface: purpose, acquisition time
    and all pre-existing metadata are preserved. Expiry may be extended only for
    the bounded attempt lifetime and is restored after terminal Git readback.
    """
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            row = connection.execute(
                "SELECT * FROM leases WHERE resource_key=?", (branch_key,)
            ).fetchone()
            if row is None or int(row["expires_at_unix"]) <= now:
                connection.commit()
                return None
            if row["owner_id"] != owner:
                raise ResourceConflict(
                    branch_key, row["owner_id"], row["expires_at_unix"]
                )
            observed_metadata = _row_metadata(row)
            _, observed_metadata_sha256 = _metadata(observed_metadata)
            if row["metadata_sha256"] != observed_metadata_sha256:
                raise RuntimeError(
                    f"Resource lease metadata integrity mismatch: {branch_key}"
                )
            existing_attempt = observed_metadata.get(
                BRANCH_MUTATION_ATTEMPT_METADATA_KEY
            )
            if existing_attempt is not None:
                if not isinstance(existing_attempt, dict):
                    raise RuntimeError(
                        "branch mutation attempt lease metadata is invalid"
                    )
                existing_binding = existing_attempt.get("binding_sha256")
                requested_binding = binding["binding_sha256"]
                if (
                    not isinstance(existing_binding, str)
                    or SHA256_RE.fullmatch(existing_binding) is None
                ):
                    raise RuntimeError(
                        "branch mutation attempt binding metadata is invalid"
                    )
                if existing_binding != requested_binding:
                    raise SameOwnerBranchAttemptConflict(
                        branch_key, owner, existing_binding, requested_binding
                    )
                origin = existing_attempt.get("lease_origin")
                if origin not in {"preexisting", "attempt_only"}:
                    raise RuntimeError(
                        "branch mutation attempt lease origin is invalid"
                    )
                previous_expires = existing_attempt.get("previous_expires_at_unix")
                attempt_expires = existing_attempt.get("attempt_expires_at_unix")
                if origin == "preexisting":
                    if not isinstance(previous_expires, int) or previous_expires <= 0:
                        raise RuntimeError(
                            "branch mutation attempt previous expiry is invalid"
                        )
                    if not isinstance(attempt_expires, int) or attempt_expires <= 0:
                        raise RuntimeError(
                            "branch mutation attempt expiry is invalid"
                        )
                    if int(row["expires_at_unix"]) != attempt_expires:
                        raise RuntimeError(
                            "branch mutation attempt expiry changed during attempt"
                        )
                raise SameOwnerBranchAttemptConflict(
                    branch_key, owner, existing_binding, requested_binding
                )

            previous_expires_at_unix = int(row["expires_at_unix"])
            attempt_expires_at_unix = max(
                previous_expires_at_unix, required_expires_at_unix
            )
            attempt_metadata = {
                **binding,
                "lease_origin": "preexisting",
                "previous_metadata_sha256": observed_metadata_sha256,
                "previous_expires_at_unix": previous_expires_at_unix,
                "attempt_expires_at_unix": attempt_expires_at_unix,
            }
            overlaid_metadata = {
                **observed_metadata,
                BRANCH_MUTATION_ATTEMPT_METADATA_KEY: attempt_metadata,
            }
            metadata_json, metadata_sha256 = _metadata(overlaid_metadata)
            connection.execute(
                """
                UPDATE leases
                SET expires_at_unix=?, metadata_sha256=?, metadata_json=?
                WHERE resource_key=?
                """,
                (
                    attempt_expires_at_unix,
                    metadata_sha256,
                    metadata_json,
                    branch_key,
                ),
            )
            updated = connection.execute(
                "SELECT * FROM leases WHERE resource_key=?", (branch_key,)
            ).fetchone()
            connection.commit()
        except Exception:
            connection.rollback()
            raise
    if updated is None:  # pragma: no cover - guarded by the transaction
        raise RuntimeError("branch mutation attempt overlay disappeared")
    return {
        "lease": _public(updated),
        "lease_origin": "preexisting",
        "preserved": True,
        "previous_metadata_sha256": observed_metadata_sha256,
        "previous_expires_at_unix": previous_expires_at_unix,
    }


def acquire_branch_mutation_attempt(
    owner_id: str,
    repository: str,
    branch: str,
    *,
    operation_id: str,
    attempt_id: str,
    expected_preimage_sha256: str,
    ttl_seconds: int = 900,
) -> dict[str, Any]:
    """Serialize overlapping same-owner branch attempts without replacing authority.

    A live same-owner branch lease (including a Work Lane lease) remains intact
    and receives only an ephemeral attempt marker. If no live lease exists, an
    attempt-only branch lease is acquired through the normal resource contract.
    """
    owner = _owner(owner_id)
    repository_path = Path(repository).expanduser().resolve(strict=True)
    if not repository_path.is_dir():
        raise ValueError("repository must be a directory")
    if not isinstance(branch, str) or not branch or len(branch.encode("utf-8")) > 512:
        raise ValueError("branch must be non-empty bounded text")
    ttl = _ttl(ttl_seconds)
    branch_key = normalize_resource_key(f"repo:{repository_path}:branch:{branch}")
    binding = _branch_mutation_attempt_binding(
        operation_id=operation_id,
        attempt_id=attempt_id,
        expected_preimage_sha256=expected_preimage_sha256,
    )
    now = _now()
    overlaid = _overlay_live_same_owner_branch_attempt(
        owner=owner,
        branch_key=branch_key,
        binding=binding,
        now=now,
        required_expires_at_unix=now + ttl,
    )
    if overlaid is not None:
        lease = overlaid["lease"]
        return {
            "schema_version": 1,
            "kind": "grabowski_branch_mutation_attempt_lease",
            "owner_id": owner,
            "repository": str(repository_path),
            "branch": branch,
            "resource_key": branch_key,
            "operation_id": operation_id,
            "attempt_id": attempt_id,
            "expected_preimage_sha256": expected_preimage_sha256,
            "attempt_binding_sha256": binding["binding_sha256"],
            "lease": lease,
            "lease_origin": overlaid["lease_origin"],
            "previous_metadata_sha256": overlaid[
                "previous_metadata_sha256"
            ],
            "previous_expires_at_unix": overlaid["previous_expires_at_unix"],
            "preserved": True,
            "release_required_after_terminal_readback": True,
        }

    attempt_metadata = {**binding, "lease_origin": "attempt_only"}
    result = acquire_resources(
        owner,
        [branch_key],
        purpose="branch mutation attempt",
        ttl_seconds=ttl,
        metadata={BRANCH_MUTATION_ATTEMPT_METADATA_KEY: attempt_metadata},
    )
    lease = result["leases"][0]
    return {
        "schema_version": 1,
        "kind": "grabowski_branch_mutation_attempt_lease",
        "owner_id": owner,
        "repository": str(repository_path),
        "branch": branch,
        "resource_key": branch_key,
        "operation_id": operation_id,
        "attempt_id": attempt_id,
        "expected_preimage_sha256": expected_preimage_sha256,
        "attempt_binding_sha256": binding["binding_sha256"],
        "lease": lease,
        "lease_origin": "attempt_only",
        "previous_metadata_sha256": None,
        "previous_expires_at_unix": None,
        "preserved": branch_key in result["preserved"],
        "release_required_after_terminal_readback": True,
    }


def complete_branch_mutation_attempt(attempt_lease: dict[str, Any]) -> dict[str, Any]:
    """Restore or snapshot-release one exact attempt after terminal readback."""
    if not isinstance(attempt_lease, dict):
        raise ValueError("attempt_lease must be an object")
    owner = _owner(attempt_lease.get("owner_id"))
    branch_key = normalize_resource_key(attempt_lease.get("resource_key"))
    binding_sha256 = attempt_lease.get("attempt_binding_sha256")
    if (
        not isinstance(binding_sha256, str)
        or SHA256_RE.fullmatch(binding_sha256) is None
    ):
        raise ValueError("attempt_lease attempt binding SHA-256 is invalid")
    origin = attempt_lease.get("lease_origin")
    if origin == "attempt_only":
        expected = attempt_lease.get("lease")
        if not isinstance(expected, dict):
            raise ValueError("attempt-only lease snapshot is missing")
        expected_snapshot = _release_lease_snapshot(expected)
        with closing(_database()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT * FROM leases WHERE resource_key=?", (branch_key,)
                ).fetchone()
                if row is None:
                    raise RuntimeError(
                        "attempt-only branch lease disappeared before cleanup"
                    )
                if row["owner_id"] != owner:
                    raise PermissionError(
                        "attempt-only branch lease owner changed before cleanup"
                    )
                if _release_lease_snapshot(row) != expected_snapshot:
                    raise RuntimeError(
                        "attempt-only branch lease changed before cleanup"
                    )
                metadata = _row_metadata(row)
                _, observed_metadata_sha256 = _metadata(metadata)
                if row["metadata_sha256"] != observed_metadata_sha256:
                    raise RuntimeError(
                        f"Resource lease metadata integrity mismatch: {branch_key}"
                    )
                observed_attempt = metadata.get(
                    BRANCH_MUTATION_ATTEMPT_METADATA_KEY
                )
                if not isinstance(observed_attempt, dict):
                    raise RuntimeError(
                        "branch mutation attempt marker disappeared before cleanup"
                    )
                if observed_attempt.get("binding_sha256") != binding_sha256:
                    raise RuntimeError(
                        "branch mutation attempt binding changed before cleanup"
                    )
                if observed_attempt.get("lease_origin") != "attempt_only":
                    raise RuntimeError(
                        "branch mutation attempt origin changed before cleanup"
                    )
                deleted = connection.execute(
                    "DELETE FROM leases WHERE resource_key=? AND owner_id=?",
                    (branch_key, owner),
                )
                if deleted.rowcount != 1:
                    raise RuntimeError(
                        "attempt-only branch lease release was not exact"
                    )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return {
            "schema_version": 1,
            "kind": "grabowski_branch_mutation_attempt_cleanup",
            "resource_key": branch_key,
            "lease_origin": origin,
            "action": "released",
            "snapshot_guarded": True,
        }
    if origin != "preexisting":
        raise ValueError("attempt_lease lease_origin is invalid")

    expected_previous = attempt_lease.get("previous_metadata_sha256")
    if (
        not isinstance(expected_previous, str)
        or SHA256_RE.fullmatch(expected_previous) is None
    ):
        raise ValueError("preexisting lease previous metadata SHA-256 is invalid")
    expected_previous_expires = attempt_lease.get("previous_expires_at_unix")
    if not isinstance(expected_previous_expires, int) or expected_previous_expires <= 0:
        raise ValueError("preexisting lease previous expiry is invalid")
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            row = connection.execute(
                "SELECT * FROM leases WHERE resource_key=?", (branch_key,)
            ).fetchone()
            if row is None:
                raise RuntimeError(
                    "preexisting branch lease disappeared before attempt cleanup"
                )
            if row["owner_id"] != owner:
                raise PermissionError(
                    "preexisting branch lease owner changed before attempt cleanup"
                )
            metadata = _row_metadata(row)
            _, observed_sha256 = _metadata(metadata)
            if row["metadata_sha256"] != observed_sha256:
                raise RuntimeError(
                    f"Resource lease metadata integrity mismatch: {branch_key}"
                )
            observed_attempt = metadata.get(BRANCH_MUTATION_ATTEMPT_METADATA_KEY)
            if not isinstance(observed_attempt, dict):
                raise RuntimeError(
                    "branch mutation attempt marker disappeared before cleanup"
                )
            if observed_attempt.get("binding_sha256") != binding_sha256:
                raise RuntimeError(
                    "branch mutation attempt binding changed before cleanup"
                )
            if observed_attempt.get("lease_origin") != "preexisting":
                raise RuntimeError(
                    "branch mutation attempt origin changed before cleanup"
                )
            if (
                observed_attempt.get("previous_metadata_sha256")
                != expected_previous
            ):
                raise RuntimeError(
                    "branch mutation attempt restore binding changed before cleanup"
                )
            if (
                observed_attempt.get("previous_expires_at_unix")
                != expected_previous_expires
            ):
                raise RuntimeError(
                    "branch mutation attempt previous expiry changed before cleanup"
                )
            observed_attempt_expires = observed_attempt.get("attempt_expires_at_unix")
            if (
                not isinstance(observed_attempt_expires, int)
                or int(row["expires_at_unix"]) != observed_attempt_expires
            ):
                raise RuntimeError(
                    "branch mutation attempt expiry changed before cleanup"
                )
            restored_metadata = dict(metadata)
            restored_metadata.pop(BRANCH_MUTATION_ATTEMPT_METADATA_KEY)
            metadata_json, metadata_sha256 = _metadata(restored_metadata)
            if metadata_sha256 != expected_previous:
                raise RuntimeError(
                    "preexisting branch lease metadata changed during attempt"
                )
            connection.execute(
                """
                UPDATE leases
                SET expires_at_unix=?, metadata_sha256=?, metadata_json=?
                WHERE resource_key=?
                """,
                (
                    expected_previous_expires,
                    metadata_sha256,
                    metadata_json,
                    branch_key,
                ),
            )
            restored = connection.execute(
                "SELECT * FROM leases WHERE resource_key=?", (branch_key,)
            ).fetchone()
            connection.commit()
        except Exception:
            connection.rollback()
            raise
    if restored is None:  # pragma: no cover - guarded by the transaction
        raise RuntimeError("preexisting branch lease restoration disappeared")
    return {
        "schema_version": 1,
        "kind": "grabowski_branch_mutation_attempt_cleanup",
        "resource_key": branch_key,
        "lease_origin": origin,
        "action": "restored",
        "snapshot_guarded": False,
        "restored_lease": _public(restored),
    }


def _runtime_refresh_executor_unit(value: Any) -> str:
    if (
        not isinstance(value, str)
        or re.fullmatch(r"grabowski-task-[0-9a-f]{24}-a1\.service", value) is None
    ):
        raise ValueError("executor_unit must be the canonical Grabowski task unit")
    return value


def _runtime_refresh_executor_lease_snapshot(
    row: sqlite3.Row | dict[str, Any],
) -> dict[str, Any]:
    # Keep durable crash-recovery evidence independent from future additions
    # to the general public lease projection.
    return {
        "resource_key": row["resource_key"],
        "owner_id": row["owner_id"],
        "purpose": row["purpose"],
        "acquired_at_unix": row["acquired_at_unix"],
        "updated_at_unix": row["updated_at_unix"],
        "expires_at_unix": row["expires_at_unix"],
        "metadata_sha256": row["metadata_sha256"],
        "reclaimed_from_owner": row["reclaimed_from_owner"],
    }


def _normalize_runtime_refresh_executor_snapshots(
    value: Any, *, owner_id: str, resource_keys: list[str]
) -> list[dict[str, Any]]:
    expected_fields = {
        "resource_key",
        "owner_id",
        "purpose",
        "acquired_at_unix",
        "updated_at_unix",
        "expires_at_unix",
        "metadata_sha256",
        "reclaimed_from_owner",
    }
    if not isinstance(value, list) or len(value) != len(resource_keys):
        raise ValueError("runtime-refresh lease snapshots do not match resource_keys")
    snapshots: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, dict) or set(item) != expected_fields:
            raise ValueError("runtime-refresh lease snapshot is malformed")
        key = normalize_resource_key(item["resource_key"])
        if item["owner_id"] != owner_id:
            raise PermissionError("runtime-refresh lease snapshot belongs to another owner")
        if not isinstance(item["purpose"], str) or not item["purpose"]:
            raise ValueError("runtime-refresh lease snapshot purpose is invalid")
        for field in ("acquired_at_unix", "updated_at_unix", "expires_at_unix"):
            if type(item[field]) is not int:
                raise ValueError(f"runtime-refresh lease snapshot {field} is invalid")
        if not (
            item["acquired_at_unix"] <= item["updated_at_unix"]
            < item["expires_at_unix"]
        ):
            raise ValueError("runtime-refresh lease snapshot timestamps are inconsistent")
        if (
            not isinstance(item["metadata_sha256"], str)
            or SHA256_RE.fullmatch(item["metadata_sha256"]) is None
        ):
            raise ValueError("runtime-refresh lease snapshot metadata digest is invalid")
        reclaimed = item["reclaimed_from_owner"]
        if reclaimed is not None and not isinstance(reclaimed, str):
            raise ValueError("runtime-refresh lease snapshot reclaim owner is invalid")
        snapshots.append({**item, "resource_key": key})
    snapshots.sort(key=lambda item: item["resource_key"])
    if [item["resource_key"] for item in snapshots] != resource_keys:
        raise ValueError("runtime-refresh lease snapshots do not match resource_keys")
    return snapshots


def _runtime_refresh_executor_binding_sha256(value: Mapping[str, Any]) -> str:
    material = dict(value)
    material.pop("binding_sha256", None)
    return hashlib.sha256(_canonical_json(material).encode("utf-8")).hexdigest()


def _runtime_refresh_executor_plan_sha256(value: Mapping[str, Any]) -> str:
    material = dict(value)
    material.pop("plan_sha256", None)
    return hashlib.sha256(_canonical_json(material).encode("utf-8")).hexdigest()


def _normalize_runtime_refresh_executor_binding_plan(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("runtime-refresh executor binding plan must be an object")
    expected_fields = {
        "schema_version",
        "kind",
        "owner_id",
        "executor_unit",
        "resource_keys",
        "minimum_remaining_seconds",
        "bind_at_unix",
        "original_leases",
        "bound_leases",
        "plan_sha256",
    }
    if set(value) != expected_fields:
        raise ValueError("runtime-refresh executor binding plan shape is invalid")
    if (
        value.get("schema_version") != 1
        or value.get("kind") != "grabowski_runtime_refresh_executor_lease_binding_plan"
    ):
        raise ValueError("runtime-refresh executor binding plan contract is unsupported")
    observed_digest = value.get("plan_sha256")
    if (
        not isinstance(observed_digest, str)
        or SHA256_RE.fullmatch(observed_digest) is None
        or observed_digest != _runtime_refresh_executor_plan_sha256(value)
    ):
        raise ValueError("runtime-refresh executor binding plan digest is invalid")
    owner = _owner(value.get("owner_id"))
    unit = _runtime_refresh_executor_unit(value.get("executor_unit"))
    raw_keys = value.get("resource_keys")
    if not isinstance(raw_keys, list) or any(not isinstance(item, str) for item in raw_keys):
        raise ValueError("runtime-refresh executor binding plan resource_keys are invalid")
    keys = normalize_resource_keys(raw_keys)
    if raw_keys != keys:
        raise ValueError("runtime-refresh executor binding plan resource_keys are not canonical")
    minimum = value.get("minimum_remaining_seconds")
    if (
        isinstance(minimum, bool)
        or not isinstance(minimum, int)
        or not MIN_TTL_SECONDS <= minimum <= MAX_TTL_SECONDS
    ):
        raise ValueError("runtime-refresh executor binding plan minimum lifetime is invalid")
    bind_at = value.get("bind_at_unix")
    if type(bind_at) is not int or bind_at < 0:
        raise ValueError("runtime-refresh executor binding plan timestamp is invalid")
    originals = _normalize_runtime_refresh_executor_snapshots(
        value.get("original_leases"), owner_id=owner, resource_keys=keys
    )
    bound = _normalize_runtime_refresh_executor_snapshots(
        value.get("bound_leases"), owner_id=owner, resource_keys=keys
    )
    for original, expected_bound in zip(originals, bound, strict=True):
        if (
            expected_bound["resource_key"] != original["resource_key"]
            or expected_bound["owner_id"] != original["owner_id"]
            or expected_bound["purpose"] != original["purpose"]
            or expected_bound["acquired_at_unix"] != original["acquired_at_unix"]
            or expected_bound["expires_at_unix"] != original["expires_at_unix"]
            or expected_bound["reclaimed_from_owner"] != original["reclaimed_from_owner"]
            or expected_bound["updated_at_unix"] != bind_at
            or not original["updated_at_unix"] <= bind_at < original["expires_at_unix"]
            or expected_bound["metadata_sha256"] == original["metadata_sha256"]
        ):
            raise ValueError("runtime-refresh executor binding plan snapshots are inconsistent")
    return {
        **value,
        "owner_id": owner,
        "executor_unit": unit,
        "resource_keys": keys,
        "minimum_remaining_seconds": minimum,
        "bind_at_unix": bind_at,
        "original_leases": originals,
        "bound_leases": bound,
    }


def prepare_runtime_refresh_executor_lease_binding(
    owner_id: str,
    resource_keys: Iterable[str],
    executor_unit: str,
    *,
    minimum_remaining_seconds: int = 600,
    expected_approval_task_id: str | None = None,
    expected_intent_sha256: str | None = None,
) -> dict[str, Any]:
    """Prepare exact preimages and postimages before a runtime-refresh lease mutation."""
    owner = _owner(owner_id)
    if isinstance(resource_keys, (str, bytes)):
        raise ValueError("resource_keys must be a canonical list")
    raw_keys = list(resource_keys)
    if not raw_keys:
        raise ValueError("runtime-refresh executor resource_keys must not be empty")
    keys = normalize_resource_keys(raw_keys)
    if raw_keys != keys:
        raise ValueError("runtime-refresh executor resource_keys are not canonical")
    unit = _runtime_refresh_executor_unit(executor_unit)
    if (
        isinstance(minimum_remaining_seconds, bool)
        or not isinstance(minimum_remaining_seconds, int)
        or not MIN_TTL_SECONDS <= minimum_remaining_seconds <= MAX_TTL_SECONDS
    ):
        raise ValueError(
            f"minimum_remaining_seconds must be between {MIN_TTL_SECONDS} and {MAX_TTL_SECONDS}"
        )
    authority_binding_required = (
        expected_approval_task_id is not None or expected_intent_sha256 is not None
    )
    if authority_binding_required:
        if expected_approval_task_id is not None and (
            not isinstance(expected_approval_task_id, str)
            or not expected_approval_task_id
            or expected_approval_task_id != expected_approval_task_id.strip()
        ):
            raise ValueError(
                "expected_approval_task_id must be a nonempty canonical string"
            )
        if (
            not isinstance(expected_intent_sha256, str)
            or SHA256_RE.fullmatch(expected_intent_sha256) is None
        ):
            raise ValueError("expected_intent_sha256 must be a SHA-256 digest")
    now = _now()
    threshold = now + minimum_remaining_seconds
    originals: list[dict[str, Any]] = []
    expected_bound: list[dict[str, Any]] = []
    with closing(_database()) as connection, connection:
        placeholders = ",".join("?" for _ in keys)
        rows = connection.execute(
            f"SELECT * FROM leases WHERE resource_key IN ({placeholders}) ORDER BY resource_key",
            keys,
        ).fetchall()
    existing = {row["resource_key"]: row for row in rows}
    for key in keys:
        row = existing.get(key)
        if row is None:
            raise ResourceLeaseMissing(f"Unknown resource lease: {key}")
        if row["owner_id"] != owner:
            raise PermissionError(f"Resource lease is owned by another owner: {key}")
        if not isinstance(row["purpose"], str) or not row["purpose"]:
            raise RuntimeError(f"Resource lease purpose is invalid: {key}")
        acquired_at = row["acquired_at_unix"]
        updated_at = row["updated_at_unix"]
        expires_at = row["expires_at_unix"]
        if (
            type(acquired_at) is not int
            or type(updated_at) is not int
            or type(expires_at) is not int
            or not acquired_at <= updated_at < expires_at
        ):
            raise RuntimeError(f"Resource lease timestamps are inconsistent: {key}")
        if expires_at <= threshold:
            raise ResourceLeaseExpired(
                f"Resource lease expires too soon for runtime refresh: {key}"
            )
        metadata = _row_metadata(row)
        _, observed_sha256 = _metadata(metadata)
        if row["metadata_sha256"] != observed_sha256:
            raise RuntimeError(f"Resource lease metadata integrity mismatch: {key}")
        if authority_binding_required and (
            metadata.get("approval_task_id") != expected_approval_task_id
            or metadata.get("intent_sha256") != expected_intent_sha256
        ):
            raise PermissionError(
                f"Runtime-refresh executor lease authority metadata mismatch: {key}"
            )
        if BRANCH_MUTATION_ATTEMPT_METADATA_KEY in metadata:
            raise RuntimeError(
                f"Runtime-refresh executor cannot bind a branch-attempt lease: {key}"
            )
        if "executor_unit" in metadata:
            raise RuntimeError(
                f"Runtime-refresh executor lease is already unit-bound: {key}"
            )
        original = _runtime_refresh_executor_lease_snapshot(row)
        _, bound_metadata_sha256 = _metadata({**metadata, "executor_unit": unit})
        originals.append(original)
        expected_bound.append(
            {
                **original,
                "updated_at_unix": now,
                "metadata_sha256": bound_metadata_sha256,
            }
        )
    material: dict[str, Any] = {
        "schema_version": 1,
        "kind": "grabowski_runtime_refresh_executor_lease_binding_plan",
        "owner_id": owner,
        "executor_unit": unit,
        "resource_keys": keys,
        "minimum_remaining_seconds": minimum_remaining_seconds,
        "bind_at_unix": now,
        "original_leases": originals,
        "bound_leases": expected_bound,
    }
    return {**material, "plan_sha256": _runtime_refresh_executor_plan_sha256(material)}


def restore_runtime_refresh_executor_lease_binding_plan(plan: dict[str, Any]) -> dict[str, Any]:
    """Recover a durable prelaunch plan after a crash before task persistence."""
    normalized = _normalize_runtime_refresh_executor_binding_plan(plan)
    owner = normalized["owner_id"]
    unit = normalized["executor_unit"]
    keys = normalized["resource_keys"]
    originals = normalized["original_leases"]
    bound = normalized["bound_leases"]
    original_by_key = {item["resource_key"]: item for item in originals}
    bound_by_key = {item["resource_key"]: item for item in bound}
    restored_keys: list[str] = []
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            placeholders = ",".join("?" for _ in keys)
            rows = connection.execute(
                f"SELECT * FROM leases WHERE resource_key IN ({placeholders}) ORDER BY resource_key",
                keys,
            ).fetchall()
            existing = {row["resource_key"]: row for row in rows}
            classifications: dict[str, str] = {}
            restored_metadata_by_key: dict[str, tuple[str, str]] = {}
            for key in keys:
                row = existing.get(key)
                if row is None:
                    raise RuntimeError(
                        f"Runtime-refresh executor recovery lease disappeared: {key}"
                    )
                metadata = _row_metadata(row)
                _, observed_sha256 = _metadata(metadata)
                if row["metadata_sha256"] != observed_sha256:
                    raise RuntimeError(
                        f"Resource lease metadata integrity mismatch: {key}"
                    )
                snapshot = _runtime_refresh_executor_lease_snapshot(row)
                if snapshot == original_by_key[key]:
                    if "executor_unit" in metadata:
                        raise RuntimeError(
                            f"Runtime-refresh executor recovery original snapshot is unit-bound: {key}"
                        )
                    classifications[key] = "original"
                    continue
                if snapshot == bound_by_key[key]:
                    if metadata.get("executor_unit") != unit:
                        raise RuntimeError(
                            f"Runtime-refresh executor recovery unit binding changed: {key}"
                        )
                    restored_metadata = dict(metadata)
                    restored_metadata.pop("executor_unit")
                    metadata_json, metadata_sha256 = _metadata(restored_metadata)
                    if metadata_sha256 != original_by_key[key]["metadata_sha256"]:
                        raise RuntimeError(
                            f"Runtime-refresh executor recovery metadata drifted: {key}"
                        )
                    classifications[key] = "bound"
                    restored_metadata_by_key[key] = (metadata_json, metadata_sha256)
                    continue
                if "executor_unit" not in metadata:
                    classifications[key] = "unbound_drift"
                    continue
                raise RuntimeError(
                    f"Runtime-refresh executor recovery lease changed while still unit-bound: {key}"
                )

            states = set(classifications.values())
            if "bound" in states and states != {"bound"}:
                raise RuntimeError(
                    "Runtime-refresh executor recovery observed a partial binding"
                )
            if "bound" not in states:
                connection.rollback()
                return {
                    "schema_version": 1,
                    "kind": "grabowski_runtime_refresh_executor_lease_plan_recovery",
                    "plan_sha256": normalized["plan_sha256"],
                    "owner_id": owner,
                    "executor_unit": unit,
                    "resource_keys": keys,
                    "action": (
                        "already_original" if states == {"original"} else "not_applied_or_superseded"
                    ),
                    "restored_keys": [],
                    "snapshot_guarded": True,
                }

            for key in keys:
                metadata_json, metadata_sha256 = restored_metadata_by_key[key]
                original = original_by_key[key]
                expected_current = bound_by_key[key]
                updated = connection.execute(
                    """
                    UPDATE leases
                    SET updated_at_unix=?, metadata_sha256=?, metadata_json=?
                    WHERE resource_key=? AND owner_id=?
                      AND purpose=? AND acquired_at_unix=? AND updated_at_unix=?
                      AND expires_at_unix=? AND metadata_sha256=?
                      AND reclaimed_from_owner IS ?
                    """,
                    (
                        original["updated_at_unix"],
                        metadata_sha256,
                        metadata_json,
                        key,
                        owner,
                        expected_current["purpose"],
                        expected_current["acquired_at_unix"],
                        expected_current["updated_at_unix"],
                        expected_current["expires_at_unix"],
                        expected_current["metadata_sha256"],
                        expected_current["reclaimed_from_owner"],
                    ),
                )
                if updated.rowcount != 1:
                    raise RuntimeError(
                        f"Runtime-refresh executor recovery lost its exact row: {key}"
                    )
                restored_keys.append(key)
            restored_rows = connection.execute(
                f"SELECT * FROM leases WHERE resource_key IN ({placeholders}) ORDER BY resource_key",
                keys,
            ).fetchall()
            restored = [_runtime_refresh_executor_lease_snapshot(row) for row in restored_rows]
            if restored != originals:
                raise RuntimeError(
                    "Runtime-refresh executor plan recovery did not restore exact snapshots"
                )
            connection.commit()
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
    return {
        "schema_version": 1,
        "kind": "grabowski_runtime_refresh_executor_lease_plan_recovery",
        "plan_sha256": normalized["plan_sha256"],
        "owner_id": owner,
        "executor_unit": unit,
        "resource_keys": keys,
        "action": "restored",
        "restored_keys": restored_keys,
        "snapshot_guarded": True,
    }


def bind_runtime_refresh_executor_leases(
    owner_id: str,
    resource_keys: Iterable[str],
    executor_unit: str,
    *,
    minimum_remaining_seconds: int = 600,
    prepared_binding: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Bind exact live external refresh leases to one real Grabowski task unit.

    This is a private pre-launch CAS. It never creates, renews, releases or changes
    ownership of a lease; the only metadata addition is ``executor_unit``.
    """
    owner = _owner(owner_id)
    if isinstance(resource_keys, (str, bytes)):
        raise ValueError("resource_keys must be a canonical list")
    raw_keys = list(resource_keys)
    if not raw_keys:
        raise ValueError("runtime-refresh executor resource_keys must not be empty")
    keys = normalize_resource_keys(raw_keys)
    if raw_keys != keys:
        raise ValueError("runtime-refresh executor resource_keys are not canonical")
    unit = _runtime_refresh_executor_unit(executor_unit)
    if (
        isinstance(minimum_remaining_seconds, bool)
        or not isinstance(minimum_remaining_seconds, int)
        or not MIN_TTL_SECONDS <= minimum_remaining_seconds <= MAX_TTL_SECONDS
    ):
        raise ValueError(
            f"minimum_remaining_seconds must be between {MIN_TTL_SECONDS} and {MAX_TTL_SECONDS}"
        )
    current_now = _now()
    expected_original_by_key: dict[str, dict[str, Any]] | None = None
    expected_bound: list[dict[str, Any]] | None = None
    if prepared_binding is None:
        now = current_now
    else:
        plan = _normalize_runtime_refresh_executor_binding_plan(prepared_binding)
        if (
            plan["owner_id"] != owner
            or plan["executor_unit"] != unit
            or plan["resource_keys"] != keys
            or plan["minimum_remaining_seconds"] != minimum_remaining_seconds
        ):
            raise ValueError("runtime-refresh executor prepared binding differs from request")
        now = plan["bind_at_unix"]
        if now > current_now:
            raise ValueError("runtime-refresh executor prepared binding is from the future")
        expected_original_by_key = {
            item["resource_key"]: item for item in plan["original_leases"]
        }
        expected_bound = plan["bound_leases"]
    threshold = current_now + minimum_remaining_seconds
    originals: list[dict[str, Any]] = []
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            placeholders = ",".join("?" for _ in keys)
            rows = connection.execute(
                f"SELECT * FROM leases WHERE resource_key IN ({placeholders}) ORDER BY resource_key",
                keys,
            ).fetchall()
            existing = {row["resource_key"]: row for row in rows}
            metadata_by_key: dict[str, dict[str, Any]] = {}
            for key in keys:
                row = existing.get(key)
                if row is None:
                    raise ResourceLeaseMissing(f"Unknown resource lease: {key}")
                if row["owner_id"] != owner:
                    raise PermissionError(f"Resource lease is owned by another owner: {key}")
                if not isinstance(row["purpose"], str) or not row["purpose"]:
                    raise RuntimeError(f"Resource lease purpose is invalid: {key}")
                acquired_at = row["acquired_at_unix"]
                updated_at = row["updated_at_unix"]
                expires_at = row["expires_at_unix"]
                if (
                    type(acquired_at) is not int
                    or type(updated_at) is not int
                    or type(expires_at) is not int
                    or not acquired_at <= updated_at < expires_at
                ):
                    raise RuntimeError(f"Resource lease timestamps are inconsistent: {key}")
                if expires_at <= threshold:
                    raise ResourceLeaseExpired(
                        f"Resource lease expires too soon for runtime refresh: {key}"
                    )
                metadata = _row_metadata(row)
                _, observed_sha256 = _metadata(metadata)
                if row["metadata_sha256"] != observed_sha256:
                    raise RuntimeError(
                        f"Resource lease metadata integrity mismatch: {key}"
                    )
                if BRANCH_MUTATION_ATTEMPT_METADATA_KEY in metadata:
                    raise RuntimeError(
                        f"Runtime-refresh executor cannot bind a branch-attempt lease: {key}"
                    )
                if "executor_unit" in metadata:
                    raise RuntimeError(
                        f"Runtime-refresh executor lease is already unit-bound: {key}"
                    )
                original = _runtime_refresh_executor_lease_snapshot(row)
                if (
                    expected_original_by_key is not None
                    and original != expected_original_by_key[key]
                ):
                    raise RuntimeError(
                        f"Runtime-refresh executor lease changed after durable prepare: {key}"
                    )
                originals.append(original)
                metadata_by_key[key] = metadata

            original_by_key = {item["resource_key"]: item for item in originals}
            for key in keys:
                overlaid = {**metadata_by_key[key], "executor_unit": unit}
                metadata_json, metadata_sha256 = _metadata(overlaid)
                expected_current = original_by_key[key]
                updated = connection.execute(
                    """
                    UPDATE leases
                    SET updated_at_unix=?, metadata_sha256=?, metadata_json=?
                    WHERE resource_key=? AND owner_id=?
                      AND purpose=? AND acquired_at_unix=? AND updated_at_unix=?
                      AND expires_at_unix=? AND metadata_sha256=?
                      AND reclaimed_from_owner IS ?
                    """,
                    (
                        now,
                        metadata_sha256,
                        metadata_json,
                        key,
                        owner,
                        expected_current["purpose"],
                        expected_current["acquired_at_unix"],
                        expected_current["updated_at_unix"],
                        expected_current["expires_at_unix"],
                        expected_current["metadata_sha256"],
                        expected_current["reclaimed_from_owner"],
                    ),
                )
                if updated.rowcount != 1:
                    raise RuntimeError(
                        f"Runtime-refresh executor lease bind lost its exact row: {key}"
                    )
            bound_rows = connection.execute(
                f"SELECT * FROM leases WHERE resource_key IN ({placeholders}) ORDER BY resource_key",
                keys,
            ).fetchall()
            bound = [_runtime_refresh_executor_lease_snapshot(row) for row in bound_rows]
            for row, snapshot in zip(bound_rows, bound, strict=True):
                key = snapshot["resource_key"]
                original = original_by_key[key]
                if (
                    snapshot["owner_id"] != original["owner_id"]
                    or snapshot["purpose"] != original["purpose"]
                    or snapshot["acquired_at_unix"] != original["acquired_at_unix"]
                    or snapshot["expires_at_unix"] != original["expires_at_unix"]
                    or snapshot["reclaimed_from_owner"] != original["reclaimed_from_owner"]
                    or snapshot["updated_at_unix"] != now
                ):
                    raise RuntimeError(
                        f"Runtime-refresh executor lease identity drifted during bind: {key}"
                    )
                metadata = _row_metadata(row)
                _, observed_sha256 = _metadata(metadata)
                if (
                    row["metadata_sha256"] != observed_sha256
                    or metadata.get("executor_unit") != unit
                ):
                    raise RuntimeError(
                        f"Runtime-refresh executor lease bind readback failed: {key}"
                    )
            if expected_bound is not None and bound != expected_bound:
                raise RuntimeError(
                    "Runtime-refresh executor bound snapshots differ from durable prepare"
                )
            connection.commit()
        except Exception:
            connection.rollback()
            raise
    material: dict[str, Any] = {
        "schema_version": 1,
        "kind": "grabowski_runtime_refresh_executor_lease_binding",
        "owner_id": owner,
        "executor_unit": unit,
        "resource_keys": keys,
        "minimum_remaining_seconds": minimum_remaining_seconds,
        "bound_at_unix": now,
        "original_leases": originals,
        "bound_leases": bound,
    }
    return {
        **material,
        "binding_sha256": _runtime_refresh_executor_binding_sha256(material),
    }


def unbind_runtime_refresh_executor_leases(binding: dict[str, Any]) -> dict[str, Any]:
    """Undo one exact pre-taskrecord executor binding and nothing else."""
    if not isinstance(binding, dict):
        raise ValueError("runtime-refresh executor binding must be an object")
    expected_fields = {
        "schema_version",
        "kind",
        "owner_id",
        "executor_unit",
        "resource_keys",
        "minimum_remaining_seconds",
        "bound_at_unix",
        "original_leases",
        "bound_leases",
        "binding_sha256",
    }
    if set(binding) != expected_fields:
        raise ValueError("runtime-refresh executor binding shape is invalid")
    if (
        binding.get("schema_version") != 1
        or binding.get("kind") != "grabowski_runtime_refresh_executor_lease_binding"
    ):
        raise ValueError("runtime-refresh executor binding contract is unsupported")
    observed_digest = binding.get("binding_sha256")
    if (
        not isinstance(observed_digest, str)
        or SHA256_RE.fullmatch(observed_digest) is None
        or observed_digest != _runtime_refresh_executor_binding_sha256(binding)
    ):
        raise ValueError("runtime-refresh executor binding digest is invalid")
    owner = _owner(binding.get("owner_id"))
    unit = _runtime_refresh_executor_unit(binding.get("executor_unit"))
    raw_keys = binding.get("resource_keys")
    if not isinstance(raw_keys, list) or any(not isinstance(item, str) for item in raw_keys):
        raise ValueError("runtime-refresh executor binding resource_keys are invalid")
    keys = normalize_resource_keys(raw_keys)
    if raw_keys != keys:
        raise ValueError("runtime-refresh executor binding resource_keys are not canonical")
    originals = _normalize_runtime_refresh_executor_snapshots(
        binding.get("original_leases"), owner_id=owner, resource_keys=keys
    )
    bound = _normalize_runtime_refresh_executor_snapshots(
        binding.get("bound_leases"), owner_id=owner, resource_keys=keys
    )
    original_by_key = {item["resource_key"]: item for item in originals}
    bound_by_key = {item["resource_key"]: item for item in bound}
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            placeholders = ",".join("?" for _ in keys)
            rows = connection.execute(
                f"SELECT * FROM leases WHERE resource_key IN ({placeholders}) ORDER BY resource_key",
                keys,
            ).fetchall()
            existing = {row["resource_key"]: row for row in rows}
            restored_metadata_by_key: dict[str, tuple[str, str]] = {}
            for key in keys:
                row = existing.get(key)
                if row is None:
                    raise RuntimeError(
                        f"Runtime-refresh executor lease disappeared before compensation: {key}"
                    )
                if _runtime_refresh_executor_lease_snapshot(row) != bound_by_key[key]:
                    raise RuntimeError(
                        f"Runtime-refresh executor lease changed before compensation: {key}"
                    )
                metadata = _row_metadata(row)
                _, observed_sha256 = _metadata(metadata)
                if row["metadata_sha256"] != observed_sha256:
                    raise RuntimeError(
                        f"Resource lease metadata integrity mismatch: {key}"
                    )
                if metadata.get("executor_unit") != unit:
                    raise RuntimeError(
                        f"Runtime-refresh executor unit binding changed before compensation: {key}"
                    )
                restored_metadata = dict(metadata)
                restored_metadata.pop("executor_unit")
                metadata_json, metadata_sha256 = _metadata(restored_metadata)
                if metadata_sha256 != original_by_key[key]["metadata_sha256"]:
                    raise RuntimeError(
                        f"Runtime-refresh executor lease metadata drifted before compensation: {key}"
                    )
                restored_metadata_by_key[key] = (metadata_json, metadata_sha256)

            for key in keys:
                metadata_json, metadata_sha256 = restored_metadata_by_key[key]
                original = original_by_key[key]
                expected_current = bound_by_key[key]
                updated = connection.execute(
                    """
                    UPDATE leases
                    SET updated_at_unix=?, metadata_sha256=?, metadata_json=?
                    WHERE resource_key=? AND owner_id=?
                      AND purpose=? AND acquired_at_unix=? AND updated_at_unix=?
                      AND expires_at_unix=? AND metadata_sha256=?
                      AND reclaimed_from_owner IS ?
                    """,
                    (
                        original["updated_at_unix"],
                        metadata_sha256,
                        metadata_json,
                        key,
                        owner,
                        expected_current["purpose"],
                        expected_current["acquired_at_unix"],
                        expected_current["updated_at_unix"],
                        expected_current["expires_at_unix"],
                        expected_current["metadata_sha256"],
                        expected_current["reclaimed_from_owner"],
                    ),
                )
                if updated.rowcount != 1:
                    raise RuntimeError(
                        f"Runtime-refresh executor compensation lost its exact row: {key}"
                    )
            restored_rows = connection.execute(
                f"SELECT * FROM leases WHERE resource_key IN ({placeholders}) ORDER BY resource_key",
                keys,
            ).fetchall()
            restored = [
                _runtime_refresh_executor_lease_snapshot(row) for row in restored_rows
            ]
            if restored != originals:
                raise RuntimeError(
                    "Runtime-refresh executor lease compensation did not restore the exact snapshots"
                )
            connection.commit()
        except Exception:
            connection.rollback()
            raise
    material = {
        "schema_version": 1,
        "kind": "grabowski_runtime_refresh_executor_lease_compensation",
        "binding_sha256": observed_digest,
        "owner_id": owner,
        "executor_unit": unit,
        "resource_keys": keys,
        "restored_leases": restored,
        "snapshot_guarded": True,
    }
    return {
        **material,
        "compensation_sha256": hashlib.sha256(
            _canonical_json(material).encode("utf-8")
        ).hexdigest(),
    }


def rebind_same_owner_resources(
    owner_id: str,
    resource_keys: Iterable[str],
    *,
    purpose: str,
    ttl_seconds: int,
    metadata: dict[str, Any],
    expected_current_leases: list[dict[str, Any]],
    expected_original_leases: list[dict[str, Any]],
    _commit_precondition: Any | None = None,
) -> dict[str, Any]:
    """Restore an exact journaled lease identity without changing ownership."""
    owner = _owner(owner_id)
    keys = normalize_resource_keys(resource_keys)
    lease_purpose = _purpose(purpose)
    ttl = _ttl(ttl_seconds)
    if not isinstance(metadata, dict):
        raise ValueError("metadata must be an object")
    if _commit_precondition is not None and not callable(_commit_precondition):
        raise ValueError("_commit_precondition must be callable")
    normalized_metadata = dict(metadata)
    if SERVER_LEASE_GENERATION_NONCE_KEY in normalized_metadata:
        raise ValueError("metadata lease generation nonce is server-owned")
    if "lease_mode" in normalized_metadata:
        raise ValueError("metadata.lease_mode is not an authority surface")
    if "work_admission" in normalized_metadata:
        raise ValueError("metadata.work_admission is not a public authority surface")
    if "work_admission_mode" in normalized_metadata:
        raise ValueError(
            "metadata.work_admission_mode is not a public authority surface"
        )
    if "scope_manifest" in normalized_metadata:
        normalized_metadata["scope_manifest"] = nonconflict.normalize_scope_manifest(
            normalized_metadata["scope_manifest"]
        )
    bureau_leases.enforce_bureau_lease_contract(
        keys, ttl_seconds=ttl, metadata=normalized_metadata
    )
    sanitized_value = bureau_leases.sanitize_bureau_metadata(
        keys, normalized_metadata
    )
    persisted_metadata = {} if sanitized_value is None else sanitized_value
    metadata_json, metadata_sha256 = _metadata(persisted_metadata)
    current = _normalize_mutation_lease_snapshots(
        expected_current_leases,
        expected_owner_id=owner,
        resource_keys=keys,
    )
    original = _normalize_mutation_lease_snapshots(
        expected_original_leases,
        expected_owner_id=owner,
        resource_keys=keys,
    )
    current_by_key = {item["resource_key"]: item for item in current}
    original_by_key = {item["resource_key"]: item for item in original}
    now = _now()
    requested_expires = now + ttl
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            observed_rows: dict[str, sqlite3.Row] = {}
            observed_metadata_by_key: dict[str, dict[str, Any]] = {}

            placeholders = ",".join("?" for _ in keys)
            rows = connection.execute(
                f"SELECT * FROM leases WHERE resource_key IN ({placeholders})", list(keys)
            ).fetchall()
            existing_by_key = {row["resource_key"]: row for row in rows}

            for key in keys:
                row = existing_by_key.get(key)
                if row is None:
                    raise RuntimeError(f"Resource lease disappeared before rebind: {key}")
                if row["owner_id"] != owner:
                    raise ResourceConflict(key, row["owner_id"], row["expires_at_unix"])
                if _release_lease_snapshot(row) != current_by_key[key]:
                    raise RuntimeError(f"Resource lease changed before rebind: {key}")
                observed_metadata = _row_metadata(row)
                _, observed_metadata_sha256 = _metadata(observed_metadata)
                if row["metadata_sha256"] != observed_metadata_sha256:
                    raise RuntimeError(
                        f"Resource lease metadata integrity mismatch: {key}"
                    )
                branch_attempt = observed_metadata.get(
                    BRANCH_MUTATION_ATTEMPT_METADATA_KEY
                )
                if branch_attempt is not None:
                    if not isinstance(branch_attempt, dict):
                        raise RuntimeError(
                            f"Branch mutation attempt lease metadata is invalid: {key}"
                        )
                    raise RuntimeError(
                        f"Live branch mutation attempt lease cannot be rebound generically: {key}; complete the exact branch attempt first"
                    )
                observed_rows[key] = row
                observed_metadata_by_key[key] = observed_metadata

            # A same-owner repair extends the original generation. Never
            # invent a nonce, take one from the caller or join two groups.
            nonce_key = SERVER_LEASE_GENERATION_NONCE_KEY
            if BUREAU_RUN_OWNER_RE.fullmatch(owner) and any(
                nonce_key in row for row in observed_metadata_by_key.values()
            ):
                nonce = observed_metadata_by_key[keys[0]].get(nonce_key)
                if (
                    not isinstance(nonce, str) or not re.fullmatch(r"[a-f0-9]{32}", nonce)
                    or any(
                        observed_metadata_by_key[key].get(nonce_key) != nonce
                        or observed_rows[key]["metadata_sha256"] != original_by_key[key]["metadata_sha256"]
                        for key in keys
                    )
                ):
                    raise RuntimeError("Journaled Bureau lease generation differs")
                persisted_metadata = {**persisted_metadata, nonce_key: nonce}
                metadata_json, metadata_sha256 = _metadata(persisted_metadata)

            if any(
                item["metadata_sha256"] != metadata_sha256 for item in original
            ):
                preserved_work_admission: Any = None
                for key in keys:
                    observed_metadata = observed_metadata_by_key[key]
                    if (
                        observed_rows[key]["metadata_sha256"]
                        != original_by_key[key]["metadata_sha256"]
                        or _lease_identity_metadata(
                            observed_metadata, preserve_task_attempt=False
                        )
                        != _lease_identity_metadata(
                            persisted_metadata, preserve_task_attempt=False
                        )
                        or "work_admission" not in observed_metadata
                    ):
                        raise RuntimeError(
                            "Journaled lease metadata does not match requested rebind"
                        )
                    observed_work_admission = observed_metadata["work_admission"]
                    if preserved_work_admission is None:
                        preserved_work_admission = observed_work_admission
                    elif observed_work_admission != preserved_work_admission:
                        raise RuntimeError(
                            "Journaled server work admission differs across requested leases"
                        )
                persisted_metadata = dict(persisted_metadata)
                persisted_metadata["work_admission"] = preserved_work_admission
                metadata_json, metadata_sha256 = _metadata(persisted_metadata)
                if any(
                    item["metadata_sha256"] != metadata_sha256 for item in original
                ):
                    raise RuntimeError(
                        "Journaled lease metadata does not match requested rebind"
                    )

            if _commit_precondition is not None:
                _commit_precondition()
            for key in keys:
                row = observed_rows[key]
                lease_expires = max(int(row["expires_at_unix"]), requested_expires)
                connection.execute(
                    """
                    UPDATE leases
                    SET purpose=?, updated_at_unix=?, expires_at_unix=?,
                        metadata_sha256=?, metadata_json=?
                    WHERE resource_key=? AND owner_id=?
                    """,
                    (
                        lease_purpose,
                        now,
                        lease_expires,
                        metadata_sha256,
                        metadata_json,
                        key,
                        owner,
                    ),
                )
            rows = connection.execute(
                f"SELECT * FROM leases WHERE resource_key IN ({','.join('?' for _ in keys)}) "
                "ORDER BY resource_key",
                keys,
            ).fetchall()
            connection.commit()
        except Exception:
            connection.rollback()
            raise
    return {
        "owner_id": owner,
        "resource_keys": keys,
        "metadata_sha256": metadata_sha256,
        "leases": [_public(row) for row in rows],
    }


def renew_resources(
    owner_id: str,
    resource_keys: Iterable[str],
    *,
    ttl_seconds: int = 3600,
    expected_leases: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    owner = _owner(owner_id)
    keys = normalize_resource_keys(resource_keys)
    ttl = _ttl(ttl_seconds)
    expected_by_key: dict[str, dict[str, Any]] | None = None
    if expected_leases is not None:
        snapshots = _normalize_mutation_lease_snapshots(
            expected_leases, expected_owner_id=owner, resource_keys=keys
        )
        expected_by_key = {item["resource_key"]: item for item in snapshots}
    bureau_contract = bureau_leases.enforce_bureau_lease_renewal(
        keys, ttl_seconds=ttl
    )
    now = _now()
    requested_expires = now + ttl
    updates: list[tuple[int, int, str, str]] = []
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            _require_unretired_bureau_owner(connection, owner)
            _check_bureau_semantic_conflicts(
                connection,
                keys=keys,
                owner=owner,
                now=now,
                bureau_contract=bureau_contract,
            )
            placeholders = ",".join("?" for _ in keys)
            rows = connection.execute(
                f"SELECT * FROM leases WHERE resource_key IN ({placeholders})", list(keys)
            ).fetchall()
            existing_by_key = {row["resource_key"]: row for row in rows}

            for key in keys:
                row = existing_by_key.get(key)
                if row is None:
                    raise ResourceLeaseMissing(f"Unknown resource lease: {key}")
                if row["owner_id"] != owner:
                    raise PermissionError(f"Resource lease is owned by another owner: {key}")
                if row["expires_at_unix"] <= now:
                    raise ResourceLeaseExpired(f"Resource lease has expired: {key}")
                if expected_by_key is not None and _release_lease_snapshot(
                    row
                ) != expected_by_key[key]:
                    raise RuntimeError(f"Resource lease changed before renew: {key}")
                _check_bound_path(row)
                row_metadata = _row_metadata(row)
                branch_attempt = row_metadata.get(BRANCH_MUTATION_ATTEMPT_METADATA_KEY)
                if branch_attempt is not None:
                    if not isinstance(branch_attempt, dict):
                        raise RuntimeError(
                            f"Branch mutation attempt lease metadata is invalid: {key}"
                        )
                    raise RuntimeError(
                        f"Live branch mutation attempt lease cannot be renewed generically: {key}; complete the exact branch attempt first"
                    )
                if row_metadata.get("lease_mode") == "emergency-recovery":
                    raise RuntimeError(
                        "emergency-recovery leases are non-renewable; "
                        "reacquire with a new validated contract"
                    )
                if "nonconflict_exception" in row_metadata:
                    raise RuntimeError(
                        "non-conflict exception leases are non-renewable; reassess and reacquire"
                    )
                updates.append(
                    (
                        now,
                        max(int(row["expires_at_unix"]), requested_expires),
                        key,
                        owner,
                    )
                )
            connection.executemany(
                "UPDATE leases SET updated_at_unix=?, expires_at_unix=? "
                "WHERE resource_key=? AND owner_id=?",
                updates,
            )
            rows = connection.execute(
                f"SELECT * FROM leases WHERE resource_key IN ({','.join('?' for _ in keys)}) "
                "ORDER BY resource_key",
                keys,
            ).fetchall()
            connection.commit()
        except Exception:
            connection.rollback()
            raise
    return {
        "owner_id": owner,
        "requested_expires_at_unix": requested_expires,
        "expires_at_unix": min(int(row["expires_at_unix"]) for row in rows),
        "snapshot_guarded": expected_by_key is not None,
        "leases": [_public(row) for row in rows],
        "bureau_contract": bureau_contract,
    }


def restore_renewed_work_lane_leases(
    owner_id: str,
    resource_keys: Iterable[str],
    *,
    expected_renewed_leases: list[dict[str, Any]],
    original_leases: list[dict[str, Any]],
) -> dict[str, Any]:
    """CAS-restore only a Work Lane's own preserved lease renewal.

    This is deliberately not a public MCP mutation surface. No new owner,
    resource or metadata authority is granted. An ABA or any newer generation
    invalidates the entire <=64-key rollback transaction.
    """
    owner = _owner(owner_id)
    if WORK_LANE_OWNER_RE.fullmatch(owner) is None:
        raise PermissionError("preserved renewal rollback requires a lane owner")
    keys = normalize_resource_keys(resource_keys)
    renewed = _normalize_mutation_lease_snapshots(
        expected_renewed_leases, expected_owner_id=owner, resource_keys=keys,
    )
    original = _normalize_mutation_lease_snapshots(
        original_leases, expected_owner_id=owner, resource_keys=keys,
    )
    for before, after in zip(original, renewed):
        if (
            before["resource_key"] != after["resource_key"]
            or before["acquired_at_unix"] != after["acquired_at_unix"]
            or before["metadata_sha256"] != after["metadata_sha256"]
            or before["updated_at_unix"] > after["updated_at_unix"]
            or before["expires_at_unix"] > after["expires_at_unix"]
        ):
            raise ValueError("preserved renewal rollback generations are incompatible")
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            rows = connection.execute(
                f"SELECT * FROM leases WHERE resource_key IN ({','.join('?' for _ in keys)})",
                keys,
            ).fetchall()
            existing = {row["resource_key"]: row for row in rows}
            for item in renewed:
                key = item["resource_key"]
                row = existing.get(key)
                if row is None:
                    raise RuntimeError(f"renewed Work Lane lease disappeared: {key}")
                if row["owner_id"] != owner:
                    raise PermissionError(f"renewed Work Lane lease is foreign: {key}")
                if _release_lease_snapshot(row) != item:
                    raise RuntimeError(f"renewed Work Lane generation changed: {key}")
                row_metadata = _row_metadata(row)
                _, observed_sha256 = _metadata(row_metadata)
                if observed_sha256 != row["metadata_sha256"]:
                    raise RuntimeError(f"renewed Work Lane metadata changed: {key}")
                if BRANCH_MUTATION_ATTEMPT_METADATA_KEY in row_metadata:
                    raise RuntimeError(
                        f"active branch mutation attempt prevents lease rollback: {key}"
                    )
            connection.executemany(
                "UPDATE leases SET updated_at_unix=?, expires_at_unix=? "
                "WHERE resource_key=? AND owner_id=?",
                [
                    (item["updated_at_unix"], item["expires_at_unix"],
                     item["resource_key"], owner)
                    for item in original
                ],
            )
            restored_rows = connection.execute(
                f"SELECT * FROM leases WHERE resource_key IN ({','.join('?' for _ in keys)}) "
                "ORDER BY resource_key", keys,
            ).fetchall()
            restored = [_public(row) for row in restored_rows]
            if [_release_lease_snapshot(row) for row in restored] != original:
                raise RuntimeError("preserved renewal rollback changed generations")
            connection.commit()
        except Exception:
            connection.rollback()
            raise
    return {
        "owner_id": owner,
        "resource_keys": keys,
        "snapshot_guarded": True,
        "restored": restored,
    }


def _bureau_pr_owner_release_key(owner: str) -> str:
    match = BUREAU_RUN_OWNER_RE.fullmatch(owner)
    if match is None:
        raise ValueError("PR owner release requires an exact Bureau run owner")
    return "bureau-pr-owner-release-v1:" + match.group(1)


def _bureau_pr_retirement_fence_sql() -> dict[str, str]:
    # The native SQLite invariant also protects a rollback to a resource
    # writer that understands schema 3 but not PR-retirement receipts.
    condition = (
        "NEW.owner_id LIKE 'bureau-run:%' AND EXISTS "
        "(SELECT 1 FROM metadata WHERE key='bureau-pr-owner-release-v1:' "
        "|| substr(NEW.owner_id, 12))"
    )
    return {
        f"resource_bureau_pr_retired_{event.lower()}_v1": (
            f"CREATE TRIGGER resource_bureau_pr_retired_{event.lower()}_v1 "
            f"BEFORE {event} ON leases WHEN {condition} "
            "BEGIN SELECT RAISE(ABORT, 'retired Bureau PR owner'); END"
        )
        for event in ("INSERT", "UPDATE")
    }


def _require_bureau_pr_retirement_fence(
    connection: sqlite3.Connection, *, install: bool = False,
) -> None:
    for name, sql in _bureau_pr_retirement_fence_sql().items():
        row = connection.execute(
            "SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,),
        ).fetchone()
        if row is None and install:
            connection.execute(sql)
            row = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,),
            ).fetchone()
        if (
            row is None
            or _normalize_reconcile_contract_sql(row["sql"])
            != _normalize_reconcile_contract_sql(sql)
        ):
            raise RuntimeError("native PR retirement resource fence missing or drifted")


def _require_no_delegated_bureau_pr_guard(
    connection: sqlite3.Connection, run_id: str,
) -> None:
    run_digest = hashlib.sha256(run_id.encode("utf-8")).hexdigest()
    # Guards have their own owner, so the complete original owner set alone
    # cannot prove quiescence. Include residual/expired rows: expiry is not a
    # native effect-completion observation. Never delete another owner's rows.
    rows = connection.execute(
        "SELECT * FROM leases WHERE resource_key LIKE 'gate:github-merge:%' "
        "OR instr(metadata_json, ?) > 0 ORDER BY resource_key",
        ('"bureau_run_lease_delegation"',),
    )
    for row in rows:
        metadata = _row_metadata(row)
        _, digest = _metadata(metadata)
        if row["metadata_sha256"] != digest:
            raise RuntimeError("delegated merge guard metadata integrity mismatch")
        if "bureau_run_lease_delegation" not in metadata:
            continue
        delegation = metadata["bureau_run_lease_delegation"]
        if (
            not isinstance(delegation, dict)
            or not isinstance(delegation.get("run_id_sha256"), str)
            or SHA256_RE.fullmatch(delegation["run_id_sha256"]) is None
        ):
            raise RuntimeError("delegated Bureau merge guard binding invalid")
        if delegation["run_id_sha256"] == run_digest:
            raise ResourceConflict(
                row["resource_key"], row["owner_id"], row["expires_at_unix"],
            )


def _read_bureau_pr_owner_release(
    connection: sqlite3.Connection, owner: str,
) -> dict[str, Any] | None:
    row = connection.execute(
        "SELECT value FROM metadata WHERE key=?", (_bureau_pr_owner_release_key(owner),)
    ).fetchone()
    if row is None:
        return None
    try:
        receipt = json.loads(row["value"])
        material = dict(receipt)
        digest = material.pop("receipt_sha256")
    except (TypeError, ValueError, KeyError) as exc:
        raise RuntimeError("native PR owner release receipt invalid") from exc
    if (
        receipt.get("schema_version") != 1
        or receipt.get("kind") != "grabowski.bureau_pr_owner_release"
        or receipt.get("owner_id") != owner
        or receipt.get("run_id") != owner.removeprefix("bureau-run:")
        or receipt.get("release_confirmed") is not True
        or hashlib.sha256(_canonical_json(material).encode("utf-8")).hexdigest() != digest
    ):
        raise RuntimeError("native PR owner release receipt drift")
    _require_bureau_pr_retirement_fence(connection)
    return receipt


def read_bureau_pr_owner_release(run_id: str) -> dict[str, Any] | None:
    """Read the native atomic receipt without reacquiring writer authority."""
    owner = _owner(f"bureau-run:{run_id}")
    _bureau_pr_owner_release_key(owner)
    with _resource_readonly_snapshot() as connection:
        receipt = _read_bureau_pr_owner_release(connection, owner)
        if receipt is not None and connection.execute(
            "SELECT 1 FROM leases WHERE owner_id=? LIMIT 1", (owner,),
        ).fetchone():
            raise RuntimeError("retired Bureau PR owner has resource rows")
        return receipt


def _require_unretired_bureau_owner(connection: sqlite3.Connection, owner: str) -> None:
    if (
        BUREAU_RUN_OWNER_RE.fullmatch(owner) is not None
        and _read_bureau_pr_owner_release(connection, owner) is not None
    ):
        raise PermissionError("retired Bureau PR owner cannot acquire or renew resources")


def _reentry_key(owner, key):
    return "bureau-pr-reentry-v1:" + owner + ":" + key


def _reentries(connection, owner, key):
    row = connection.execute(
        "SELECT value FROM metadata WHERE key=?", (_reentry_key(owner, key),)
    ).fetchone()
    return [] if row is None else json.loads(row["value"])


def _track_pr_reentry(connection, old, new):
    # Same SQLite transaction as the upsert. Never infer a missing transition
    # from owner equality, a later observation, or a reconstructed timestamp.
    owner, key = new["owner_id"], new["resource_key"]
    if (not BUREAU_RUN_OWNER_RE.fullmatch(owner) or old is None
            or old["owner_id"] != owner or new["acquired_at_unix"] < old["expires_at_unix"]):
        return
    left, right = _row_metadata(old), _row_metadata(new)
    if (old["purpose"] != new["purpose"] or left.get("run_id") != owner.removeprefix("bureau-run:")
            or not SHA256_RE.fullmatch(str(left.get("claim_intent_sha256", "")))
            or BRANCH_MUTATION_ATTEMPT_METADATA_KEY in left
            or _metadata(left)[1] != old["metadata_sha256"]
            or _metadata(right)[1] != new["metadata_sha256"]
            or _lease_identity_metadata(left, preserve_task_attempt=False)
            != _lease_identity_metadata(right, preserve_task_attempt=False)):
        return
    links = _reentries(connection, owner, key)
    edge = [_release_lease_snapshot(old), _release_lease_snapshot(new)]
    if not isinstance(links, list) or len(links) >= 128:
        raise RuntimeError("PR owner history invalid or full")
    links.append(edge)
    connection.execute(
        "INSERT INTO metadata(key,value) VALUES(?,?) ON CONFLICT(key) "
        "DO UPDATE SET value=excluded.value",
        (_reentry_key(owner, key), _canonical_json(links)),
    )


def _pr_renewed(before, after):
    """Same generation, allowing only monotone heartbeat movement."""
    return (
        all(after[k] == before[k] for k in (
            "owner_id", "resource_key", "metadata_sha256", "acquired_at_unix",
        ))
        and all(type(s[k]) is int for s in (before, after)
                for k in ("acquired_at_unix", "updated_at_unix", "expires_at_unix"))
        and before["acquired_at_unix"] <= before["updated_at_unix"] < before["expires_at_unix"]
        and before["updated_at_unix"] <= after["updated_at_unix"] < after["expires_at_unix"]
        and before["expires_at_unix"] <= after["expires_at_unix"]
    )


def _pr_continuity(before, after, links):
    """Replay only the resource writer's atomic expired-owner transitions."""
    try:
        if not isinstance(links, list) or len(links) > 128:
            return False
        for expired, acquired in links:
            if (not _pr_renewed(before, expired)
                    or not _pr_renewed(acquired, acquired)
                    or acquired["resource_key"] != expired["resource_key"]
                    or acquired["owner_id"] != expired["owner_id"]
                    or expired["expires_at_unix"] > acquired["acquired_at_unix"]
                    or acquired["updated_at_unix"] != acquired["acquired_at_unix"]
                    or not isinstance(acquired["metadata_sha256"], str)
                    or re.fullmatch("[0-9a-f]{64}", acquired["metadata_sha256"]) is None):
                return False
            before = acquired
        return _pr_renewed(before, after)
    except (ValueError, KeyError, TypeError):
        return False


def release_bureau_pr_owner(
    run_id: str,
    resource_keys: Iterable[str],
    *,
    claim_intent_sha256: str,
    publication_sha256: str,
    expected_leases: list[dict[str, Any]],
    original_leases: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Internal exact native PR-retirement release and atomic durable readback.

    The caller must have obtained authoritative Bureau writer-retirement
    readback under the existing pickup run lock. This resource transaction
    independently guards the entire original owner set and snapshot CAS,
    including additional in-flight merge guard leases. The immutable proof
    lives in the same existing Resource database as the deletion; the
    pickup journal may materialize it again after a lost response.
    """
    owner = _owner(f"bureau-run:{run_id}")
    _bureau_pr_owner_release_key(owner)
    keys = normalize_resource_keys(resource_keys)
    if not keys or any(key.startswith("gate:github-merge:") for key in keys):
        raise ValueError("PR retirement requires original pickup resources only")
    for value in (claim_intent_sha256, publication_sha256):
        if not isinstance(value, str) or SHA256_RE.fullmatch(value) is None:
            raise ValueError("PR retirement digest invalid")
    expected = _normalize_mutation_lease_snapshots(
        expected_leases, expected_owner_id=owner, resource_keys=keys,
    )
    binding = {
        "schema_version": 1,
        "kind": "grabowski.bureau_pr_owner_release",
        "run_id": run_id,
        "owner_id": owner,
        "claim_intent_sha256": claim_intent_sha256,
        "publication_sha256": publication_sha256,
        "resource_keys": keys,
    }
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            existing = _read_bureau_pr_owner_release(connection, owner)
            _require_no_delegated_bureau_pr_guard(connection, run_id)
            rows = connection.execute(
                "SELECT * FROM leases WHERE owner_id=? ORDER BY resource_key", (owner,),
            ).fetchall()
            if existing is not None:
                if any(existing.get(key) != value for key, value in binding.items()):
                    raise RuntimeError("native PR owner release replay binding drift")
                if rows:
                    raise RuntimeError("retired Bureau PR owner has resource rows")
                connection.commit()
                return existing
            if [row["resource_key"] for row in rows] != keys:
                raise RuntimeError("native PR owner set changed or has additional guards")
            for row, snapshot in zip(rows, expected, strict=True):
                if _release_lease_snapshot(row) != snapshot:
                    raise RuntimeError("native PR owner lease snapshot changed")
                metadata = _row_metadata(row)
                _, metadata_digest = _metadata(metadata)
                if (
                    metadata_digest != row["metadata_sha256"]
                    or metadata.get("run_id") != run_id
                    or metadata.get("claim_intent_sha256") != claim_intent_sha256
                    or BRANCH_MUTATION_ATTEMPT_METADATA_KEY in metadata
                ):
                    raise RuntimeError("native PR owner lease claim or effect binding changed")
            if original_leases is None and any(row["reclaimed_from_owner"] == owner for row in rows):
                raise RuntimeError("PR owner reentry requires original acquisition snapshots")
            original = _normalize_mutation_lease_snapshots(
                original_leases if original_leases is not None else expected,
                expected_owner_id=owner, resource_keys=keys,
            )
            histories = {}
            for start, end in zip(original, expected, strict=True):
                key = end["resource_key"]
                links = _reentries(connection, owner, key)
                if not _pr_continuity(start, end, links):
                    raise RuntimeError("PR owner generation chain incomplete")
                if links:
                    histories[key] = links
            receipt = {
                **binding,
                "released": expected,
                **({"reentries": histories} if histories else {}),
                "release_confirmed": True,
                "released_at_unix": _now(),
            }
            receipt["receipt_sha256"] = hashlib.sha256(
                _canonical_json(receipt).encode("utf-8")
            ).hexdigest()
            _require_bureau_pr_retirement_fence(connection, install=True)
            connection.execute("DELETE FROM leases WHERE owner_id=?", (owner,))
            connection.execute(
                "INSERT INTO metadata(key,value) VALUES(?,?)",
                (_bureau_pr_owner_release_key(owner), _canonical_json(receipt)),
            )
            if _read_bureau_pr_owner_release(connection, owner) != receipt:
                raise RuntimeError("native PR owner release readback mismatch")
            for key in histories:
                connection.execute("DELETE FROM metadata WHERE key=?", (_reentry_key(owner, key),))
            connection.commit()
            return receipt
        except Exception:
            connection.rollback()
            raise


def release_resources(
    owner_id: str,
    resource_keys: Iterable[str],
    *,
    force: bool = False,
    expected_leases: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    owner = _owner(owner_id)
    keys = normalize_resource_keys(resource_keys)
    expected_by_key: dict[str, dict[str, Any]] | None = None
    if expected_leases is not None:
        snapshots = _normalize_mutation_lease_snapshots(
            expected_leases,
            expected_owner_id=None if force else owner,
            resource_keys=keys,
        )
        expected_by_key = {item["resource_key"]: item for item in snapshots}
    released: list[dict[str, Any]] = []
    with closing(_database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            placeholders = ",".join("?" for _ in keys)
            rows = connection.execute(
                f"SELECT * FROM leases WHERE resource_key IN ({placeholders})", list(keys)
            ).fetchall()
            existing_by_key = {row["resource_key"]: row for row in rows}

            for key in keys:
                row = existing_by_key.get(key)
                if row is None:
                    if expected_by_key is not None:
                        raise RuntimeError(
                            f"Resource lease disappeared before release: {key}"
                        )
                    continue
                if not force and row["owner_id"] != owner:
                    raise PermissionError(f"Resource lease is owned by another owner: {key}")
                if expected_by_key is not None and _release_lease_snapshot(
                    row
                ) != expected_by_key[key]:
                    raise RuntimeError(f"Resource lease changed before release: {key}")
                _check_bound_path(row)
                row_metadata = _row_metadata(row)
                branch_attempt = row_metadata.get(BRANCH_MUTATION_ATTEMPT_METADATA_KEY)
                if branch_attempt is not None:
                    if not isinstance(branch_attempt, dict):
                        raise RuntimeError(
                            f"Branch mutation attempt lease metadata is invalid: {key}"
                        )
                    raise RuntimeError(
                        f"Live branch mutation attempt lease cannot be released generically: {key}; use exact branch-attempt cleanup"
                    )
                released.append(_public(row))
            if released:
                connection.executemany(
                    "DELETE FROM leases WHERE resource_key=?",
                    [(item["resource_key"],) for item in released],
                )
            connection.commit()
        except Exception:
            connection.rollback()
            raise
    return {
        "owner_id": owner,
        "force": force,
        "snapshot_guarded": expected_by_key is not None,
        "released": released,
    }


def inspect_resource(
    resource_key: str, *, read_only: bool = False, private_snapshot: bool = False,
    include_expired: bool = False,
) -> dict[str, Any] | None:
    key = normalize_resource_key(resource_key)
    now = _now()
    if not isinstance(include_expired, bool):
        raise ValueError("include_expired must be boolean")
    if not isinstance(read_only, bool):
        raise ValueError("read_only must be boolean")
    if not isinstance(private_snapshot, bool) or (private_snapshot and not read_only):
        raise ValueError("private_snapshot requires read_only=True")
    # Public READ_ONLY uses the existing coherent snapshot; the default may open/migrate
    # SQLite and must pass mutation admission before touching the store.
    if not read_only:
        operator._require_operator_mutation("resource_lease")
    # A private copy can race a legitimate concurrent WAL/database writer.
    # Retry only the typed inventory invalidation, once, from a completely
    # fresh snapshot. In particular never return a row from a context whose
    # exit identity check failed, and never switch to live WAL admission.
    for attempt in range(2 if private_snapshot else 1):
        try:
            if private_snapshot:
                source = _resource_readonly_snapshot(private_snapshot=True)
            else:
                source = _resource_readonly_snapshot() if read_only else closing(_database())
            with source as connection:
                row = connection.execute(
                    "SELECT * FROM leases WHERE resource_key=?", (key,)
                ).fetchone()
            break
        except ResourceSchemaInventoryChanged:
            if not private_snapshot or attempt:
                raise
    if private_snapshot:
        now = _now()
    if row is None or (not include_expired and not _is_live_lease(
        expires_at_unix=row["expires_at_unix"], now_unix=now
    )):
        return None
    return _public(row)


def inspect_resources(resource_keys: Iterable[str]) -> dict[str, dict[str, Any]]:
    """Read a bounded exact set of current leases through one store snapshot."""
    if isinstance(resource_keys, (str, bytes)):
        raise ValueError("resource_keys must be a sequence")
    keys = sorted({normalize_resource_key(value) for value in resource_keys})
    if len(keys) > 128:
        raise ValueError("resource_keys batch exceeds 128 entries")
    if not keys:
        return {}
    now = _now()
    placeholders = ",".join("?" for _item in keys)
    operator._require_operator_mutation("resource_lease")
    with closing(_database()) as connection:
        rows = connection.execute(
            f"SELECT * FROM leases WHERE resource_key IN ({placeholders})",
            keys,
        ).fetchall()
    return {
        row["resource_key"]: _public(row)
        for row in rows
        if _is_live_lease(
            expires_at_unix=row["expires_at_unix"], now_unix=now
        )
    }


@contextmanager
def _resource_readonly_snapshot(*, private_snapshot: bool = False) -> Iterator[sqlite3.Connection]:
    """Observe current leases; strict consumers never open native live WAL."""
    if RESOURCE_DB.is_symlink() or not RESOURCE_DB.is_file() or RESOURCE_DB.stat().st_size == 0:
        raise RuntimeError("Resource store cannot be observed without explicit initialization")
    with ExitStack() as stack:
        if private_snapshot:
            wal = Path(str(RESOURCE_DB) + "-wal")
            copy_wal = wal.is_file() and not wal.is_symlink() and wal.stat().st_size > 0
            options = {
                "temporary_prefix": "resource-review-readonly.",
                "error_type": ResourceSchemaInventoryChanged,
                "allow_wal_copy": copy_wal,
                "allow_checkpointed_empty_wal": True,
                "max_copy_bytes": 64 * 1024 * 1024,
            }
            # The live resource DB can be large. Prefer an isolated CoW
            # clone; non-CoW filesystems get only the bounded copy fallback.
            try:
                connection = stack.enter_context(sqlite_store.inventory_readonly_sqlite(
                    RESOURCE_DB, reflink_only=True, **options,
                ))
            except sqlite_store.ReflinkUnavailable:
                connection = stack.enter_context(sqlite_store.inventory_readonly_sqlite(
                    RESOURCE_DB, **options,
                ))
        else:
            connection = stack.enter_context(sqlite_store.inventory_coherent_readonly_sqlite(
                RESOURCE_DB,
                temporary_prefix="unused-resource-readonly.",
                error_type=ResourceSchemaInventoryChanged,
                wal_mutation_admission=lambda: operator._require_operator_mutation(
                    "resource_lease"
                ),
            ))
        if _resource_schema_version(connection) != RESOURCE_CURRENT_SCHEMA_VERSION:
            raise RuntimeError("Resource store requires an explicit schema migration")
        _validate_resource_schema_current(connection)
        _resource_reconcile_revision_contract(connection)
        yield connection


def count_resources(
    *,
    owner_id: str | None = None,
    include_expired: bool = False,
    read_only: bool = False,
) -> int:
    parameters: list[Any] = []
    clauses: list[str] = []
    if owner_id is not None:
        clauses.append("owner_id=?")
        parameters.append(_owner(owner_id))
    if not include_expired:
        now = _now()
        clauses.append("typeof(expires_at_unix)='integer' AND expires_at_unix>?")
        parameters.append(now)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    if not isinstance(read_only, bool):
        raise ValueError("read_only must be boolean")
    if not read_only:
        operator._require_operator_mutation("resource_lease")
    source = _resource_readonly_snapshot() if read_only else closing(_database())
    with source as connection:
        row = connection.execute(
            f"SELECT COUNT(*) AS count FROM leases{where}",
            parameters,
        ).fetchone()
    return int(row["count"])


def list_resources(
    *,
    owner_id: str | None = None,
    include_expired: bool = False,
    limit: int = 200,
    read_only: bool = False,
    start_after_key: str | None = None,
) -> list[dict[str, Any]]:
    if not isinstance(limit, int) or not 1 <= limit <= 1000:
        raise ValueError("limit must be between 1 and 1000")
    if start_after_key is not None and (
        not isinstance(start_after_key, str)
        or not start_after_key
        or "\x00" in start_after_key
        or len(start_after_key.encode("utf-8")) > 8192
    ):
        raise ValueError("start_after_key must be a bounded opaque resource key")
    parameters: list[Any] = []
    clauses: list[str] = []
    if owner_id is not None:
        clauses.append("owner_id=?")
        parameters.append(_owner(owner_id))
    if not include_expired:
        now = _now()
        clauses.append("typeof(expires_at_unix)='integer' AND expires_at_unix>?")
        parameters.append(now)
    if start_after_key is not None:
        clauses.append("resource_key>?")
        parameters.append(start_after_key)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    parameters.append(limit)
    if not isinstance(read_only, bool):
        raise ValueError("read_only must be boolean")
    if not read_only:
        operator._require_operator_mutation("resource_lease")
    source = _resource_readonly_snapshot() if read_only else closing(_database())
    with source as connection:
        rows = connection.execute(
            f"SELECT * FROM leases{where} ORDER BY resource_key LIMIT ?",
            parameters,
        ).fetchall()
    return [_public(row) for row in rows]


@mcp.tool(name="grabowski_resource_nonconflict_assess", annotations=MUTATING)
def grabowski_resource_nonconflict_assess(
    blocked_resource_key: str,
    requesting_owner: str,
    resource_keys: list[str],
    purpose: str,
    requested_scope: dict[str, Any],
    requested_scope_complete: bool,
    proof_ttl_seconds: int = nonconflict.MAX_PROOF_TTL_SECONDS,
) -> dict[str, Any]:
    """Assess attested same-repository work; issue a short proof only when disjoint."""
    operator._require_operator_mutation("resource_lease")
    result = assess_nonconflict(
        blocked_resource_key=blocked_resource_key,
        requesting_owner=requesting_owner,
        resource_keys=resource_keys,
        purpose=purpose,
        requested_scope=requested_scope,
        requested_scope_complete=requested_scope_complete,
        proof_ttl_seconds=proof_ttl_seconds,
    )
    decision = result.get("decision")
    if decision not in {"allow", "deny"}:
        raise RuntimeError("nonconflict assessment returned an invalid decision")
    audit_record: dict[str, Any] = {
        "timestamp_unix": _now(),
        "operation": "resource-nonconflict-assess",
        "blocked_resource_key": result["blocked_resource_key"],
        "requesting_owner": result["requesting_owner"],
        "decision": decision,
        "requested_scope_complete": requested_scope_complete,
    }
    if decision == "allow":
        proof = result.get("proof")
        if not isinstance(proof, Mapping):
            raise RuntimeError("allowed nonconflict assessment is missing its proof")
        required_proof_fields = (
            "proof_sha256",
            "requested_scope_sha256",
            "existing_scope_sha256",
            "expires_at_unix",
        )
        if any(field not in proof for field in required_proof_fields):
            raise RuntimeError("allowed nonconflict assessment proof is incomplete")
        audit_record.update(
            {
                "proof_sha256": proof["proof_sha256"],
                "requested_scope_sha256": proof["requested_scope_sha256"],
                "existing_scope_sha256": proof["existing_scope_sha256"],
                "expires_at_unix": proof["expires_at_unix"],
            }
        )
    else:
        if "proof" in result:
            raise RuntimeError("denied nonconflict assessment must not include a proof")
        code = result.get("code")
        blocker_type = result.get("blocker_type")
        if not isinstance(code, str) or not code or not isinstance(blocker_type, str) or not blocker_type:
            raise RuntimeError("denied nonconflict assessment is missing its stable classification")
        audit_record.update(
            {
                "code": code,
                "blocker_type": blocker_type,
                "requires_atomic_revalidation": bool(
                    result.get("requires_atomic_revalidation", False)
                ),
            }
        )
    base._append_audit(audit_record)
    return result


@mcp.tool(name="grabowski_runtime_refresh_lease_release", annotations=MUTATING)
def grabowski_runtime_refresh_lease_release(
    target_sha256: str,
    result_sha256: str | None = None,
    intent_sha256: str | None = None,
    executor_task_id: str | None = None,
    outcome_receipt_sha256: str | None = None,
) -> dict[str, Any]:
    """Release exact native result-bound or proven terminal pre-effect executor leases."""
    operator._require_operator_mutation("resource_lease")
    result = release_runtime_refresh_terminal_leases(
        target_sha256=target_sha256,
        result_sha256=result_sha256,
        **({"intent_sha256": intent_sha256} if intent_sha256 is not None else {}),
        **({"executor_task_id": executor_task_id, "outcome_receipt_sha256": outcome_receipt_sha256}
           if executor_task_id is not None or outcome_receipt_sha256 is not None else {}),
    )
    base._append_audit(
        {
            "timestamp_unix": _now(),
            "operation": "runtime-refresh-lease-release",
            "owner_id": result["owner_id"],
            "resource_keys": result["resource_keys"],
            "state": result["state"],
            "released_count": len(result["released"]),
            "retained_count": len(result["retained"]),
            "target_sha256": target_sha256,
            "result_sha256": result_sha256,
            **({"executor_task_id": executor_task_id, "outcome_receipt_sha256": outcome_receipt_sha256}
               if executor_task_id is not None else {}),
            "receipt_sha256": result["receipt_sha256"],
        }
    )
    return result


@mcp.tool(name="grabowski_resource_reconcile_obsolete_path_leases", annotations=MUTATING)
def grabowski_resource_reconcile_obsolete_path_leases(
    owner_id: str,
    resource_keys: list[str],
    expected_leases: list[dict[str, Any]],
    terminal_source: dict[str, Any],
) -> dict[str, Any]:
    """Release only unchanged owner path leases after authoritative current terminal evidence."""
    operator._require_operator_mutation("resource_lease")
    result = reconcile_obsolete_path_leases(
        owner_id=owner_id,
        resource_keys=resource_keys,
        expected_leases=expected_leases,
        terminal_source=terminal_source,
    )
    base._append_audit(
        {
            "timestamp_unix": _now(),
            "operation": "resource-obsolete-path-reconcile",
            "owner_id": result["owner_id"],
            "resource_keys": result["resource_keys"],
            "state": result["state"],
            "released_count": len(result["released"]),
            "retained_count": len(result["retained"]),
            "terminal_source_kind": result["terminal_evidence"]["kind"],
            "receipt_sha256": result["receipt_sha256"],
        }
    )
    return result


def scoped_repository_resource_root(resource_key: str) -> str | None:
    """Return an existing Git root for one unambiguous scoped repo key.

    Repository paths may themselves contain ``:branch:``, ``:operation:`` or
    ``:tag:``. An existing full path is therefore always broad. A non-existing
    full path is treated as scoped only when exactly one marker split resolves
    to an existing checkout root with a .git entry; ambiguous inputs fail closed.
    """
    if not resource_key.startswith("repo:"):
        return None
    value = resource_key.removeprefix("repo:")
    if os.path.lexists(value):
        return None
    candidates: set[str] = set()
    for marker in (":branch:", ":operation:", ":tag:"):
        start = 0
        while True:
            index = value.find(marker, start)
            if index < 0:
                break
            repository = os.path.normpath(value[:index])
            scope_value = value[index + len(marker) :]
            if (
                scope_value
                and os.path.isabs(repository)
                and os.path.isdir(repository)
                and os.path.lexists(os.path.join(repository, ".git"))
            ):
                candidates.add(repository)
            start = index + len(marker)
    return next(iter(candidates)) if len(candidates) == 1 else None


def _public_repository_scope_keys(
    resource_keys: list[str], metadata: dict[str, Any] | None
) -> list[str]:
    """Require broad public repository leases to declare one exact scope."""
    keys = normalize_resource_keys(resource_keys)
    repository_keys = [key for key in keys if key.startswith("repo:")]
    if not repository_keys:
        return keys
    if metadata is not None and not isinstance(metadata, dict):
        raise ValueError("metadata must be an object")
    normalized_metadata = {} if metadata is None else dict(metadata)
    if "lease_mode" in normalized_metadata:
        raise ValueError("metadata.lease_mode is not a public authority surface")
    if (
        normalized_metadata.get("bureau_phase") == "emergency-recovery"
        and repository_keys == [bureau_leases.BROAD_BUREAU_REPOSITORY_KEY]
    ):
        return keys
    scope = (
        nonconflict.normalize_scope_manifest(normalized_metadata["scope_manifest"])
        if "scope_manifest" in normalized_metadata
        else None
    )
    scoped_repository_keys: list[str] = []
    broad_repository_keys: list[str] = []
    for key in repository_keys:
        binding = (
            _repository_resource_scope(key, repository=scope["repository"])
            if scope is not None
            else None
        )
        manifest_scoped = (
            binding is not None
            and binding["scope_kind"] in {"branch", "operation"}
        )
        filesystem_scoped = scoped_repository_resource_root(key) is not None
        if manifest_scoped or filesystem_scoped:
            scoped_repository_keys.append(key)
            continue
        broad_repository_keys.append(key)
    if scoped_repository_keys and scope is not None:
        raise ValueError(
            "scoped repository leases must not include metadata.scope_manifest; "
            "the resource key is authoritative"
        )
    if not broad_repository_keys:
        return keys
    if normalized_metadata.get("scope_manifest_complete") is not True:
        raise ValueError(
            "public broad repository leases require metadata.scope_manifest_complete=true"
        )
    if scope is None:
        raise ValueError(
            "public broad repository leases require metadata.scope_manifest"
        )
    repository_key = f"repo:{scope['repository']}"
    for key in broad_repository_keys:
        if key == repository_key:
            continue
        raise ValueError(
            "repository resource keys must match metadata.scope_manifest repository"
        )
    return keys


@mcp.tool(name="grabowski_resource_acquire", annotations=MUTATING)
def grabowski_resource_acquire(
    owner_id: str,
    resource_keys: list[str],
    purpose: str,
    ttl_seconds: int = 3600,
    metadata: dict[str, Any] | None = None,
    nonconflict_proof: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Atomically acquire typed resource leases for one owner.

    Public broad repository resources require a complete exact scope manifest.
    Emergency-recovery mode is derived only from a validated Bureau recovery
    contract; caller-supplied lease-mode metadata is not an authority surface.
    Self-scoped branch and operation keys are authoritative and reject scope
    manifests. Work Lane identity metadata and user-systemd subtree authority
    metadata are server-owned and can only be created through their internal
    acquisition paths.
    """
    if isinstance(metadata, dict):
        metadata_kind = metadata.get("kind")
        if (
            isinstance(metadata_kind, str)
            and metadata_kind in SERVER_OWNED_AUTHORITY_METADATA_KINDS
        ):
            raise ValueError(
                f"metadata.kind {metadata_kind} is a server-owned authority surface"
            )
        reserved_fields = sorted(
            PUBLIC_RESERVED_AUTHORITY_METADATA_FIELDS.intersection(metadata)
        )
        if reserved_fields:
            raise ValueError(
                "metadata field(s) "
                + ", ".join(reserved_fields)
                + " are server-owned authority surfaces"
            )
    normalized_resource_keys = _public_repository_scope_keys(resource_keys, metadata)
    operator._require_operator_mutation("resource_lease")
    if any(key.startswith("path:") for key in normalized_resource_keys):
        connector = _path_connector()
        if connector is not None:
            metadata = {**(metadata or {}), "path_connector_id": connector}
    result = acquire_resources(
        owner_id,
        normalized_resource_keys,
        purpose=purpose,
        ttl_seconds=ttl_seconds,
        metadata=metadata,
        nonconflict_proof=nonconflict_proof,
    )
    audited_resource_keys = [item["resource_key"] for item in result["leases"]]
    resource_index_by_key = {
        resource_key: index for index, resource_key in enumerate(audited_resource_keys)
    }
    reclamation_evidence = [
        {
            "resource_index": resource_index_by_key[item["resource_key"]],
            "previous_owner_id": item["previous_owner_id"],
            "previous_expires_at_unix": item["previous_expires_at_unix"],
        }
        for item in result["reclaimed"]
    ]
    base._append_audit(
        {
            "timestamp_unix": _now(),
            "operation": "resource-acquire",
            "owner_id": result["owner_id"],
            "resource_keys": audited_resource_keys,
            "expires_at_unix": result["expires_at_unix"],
            "reclaimed_count": len(reclamation_evidence),
            **(
                {"reclamation_evidence": reclamation_evidence}
                if reclamation_evidence
                else {}
            ),
            "bureau_contract": result.get("bureau_contract"),
            "nonconflict_exception": result.get("nonconflict_exception"),
            "merge_guard_nonconflicts": result["merge_guard_nonconflicts"],
            "merge_guard_nonconflicts_sha256": hashlib.sha256(
                _canonical_json(result["merge_guard_nonconflicts"]).encode("utf-8")
            ).hexdigest(),
        }
    )
    return result


@mcp.tool(name="grabowski_resource_renew", annotations=MUTATING)
def grabowski_resource_renew(
    owner_id: str,
    resource_keys: list[str],
    ttl_seconds: int = 3600,
    expected_leases: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Renew owner leases without shortening them; optionally bind exact snapshots."""
    operator._require_operator_mutation("resource_lease")
    result = renew_resources(
        owner_id,
        resource_keys,
        ttl_seconds=ttl_seconds,
        expected_leases=expected_leases,
    )
    base._append_audit(
        {
            "timestamp_unix": _now(),
            "operation": "resource-renew",
            "owner_id": result["owner_id"],
            "resource_keys": [item["resource_key"] for item in result["leases"]],
            "bureau_contract": result.get("bureau_contract"),
            "snapshot_guarded": result["snapshot_guarded"],
        }
    )
    return result


@mcp.tool(name="grabowski_resource_release", annotations=MUTATING)
def grabowski_resource_release(
    owner_id: str,
    resource_keys: list[str],
    force: bool = False,
    expected_leases: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Release owner leases; exact snapshots prevent stale same-owner release."""
    operator._require_operator_mutation("resource_lease")
    if not isinstance(force, bool):
        raise ValueError("force must be boolean")
    result = release_resources(
        owner_id,
        resource_keys,
        force=force,
        expected_leases=expected_leases,
    )
    base._append_audit(
        {
            "timestamp_unix": _now(),
            "operation": "resource-force-release" if force else "resource-release",
            "owner_id": result["owner_id"],
            "resource_keys": [item["resource_key"] for item in result["released"]],
            "force": force,
            "snapshot_guarded": result["snapshot_guarded"],
        }
    )
    return result


@mcp.tool(name="grabowski_resource_inspect", annotations=READ_ONLY)
def grabowski_resource_inspect(resource_key: str) -> dict[str, Any]:
    """Inspect one typed resource lease without returning private metadata."""
    operator._require_operator_capability("resource_lease")
    lease = inspect_resource(resource_key, read_only=True)
    return {"resource_key": normalize_resource_key(resource_key), "lease": lease}


@mcp.tool(name="grabowski_resource_list", annotations=MUTATING)
def grabowski_resource_list(
    owner_id: str | None = None,
    include_expired: bool = False,
    limit: int = DEFAULT_RESOURCE_LIST_LIMIT,
    schema_only: bool = False,
) -> dict[str, Any]:
    """List bounded leases or inspect store-schema compatibility read-only."""
    operator._require_operator_capability("resource_lease")
    if not isinstance(schema_only, bool):
        raise ValueError("schema_only must be boolean")
    if schema_only:
        if (
            owner_id is not None
            or include_expired
            or limit != DEFAULT_RESOURCE_LIST_LIMIT
        ):
            raise ValueError(
                "schema_only cannot be combined with resource-list filters"
            )
        # Inventory may copy an active WAL to a temporary file.
        operator._require_operator_mutation("resource_lease")
        return _resource_schema_inventory()
    # Ordinary observations must not initialize or migrate authoritative state.
    # The existing coherent snapshot independently retains native WAL/SHM
    # admission when SQLite needs to update shared read marks.
    leases = list_resources(
        owner_id=owner_id,
        include_expired=include_expired,
        limit=limit,
        read_only=True,
    )
    return {"database": str(RESOURCE_DB), "count": len(leases), "leases": leases}
