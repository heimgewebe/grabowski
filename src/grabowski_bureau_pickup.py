from __future__ import annotations

from contextlib import ExitStack, contextmanager, nullcontext
import fcntl
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import select
import sqlite3
import stat
import subprocess
import tempfile
import time
from typing import Any, Literal

try:
    from typing_extensions import TypedDict
except ModuleNotFoundError:
    from typing import TypedDict

import grabowski_bureau_intake as bureau
import grabowski_bureau_leases as bureau_leases
import grabowski_nonconflict as nonconflict
import grabowski_physical_checkout as physical_checkout
import grabowski_resources as resources
import grabowski_work_admission as work_admission

try:
    import grabowski_operator_core as operator
except ModuleNotFoundError:
    import grabowski_operator as operator

mcp = operator.mcp
READ_ONLY = operator.READ_ONLY
MUTATING = operator.MUTATING

SCHEMA_VERSION = 1
STATE_ROOT = Path(
    os.environ.get(
        "GRABOWSKI_BUREAU_PICKUP_ROOT",
        str(operator.STATE_DIR / "bureau-pickup"),
    )
).expanduser()
LEGACY_COORDINATION_ROOT = bureau.BUREAU_LEGACY_STATE_ROOT
COORDINATION_ROOT = bureau.BUREAU_STATE_ROOT
RUN_ID_RE = re.compile(r"^BUR-RUN-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{10}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}$")
TERMINAL_BUREAU_TASK_STATES = frozenset(
    {"cancelled", "closed", "superseded", "verified"}
)
MACHINE_COMPLETION_BINDING_FIELDS = (
    "artifact_sha256",
    "connector_snapshot_receipt_sha256",
    "delivery_receipt_sha256",
    "deployment_receipt_sha256",
    "merge_commit",
    "receipt_sha256",
    "runtime_head",
    "runtime_release",
    "source_commit",
)
MAX_REQUEST_BYTES = 1024 * 1024
# Hash each inventory entry with its existing safe reader, while bounding total
# work above the size of the current legitimate canonical Bureau Registry.
MAX_REGISTRY_TREE_BYTES = 32 * 1024 * 1024
# Claim phases compose live GitHub observations (each bounded at 30 s),
# registry/StateStore validation and, at commit, workspace materialization.
# Keep a separate bounded phase deadline; the generic 30 s adapter deadline
# can cancel valid work before these checks finish. Readback and recovery keep
# their existing defaults and authority/lease checks are unchanged.
CLAIM_PHASE_TIMEOUT_SECONDS = 90
MAX_CLAIM_REJECTION_CODE_BYTES = 128
MAX_CLAIM_REJECTION_VALUE_BYTES = 16 * 1024
MIN_LEASE_TTL_SECONDS = 120
MAX_LEASE_TTL_SECONDS = 3600
MAX_JOURNAL_REPLAY_RUNS = 4096
MAX_MCP_ERROR_ENVELOPE_BYTES = 16 * 1024
MCP_ERROR_ENVELOPE_MARKER = "GRABOWSKI_ERROR_ENVELOPE="


ACTIVE_EXECUTION_STATES = frozenset({"assigned", "running", "verifying"})
TERMINAL_EXECUTION_STATES = frozenset({"succeeded", "failed", "cancelled", "orphaned"})
EXECUTION_HEARTBEAT_MAX_AGE_SECONDS = 900
EXTERNAL_BINDING_FIELDS = ("external_system", "external_id", "external_state")
ACTIVE_EXTERNAL_STATES = frozenset({"queued", "running", "succeeded"})
BOUND_ACTIVITY_SUCCESSFUL_EXTERNAL_STATES = frozenset({"running", "succeeded"})
ORPHAN_RECONCILE_ERROR = "orphan-reconcile:stale-or-unbound-execution"
ORPHAN_RESUME_ERROR = "stale worker without external executor"
REGISTRY_BINDING_RECOVERY_KIND = "grabowski_bureau_pickup_registry_binding_recovery"
LEASE_IDENTITY_FIELDS = (
    "resource_key",
    "owner_id",
    "acquired_at_unix",
    "updated_at_unix",
    "expires_at_unix",
    "metadata_sha256",
)
def _bureau_pickup_error_message(
    code: str, details: dict[str, Any], summary: str | None
) -> str:
    prefix = summary or code
    envelope: dict[str, Any] = {
        "schema_version": 1,
        "kind": "grabowski_bureau_pickup_error",
        "code": code,
        "details": details,
    }
    try:
        payload = json.dumps(
            envelope,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError):
        payload = json.dumps(
            {
                "schema_version": 1,
                "kind": "grabowski_bureau_pickup_error",
                "code": code,
                "details": {"serialization_failed": True},
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    encoded = payload.encode("utf-8")
    if len(encoded) > MAX_MCP_ERROR_ENVELOPE_BYTES:
        payload = json.dumps(
            {
                "schema_version": 1,
                "kind": "grabowski_bureau_pickup_error",
                "code": code,
                "details": {
                    "truncated": True,
                    "sha256": hashlib.sha256(encoded).hexdigest(),
                },
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    return f"{prefix}\n{MCP_ERROR_ENVELOPE_MARKER}{payload}"


class _RequiredBureauPickupRequest(TypedDict):
    worker_id: str
    capabilities: list[str]


class ExpectedClaim(TypedDict):
    __pydantic_config__ = {"extra": "forbid", "strict": True}

    expected_task_revision: int
    expected_task_spec_sha256: str
    expected_task_state: Literal["ready"]
    attempt: int


class BureauPickupRequest(_RequiredBureauPickupRequest, total=False):
    expected_claim: ExpectedClaim
    __pydantic_config__ = {"extra": "forbid", "strict": True}

    task_id: str | None
    resource: str | None
    kind: str
    base_dir: str | None
    approval_source: str
    approval_level: Literal["operator", "break_glass"]
    lease_ttl_seconds: int
    create_workspace: bool
    repository_scope_manifests: dict[str, dict[str, Any]] | None
    nonconflict_proofs: dict[str, dict[str, Any]] | None
    registry_root: str


class BureauPickupOrphanReconcileRequest(TypedDict):
    __pydantic_config__ = {"extra": "forbid", "strict": True}

    run_id: str
    expected_registry_binding_sha256: str
    expected_coordination_sha256: str
    expected_lease_sha256: str

class ExplicitRegistryBindingIdentity(TypedDict):
    schema_version: int
    kind: str
    registry_root: str
    binding_sha256: str


class CanonicalRegistryBindingIdentity(ExplicitRegistryBindingIdentity):
    source_commit: str
    registry_tree_sha256: str
    launcher_sha256: str
    manifest_sha256: str
    inventory_path: str
    inventory_sha256: str


RegistryBindingIdentity = (
    ExplicitRegistryBindingIdentity | CanonicalRegistryBindingIdentity
)


class RegistryBinding(TypedDict):
    identity: RegistryBindingIdentity
    managed_runtime: Any | None
    explicit: bool
    legacy: bool


class BureauPickupError(RuntimeError):
    def __init__(
        self,
        code: str,
        *,
        details: dict[str, Any] | None = None,
        summary: str | None = None,
    ) -> None:
        super().__init__(summary or code)
        self.code = code
        self.details = details or {}

    def as_dict(self) -> dict[str, Any]:
        return {"code": self.code, "details": self.details}


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _sha256(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value)).hexdigest()


def _runtime_error_details(
    exc: BaseException, **details: Any
) -> dict[str, Any]:
    return {
        "cause_code": getattr(exc, "code", None),
        "error_type": type(exc).__name__,
        **details,
    }


def _directory_identity(metadata: os.stat_result) -> tuple[int, ...]:
    """Return stable identity fields for one filesystem object.

    Directory link count, size and timestamps are mutable namespace
    metadata. They may
    change between stat and fstat when an unrelated process updates a shared
    ancestor such as /tmp, so they must not participate in path-to-fd binding.
    """
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
    )


def _file_snapshot_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        *_directory_identity(metadata),
        metadata.st_nlink,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _directory_flags() -> int:
    if not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
        raise BureauPickupError("private-directory-nofollow-unavailable")
    return os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW


def _absolute_path(path: Path) -> Path:
    return Path(os.path.abspath(os.fspath(Path(path).expanduser())))


def _open_existing_directory_chain(path: Path, *, label: str) -> int:
    """Open an existing absolute directory without following any symlink component."""
    normalized = _absolute_path(path)
    descriptor = os.open("/", _directory_flags())
    try:
        for component in normalized.parts[1:]:
            parent_descriptor = descriptor
            child_descriptor = -1
            try:
                child_descriptor = os.open(
                    component,
                    _directory_flags(),
                    dir_fd=parent_descriptor,
                )
                linked = os.stat(
                    component,
                    dir_fd=parent_descriptor,
                    follow_symlinks=False,
                )
                opened = os.fstat(child_descriptor)
                if (
                    not stat.S_ISDIR(linked.st_mode)
                    or stat.S_ISLNK(linked.st_mode)
                    or _directory_identity(linked) != _directory_identity(opened)
                ):
                    raise BureauPickupError(f"{label}-directory-unsafe")
            except FileNotFoundError:
                if child_descriptor >= 0:
                    os.close(child_descriptor)
                os.close(parent_descriptor)
                descriptor = -1
                raise BureauPickupError(f"{label}-missing") from None
            except BureauPickupError:
                if child_descriptor >= 0:
                    os.close(child_descriptor)
                os.close(parent_descriptor)
                descriptor = -1
                raise
            except OSError as exc:
                if child_descriptor >= 0:
                    os.close(child_descriptor)
                os.close(parent_descriptor)
                descriptor = -1
                raise BureauPickupError(
                    f"{label}-open-failed",
                    details={"error_type": type(exc).__name__, "component": component},
                ) from None
            os.close(parent_descriptor)
            descriptor = child_descriptor
        linked = normalized.lstat()
        opened = os.fstat(descriptor)
        if _directory_identity(linked) != _directory_identity(opened):
            raise BureauPickupError(f"{label}-directory-changed")
        return descriptor
    except BaseException:
        if descriptor >= 0:
            os.close(descriptor)
        raise


def _assert_private_directory_binding(
    descriptor: int,
    path: Path,
    *,
    label: str,
) -> None:
    try:
        linked = path.lstat()
    except FileNotFoundError:
        raise BureauPickupError(f"{label}-directory-missing") from None
    opened = os.fstat(descriptor)
    if (
        not stat.S_ISDIR(opened.st_mode)
        or stat.S_ISLNK(linked.st_mode)
        or opened.st_uid != os.getuid()
        or stat.S_IMODE(opened.st_mode) != 0o700
        or _directory_identity(opened) != _directory_identity(linked)
    ):
        raise BureauPickupError(f"{label}-directory-unsafe")


def _open_or_create_private_child(
    parent_descriptor: int,
    parent_path: Path,
    name: str,
    *,
    label: str,
    create: bool,
) -> tuple[Path, int]:
    if not name or name in {".", ".."} or "/" in name or "\\" in name:
        raise ValueError(f"{label} directory name is invalid")
    if create:
        try:
            os.mkdir(name, 0o700, dir_fd=parent_descriptor)
        except FileExistsError:
            pass
        except OSError as exc:
            raise BureauPickupError(
                f"{label}-directory-create-failed",
                details={"error_type": type(exc).__name__},
            ) from None
    try:
        descriptor = os.open(name, _directory_flags(), dir_fd=parent_descriptor)
    except FileNotFoundError:
        raise BureauPickupError(f"{label}-directory-missing") from None
    except OSError as exc:
        raise BureauPickupError(
            f"{label}-directory-open-failed",
            details={"error_type": type(exc).__name__},
        ) from None
    path = parent_path / name
    try:
        linked = os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISDIR(linked.st_mode)
            or stat.S_ISLNK(linked.st_mode)
            or opened.st_uid != os.getuid()
            or stat.S_IMODE(opened.st_mode) != 0o700
            or _directory_identity(linked) != _directory_identity(opened)
        ):
            raise BureauPickupError(f"{label}-directory-unsafe")
        _assert_private_directory_binding(descriptor, path, label=label)
        return path, descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _open_run_directory(run_id: str, *, create: bool) -> tuple[Path, int]:
    if RUN_ID_RE.fullmatch(run_id) is None:
        raise ValueError("run_id is invalid")
    root = _absolute_path(STATE_ROOT)
    parent_descriptor = _open_existing_directory_chain(
        root.parent, label="pickup-state-parent"
    )
    root_descriptor = runs_descriptor = run_descriptor = -1
    keep_run_descriptor = False
    try:
        root_path, root_descriptor = _open_or_create_private_child(
            parent_descriptor,
            root.parent,
            root.name,
            label="pickup-root",
            create=create,
        )
        runs_path, runs_descriptor = _open_or_create_private_child(
            root_descriptor,
            root_path,
            "runs",
            label="pickup-runs",
            create=create,
        )
        run_path, run_descriptor = _open_or_create_private_child(
            runs_descriptor,
            runs_path,
            run_id,
            label="pickup-run",
            create=create,
        )
        _assert_private_directory_binding(root_descriptor, root_path, label="pickup-root")
        _assert_private_directory_binding(runs_descriptor, runs_path, label="pickup-runs")
        _assert_private_directory_binding(run_descriptor, run_path, label="pickup-run")
        keep_run_descriptor = True
        return run_path, run_descriptor
    finally:
        os.close(parent_descriptor)
        if root_descriptor >= 0:
            os.close(root_descriptor)
        if runs_descriptor >= 0:
            os.close(runs_descriptor)
        if run_descriptor >= 0 and not keep_run_descriptor:
            os.close(run_descriptor)


def _private_root() -> Path:
    root = _absolute_path(STATE_ROOT)
    parent_descriptor = _open_existing_directory_chain(
        root.parent, label="pickup-state-parent"
    )
    try:
        root_path, root_descriptor = _open_or_create_private_child(
            parent_descriptor,
            root.parent,
            root.name,
            label="pickup-root",
            create=True,
        )
        try:
            _assert_private_directory_binding(root_descriptor, root_path, label="pickup-root")
        finally:
            os.close(root_descriptor)
        return root_path
    finally:
        os.close(parent_descriptor)


def _default_coordination_root() -> Path:
    return bureau._absolute_bureau_state_root(COORDINATION_ROOT)


def _legacy_coordination_root() -> Path:
    return bureau._absolute_bureau_state_root(LEGACY_COORDINATION_ROOT)


def _paths_overlap(left: Path, right: Path) -> bool:
    return left == right or left in right.parents or right in left.parents


def _validate_existing_private_directory(path: Path, *, label: str) -> None:
    descriptor = _open_existing_directory_chain(path, label=label)
    try:
        _assert_private_directory_binding(descriptor, path, label=label)
    finally:
        os.close(descriptor)


def _normalize_coordination_root(
    value: Any, *, registry_root: str, require_current_binding: bool = True
) -> str:
    raw = Path(_text(value, label="coordination_root", maximum=4096)).expanduser()
    if not raw.is_absolute():
        raise ValueError("coordination_root must be absolute")
    normalized = _absolute_path(raw)
    expected = _default_coordination_root()
    if require_current_binding and normalized != expected:
        raise BureauPickupError(
            "coordination-root-not-adapter-owned",
            details={"observed": str(normalized), "expected": str(expected)},
        )
    registry = Path(registry_root)
    if _paths_overlap(normalized, registry):
        raise BureauPickupError(
            "coordination-root-overlaps-registry",
            details={
                "coordination_root": str(normalized),
                "registry_root": str(registry),
            },
        )
    if os.path.lexists(normalized):
        _validate_existing_private_directory(
            normalized, label="pickup-coordination"
        )
    return str(normalized)


def _ensure_coordination_root(expected: str) -> str:
    normalized = Path(expected)
    if normalized != _default_coordination_root():
        raise BureauPickupError("coordination-root-binding-changed")
    parent = normalized.parent
    parent_descriptor = _open_existing_directory_chain(
        parent, label="pickup-coordination-parent"
    )
    coordination_descriptor = -1
    try:
        path, coordination_descriptor = _open_or_create_private_child(
            parent_descriptor,
            parent,
            normalized.name,
            label="pickup-coordination",
            create=True,
        )
        _assert_private_directory_binding(
            coordination_descriptor, path, label="pickup-coordination"
        )
        if path != normalized:
            raise BureauPickupError("coordination-root-binding-changed")
        return str(path)
    finally:
        if coordination_descriptor >= 0:
            os.close(coordination_descriptor)
        os.close(parent_descriptor)


def _run_directory(run_id: str) -> Path:
    path, descriptor = _open_run_directory(run_id, create=True)
    os.close(descriptor)
    return path


def _journal_target(path: Path) -> tuple[str, str]:
    normalized = _absolute_path(path)
    root = _absolute_path(STATE_ROOT)
    if (
        normalized.parent.parent.name != "runs"
        or normalized.parent.parent.parent != root
        or RUN_ID_RE.fullmatch(normalized.parent.name) is None
        or not normalized.name
        or normalized.name in {".", ".."}
        or "/" in normalized.name
        or "\\" in normalized.name
    ):
        raise BureauPickupError("pickup-artifact-path-invalid")
    return normalized.parent.name, normalized.name


def _read_private_bytes_at(
    directory_descriptor: int,
    directory_path: Path,
    name: str,
    *,
    label: str,
) -> bytes:
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        descriptor = os.open(name, flags, dir_fd=directory_descriptor)
    except FileNotFoundError:
        raise BureauPickupError(f"{label}-missing") from None
    except OSError as exc:
        raise BureauPickupError(
            f"{label}-open-failed", details={"error_type": type(exc).__name__}
        ) from None
    try:
        before = os.fstat(descriptor)
        linked = os.stat(name, dir_fd=directory_descriptor, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode):
            raise BureauPickupError(f"{label}-not-regular")
        if before.st_uid != os.getuid():
            raise BureauPickupError(f"{label}-owner-invalid")
        if stat.S_IMODE(before.st_mode) != 0o600:
            raise BureauPickupError(f"{label}-mode-invalid")
        if before.st_nlink != 1:
            raise BureauPickupError(f"{label}-hardlink-invalid")
        if _file_snapshot_identity(before) != _file_snapshot_identity(linked):
            raise BureauPickupError(f"{label}-binding-invalid")
        if before.st_size > MAX_REQUEST_BYTES:
            raise BureauPickupError(f"{label}-too-large")
        chunks: list[bytes] = []
        remaining = MAX_REQUEST_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        after = os.fstat(descriptor)
        linked_after = os.stat(name, dir_fd=directory_descriptor, follow_symlinks=False)
    finally:
        os.close(descriptor)
    if _file_snapshot_identity(before) != _file_snapshot_identity(
        after
    ) or _file_snapshot_identity(after) != _file_snapshot_identity(linked_after):
        raise BureauPickupError(f"{label}-changed-during-read")
    _assert_private_directory_binding(
        directory_descriptor, directory_path, label="pickup-run"
    )
    raw = b"".join(chunks)
    if len(raw) > MAX_REQUEST_BYTES or len(raw) != before.st_size:
        raise BureauPickupError(f"{label}-size-invalid")
    return raw


def _read_private_bytes(path: Path, *, label: str) -> bytes:
    run_id, name = _journal_target(path)
    directory_path, directory_descriptor = _open_run_directory(run_id, create=False)
    try:
        return _read_private_bytes_at(
            directory_descriptor,
            directory_path,
            name,
            label=label,
        )
    finally:
        os.close(directory_descriptor)


def _write_bound_json(path: Path, value: Any) -> str:
    raw = _canonical_json(value)
    if len(raw) > MAX_REQUEST_BYTES:
        raise ValueError("pickup artifact exceeds the bounded limit")
    run_id, name = _journal_target(path)
    directory_path, directory_descriptor = _open_run_directory(run_id, create=True)
    try:
        try:
            existing = _read_private_bytes_at(
                directory_descriptor,
                directory_path,
                name,
                label="pickup-artifact",
            )
        except BureauPickupError as exc:
            if exc.code != "pickup-artifact-missing":
                raise
        else:
            if existing != raw:
                raise BureauPickupError(
                    "pickup-artifact-conflict", details={"path": str(path)}
                )
            return hashlib.sha256(raw).hexdigest()

        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
        try:
            descriptor = os.open(name, flags, 0o600, dir_fd=directory_descriptor)
        except FileExistsError:
            winner = _read_private_bytes_at(
                directory_descriptor,
                directory_path,
                name,
                label="pickup-artifact",
            )
            if winner != raw:
                raise BureauPickupError(
                    "pickup-artifact-conflict", details={"path": str(path)}
                ) from None
            return hashlib.sha256(raw).hexdigest()
        created_inode: tuple[int, int] | None = None
        try:
            created = os.fstat(descriptor)
            created_inode = (created.st_dev, created.st_ino)
            if (
                not stat.S_ISREG(created.st_mode)
                or created.st_uid != os.getuid()
                or stat.S_IMODE(created.st_mode) != 0o600
                or created.st_nlink != 1
            ):
                raise BureauPickupError("pickup-artifact-created-unsafe")
            with os.fdopen(descriptor, "wb", closefd=True) as handle:
                descriptor = -1
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
            linked = os.stat(name, dir_fd=directory_descriptor, follow_symlinks=False)
            if (
                not stat.S_ISREG(linked.st_mode)
                or linked.st_uid != os.getuid()
                or stat.S_IMODE(linked.st_mode) != 0o600
                or linked.st_nlink != 1
                or (linked.st_dev, linked.st_ino) != created_inode
            ):
                raise BureauPickupError("pickup-artifact-publish-unsafe")
            os.fsync(directory_descriptor)
            _assert_private_directory_binding(
                directory_descriptor, directory_path, label="pickup-run"
            )
            linked_after = os.stat(
                name, dir_fd=directory_descriptor, follow_symlinks=False
            )
            if (linked_after.st_dev, linked_after.st_ino) != created_inode:
                raise BureauPickupError("pickup-artifact-publish-changed")
        except BaseException:
            if descriptor >= 0:
                os.close(descriptor)
            if created_inode is not None:
                try:
                    current = os.stat(
                        name, dir_fd=directory_descriptor, follow_symlinks=False
                    )
                    if (current.st_dev, current.st_ino) == created_inode:
                        os.unlink(name, dir_fd=directory_descriptor)
                        os.fsync(directory_descriptor)
                except OSError:
                    pass
            raise
        return hashlib.sha256(raw).hexdigest()
    finally:
        os.close(directory_descriptor)


def _read_bound_json(path: Path, *, label: str) -> dict[str, Any]:
    raw = _read_private_bytes(path, label=label)
    try:
        value = json.loads(raw)
    except json.JSONDecodeError:
        raise BureauPickupError(f"{label}-invalid") from None
    if not isinstance(value, dict):
        raise BureauPickupError(f"{label}-invalid")
    return value


def _write_claim_intent_result(path: Path, payload: dict[str, Any]) -> None:
    """Retain the first observation; reconcile only the native issuance replay projection."""
    try:
        _write_bound_json(path, payload)
        return
    except BureauPickupError as exc:
        if exc.code != "pickup-artifact-conflict" or payload.get("idempotent_replay") is not True:
            raise
        stored = _read_bound_json(path, label="claim-intent-result")
        if (
            stored.get("status") != "claim-intent"
            or payload.get("status") != "claim-intent"
            or type(stored.get("idempotent_replay")) is not bool
            or any(
                not isinstance(stored.get(key), dict)
                or not isinstance(payload.get(key), dict)
                or _canonical_json(stored[key]) != _canonical_json(payload[key])
                for key in ("intent", "mutation_contract", "claim_commit_handoff")
            )
            or not isinstance(stored.get("ready_supply"), dict)
            or not isinstance(payload.get("ready_supply"), dict)
            or not isinstance(stored.get("runtime_truth"), dict)
        ):
            raise
        intent = payload["intent"]
        replay_truth = {
            "status": "issuance-replay",
            "runtime_truth_sha256": intent.get("runtime_truth_sha256"),
        }
        digest = intent.get("runtime_truth_sha256")
        if not isinstance(digest, str) or SHA256_RE.fullmatch(digest) is None:
            raise
        if _canonical_json(payload.get("runtime_truth")) != _canonical_json(replay_truth):
            raise
        if stored["idempotent_replay"]:
            if _canonical_json(stored["runtime_truth"]) != _canonical_json(replay_truth):
                raise
        elif _sha256(stored["runtime_truth"]) != digest:
            raise
        supplied = intent.get("operator_approval", {}).get("open_pr_nonconflict")
        replay_scope = (
            supplied if isinstance(supplied, dict)
            else {"requires_evidence": False, "reservations": []}
        )
        supply = payload["ready_supply"]
        if (
            _canonical_json(supply.get("open_pr_scope")) != _canonical_json(replay_scope)
            or supply.get("open_pr_scope_resource_mode") != (
                "exact-paths" if replay_scope.get("requires_evidence") is True
                else "task-default"
            )
        ):
            raise

        def stable_projection(value: dict[str, Any]) -> bytes:
            result = {
                k: v for k, v in value.items()
                if k not in {"idempotent_replay", "runtime_truth", "ready_supply"}
            }
            result["ready_supply"] = {
                k: v for k, v in value["ready_supply"].items()
                if k not in {"open_pr_scope", "open_pr_scope_resource_mode"}
            }
            return _canonical_json(result)

        if stable_projection(stored) != stable_projection(payload):
            raise
        # The original full result remains immutable. Request, registry and
        # intent journals, acquisition and claim-commit keep their native guards.


def _text(value: Any, *, label: str, maximum: int = 512) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be text")
    normalized = value.strip()
    if not normalized or "\x00" in normalized or len(normalized.encode()) > maximum:
        raise ValueError(f"{label} is empty, too large or contains NUL")
    return normalized


def _capabilities(value: Any) -> list[str]:
    if not isinstance(value, list) or not value:
        raise ValueError("capabilities must be a non-empty list")
    result = sorted({_text(item, label="capability", maximum=128) for item in value})
    return result


def _ttl(value: Any) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("lease_ttl_seconds must be an integer")
    if not MIN_LEASE_TTL_SECONDS <= value <= MAX_LEASE_TTL_SECONDS:
        raise ValueError(
            f"lease_ttl_seconds must be between {MIN_LEASE_TTL_SECONDS} and "
            f"{MAX_LEASE_TTL_SECONDS}"
        )
    return value


def _normalize_scope_manifests(value: Any) -> dict[str, dict[str, Any]]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError("repository_scope_manifests must be an object")
    result: dict[str, dict[str, Any]] = {}
    for key, scope in value.items():
        normalized_key = resources.normalize_resource_key(key)
        if not normalized_key.startswith("repo:"):
            raise ValueError("repository scope keys must be broad repo resources")
        if not isinstance(scope, dict):
            raise ValueError("repository scope manifest must be an object")
        result[normalized_key] = scope
    return result


def _normalize_nonconflict_proofs(value: Any) -> dict[str, dict[str, Any]]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError("nonconflict_proofs must be an object")
    result: dict[str, dict[str, Any]] = {}
    for key, proof in value.items():
        normalized_key = (
            "other" if key == "other" else resources.normalize_resource_key(key)
        )
        if not isinstance(proof, dict):
            raise ValueError("nonconflict proof must be an object")
        result[normalized_key] = proof
    return result


def _normalize_registry_root(value: Any) -> str:
    raw = Path(_text(value, label="registry_root", maximum=4096)).expanduser()
    if not raw.is_absolute():
        raise ValueError("registry_root must be absolute")
    try:
        resolved = raw.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError("registry_root must resolve to an existing directory") from exc
    if not resolved.is_dir():
        raise ValueError("registry_root must resolve to an existing directory")
    return str(resolved)


def _canonical_registry_binding() -> RegistryBinding:
    try:
        managed = bureau._managed_runtime_binding()
        bureau._assert_managed_runtime_unchanged(managed)
    except (OSError, RuntimeError) as exc:
        raise BureauPickupError(
            "canonical-registry-binding-unavailable",
            details=_runtime_error_details(exc),
        ) from None
    identity = {
        "schema_version": SCHEMA_VERSION,
        "kind": "canonical-registry-binding",
        "registry_root": str(managed.registry_root),
        "source_commit": managed.source_commit,
        "registry_tree_sha256": managed.registry_tree_sha256,
        "launcher_sha256": managed.launcher.sha256,
        "manifest_sha256": managed.manifest.sha256,
        "inventory_path": str(managed.inventory.path),
        "inventory_sha256": managed.inventory.sha256,
    }
    identity["binding_sha256"] = _sha256(identity)
    _validate_registry_binding_identity(identity)
    return {
        "identity": identity,
        "managed_runtime": managed,
        "explicit": False,
        "legacy": False,
    }


def _explicit_registry_binding(registry_root: str) -> RegistryBinding:
    identity = {
        "schema_version": SCHEMA_VERSION,
        "kind": "explicit-registry-root",
        "registry_root": registry_root,
    }
    identity["binding_sha256"] = _sha256(identity)
    return {
        "identity": identity,
        "managed_runtime": None,
        "explicit": True,
        "legacy": False,
    }


def _observed_registry_tree_sha256(
    registry_root: Path, paths: list[str]
) -> str:
    digest = hashlib.sha256()
    total_bytes = 0
    for item in paths:
        relative = Path(item)
        try:
            snapshot = bureau._read_regular_file_snapshot(
                registry_root / relative,
                label="canonical-registry-tree-entry",
            )
        except (OSError, RuntimeError) as exc:
            raise BureauPickupError(
                "canonical-registry-tree-read-failed",
                details=_runtime_error_details(exc, path=item),
            ) from None
        total_bytes += len(snapshot.raw)
        if total_bytes > MAX_REGISTRY_TREE_BYTES:
            raise BureauPickupError(
                "canonical-registry-tree-too-large",
                details={
                    "limit_bytes": MAX_REGISTRY_TREE_BYTES,
                    "observed_bytes": total_bytes,
                    "path": item,
                },
            )
        encoded = relative.as_posix().encode("utf-8")
        digest.update(len(encoded).to_bytes(4, "big"))
        digest.update(encoded)
        digest.update(len(snapshot.raw).to_bytes(8, "big"))
        digest.update(snapshot.raw)
    return digest.hexdigest()


def _validate_registry_binding_identity(identity: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(identity, dict):
        raise BureauPickupError("registry-binding-invalid")
    if identity.get("schema_version") != SCHEMA_VERSION:
        raise BureauPickupError("registry-binding-schema-version-invalid")
    claimed = identity.get("binding_sha256")
    if not isinstance(claimed, str) or SHA256_RE.fullmatch(claimed) is None:
        raise BureauPickupError("registry-binding-digest-invalid")
    payload = dict(identity)
    payload.pop("binding_sha256", None)
    if _sha256(payload) != claimed:
        raise BureauPickupError("registry-binding-digest-mismatch")
    registry_root = _normalize_registry_root(identity.get("registry_root"))
    if registry_root != identity.get("registry_root"):
        raise BureauPickupError("registry-binding-root-drift")
    kind = identity.get("kind")
    if kind == "explicit-registry-root":
        expected = {
            "schema_version",
            "kind",
            "registry_root",
            "binding_sha256",
        }
        if set(identity) != expected:
            raise BureauPickupError("explicit-registry-binding-shape-invalid")
        return identity
    if kind != "canonical-registry-binding":
        raise BureauPickupError("registry-binding-kind-invalid")
    expected = {
        "schema_version",
        "kind",
        "registry_root",
        "source_commit",
        "registry_tree_sha256",
        "launcher_sha256",
        "manifest_sha256",
        "inventory_path",
        "inventory_sha256",
        "binding_sha256",
    }
    if set(identity) != expected:
        raise BureauPickupError("canonical-registry-binding-shape-invalid")
    source_commit = identity.get("source_commit")
    if (
        not isinstance(source_commit, str)
        or re.fullmatch(r"[0-9a-f]{40}", source_commit) is None
    ):
        raise BureauPickupError("canonical-registry-source-commit-invalid")
    # Launcher and manifest digests preserve deployment provenance only.
    # Journal replay must survive a later deployment rotation; the inventory
    # and Registry tree below remain the operative content-bound authority.
    for field in (
        "registry_tree_sha256",
        "launcher_sha256",
        "manifest_sha256",
        "inventory_sha256",
    ):
        value = identity.get(field)
        if not isinstance(value, str) or SHA256_RE.fullmatch(value) is None:
            raise BureauPickupError(f"canonical-registry-{field}-invalid")
    inventory_path = Path(
        _text(identity.get("inventory_path"), label="inventory_path", maximum=4096)
    )
    expected_inventory_path = Path(registry_root) / ".bureau-runtime-snapshot.json"
    if inventory_path != expected_inventory_path:
        raise BureauPickupError("canonical-registry-inventory-path-invalid")
    try:
        inventory = bureau._read_regular_file_snapshot(
            inventory_path, label="canonical-registry-inventory"
        )
    except (OSError, RuntimeError) as exc:
        raise BureauPickupError(
            "canonical-registry-inventory-unavailable",
            details=_runtime_error_details(exc),
        ) from None
    if inventory.sha256 != identity["inventory_sha256"]:
        raise BureauPickupError("canonical-registry-inventory-drift")
    try:
        inventory_payload = json.loads(inventory.raw)
    except json.JSONDecodeError:
        raise BureauPickupError("canonical-registry-inventory-invalid") from None
    if not isinstance(inventory_payload, dict):
        raise BureauPickupError("canonical-registry-inventory-invalid")
    paths = inventory_payload.get("paths")
    if (
        inventory_payload.get("schema_version") != SCHEMA_VERSION
        or inventory_payload.get("kind") != "bureau_registry_snapshot"
        or not isinstance(paths, list)
        or not paths
        or any(
            not isinstance(item, str)
            or not item
            or Path(item).is_absolute()
            or ".." in Path(item).parts
            for item in paths
        )
        or len(paths) != len(set(paths))
    ):
        raise BureauPickupError("canonical-registry-inventory-invalid")
    if inventory_payload.get("source_commit") != source_commit:
        raise BureauPickupError("canonical-registry-source-commit-drift")
    if inventory_payload.get("tree_sha256") != identity["registry_tree_sha256"]:
        raise BureauPickupError("canonical-registry-tree-drift")
    observed_tree_sha256 = _observed_registry_tree_sha256(
        Path(registry_root), paths
    )
    if observed_tree_sha256 != identity["registry_tree_sha256"]:
        raise BureauPickupError(
            "canonical-registry-tree-drift",
            details={
                "expected_tree_sha256": identity["registry_tree_sha256"],
                "observed_tree_sha256": observed_tree_sha256,
            },
        )
    return identity


def _registry_binding_from_identity(
    identity: dict[str, Any],
) -> RegistryBinding:
    validated = _validate_registry_binding_identity(identity)
    return {
        "identity": validated,
        "managed_runtime": None,
        "explicit": validated["kind"] == "explicit-registry-root",
        "legacy": False,
    }


def _normalize_registry_binding_marker(value: Any) -> str | None:
    if value is None:
        return None
    marker = _text(value, label="registry_binding_sha256", maximum=64)
    if SHA256_RE.fullmatch(marker) is None:
        raise BureauPickupError("registry-binding-marker-invalid")
    return marker


def _read_journal_registry_binding(
    run_dir: Path,
    registry_root: str,
    *,
    expected_sha256: str | None,
) -> dict[str, Any]:
    try:
        identity = _read_bound_json(
            run_dir / "registry-binding.json", label="registry-binding"
        )
    except BureauPickupError as exc:
        if exc.code != "registry-binding-missing":
            raise
        if expected_sha256 is not None:
            raise
        binding = _explicit_registry_binding(registry_root)
        binding["legacy"] = True
        return binding
    binding = _registry_binding_from_identity(identity)
    if binding["identity"]["registry_root"] != registry_root:
        raise BureauPickupError("journal-registry-root-mismatch")
    if (
        expected_sha256 is not None
        and binding["identity"]["binding_sha256"] != expected_sha256
    ):
        raise BureauPickupError("journal-registry-binding-marker-mismatch")
    return binding


def _assert_registry_binding(binding: RegistryBinding) -> None:
    managed = binding.get("managed_runtime")
    if managed is None:
        _validate_registry_binding_identity(binding["identity"])
        return
    try:
        bureau._assert_managed_runtime_unchanged(managed)
    except (OSError, RuntimeError) as exc:
        raise BureauPickupError(
            "canonical-registry-binding-drift",
            details=_runtime_error_details(exc),
        ) from None
    _validate_registry_binding_identity(binding["identity"])


def _prepare_request(
    request: dict[str, Any],
) -> tuple[dict[str, Any], RegistryBinding]:
    if not isinstance(request, dict):
        raise ValueError("request must be an object")
    prepared = dict(request)
    if "registry_root" in request:
        registry_root = _normalize_registry_root(request["registry_root"])
        binding = _explicit_registry_binding(registry_root)
    else:
        binding = _canonical_registry_binding()
        registry_root = binding["identity"]["registry_root"]
    prepared["registry_root"] = registry_root
    return _normalize_request(prepared), binding


def _bound_bureau_call(binding: RegistryBinding, callback):
    _assert_registry_binding(binding)
    result = callback()
    _assert_registry_binding(binding)
    return result


def _task_document_path(request: dict[str, Any]) -> Path | None:
    task_id = request["task_id"]
    if task_id is None or TASK_ID_RE.fullmatch(task_id) is None:
        return None
    root = Path(request["registry_root"])
    path = root / "registry" / "tasks" / f"{task_id}.json"
    expected_parent = root / "registry" / "tasks"
    if path.parent != expected_parent:
        return None
    return path


def _machine_completion_closeout_latch(
    request: dict[str, Any],
) -> dict[str, Any] | None:
    """Return content-bound closeout evidence without asserting Bureau terminality."""
    path = _task_document_path(request)
    if path is None or not os.path.lexists(path):
        return None
    try:
        snapshot = bureau._read_regular_file_snapshot(
            path,
            label="bureau-machine-completion-task",
            max_bytes=MAX_REQUEST_BYTES,
        )
    except (OSError, RuntimeError) as exc:
        raise BureauPickupError(
            "bureau-machine-completion-task-unreadable",
            details=_runtime_error_details(exc, task_id=request["task_id"]),
        ) from None
    try:
        task = json.loads(snapshot.raw)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise BureauPickupError(
            "bureau-machine-completion-task-invalid",
            details={"task_id": request["task_id"]},
        ) from None
    if not isinstance(task, dict) or task.get("id") != request["task_id"]:
        raise BureauPickupError(
            "bureau-machine-completion-task-binding-invalid",
            details={"task_id": request["task_id"]},
        )
    task_state = task.get("state")
    if not isinstance(task_state, str) or not task_state:
        raise BureauPickupError(
            "bureau-machine-completion-task-state-invalid",
            details={"task_id": request["task_id"]},
        )
    if task_state in TERMINAL_BUREAU_TASK_STATES:
        return None

    metadata = task.get("metadata")
    partial = metadata.get("partial_completion") if isinstance(metadata, dict) else None
    completion = partial.get("completion") if isinstance(partial, dict) else None
    verification = metadata.get("verification") if isinstance(metadata, dict) else None
    if not isinstance(completion, dict) or not isinstance(verification, dict):
        return None
    if completion.get("state") != "verified":
        return None
    verified_at = completion.get("verified_at")
    if (
        not isinstance(verified_at, str)
        or not verified_at
        or metadata.get("verified_at") != verified_at
    ):
        return None
    acceptance = task.get("acceptance")
    if not isinstance(acceptance, list) or not acceptance:
        return None
    acceptance_ids: list[str] = []
    normalized_acceptance_ids: list[str] = []
    for item in acceptance:
        identifier = item.get("id") if isinstance(item, dict) else None
        if (
            not isinstance(identifier, str)
            or not identifier
            or identifier in acceptance_ids
        ):
            return None
        normalized_identifier = re.sub(
            r"[^a-z0-9]+", "_", identifier.lower()
        ).strip("_")
        if (
            not normalized_identifier
            or normalized_identifier in normalized_acceptance_ids
        ):
            return None
        acceptance_ids.append(identifier)
        normalized_acceptance_ids.append(normalized_identifier)
    acceptance_results = completion.get("acceptance_results")
    if (
        not isinstance(acceptance_results, dict)
        or len(acceptance_results) != len(acceptance_ids)
        or any(not isinstance(key, str) or not key for key in acceptance_results)
        or any(value is not True for value in acceptance_results.values())
    ):
        return None
    matched_result_keys: set[str] = set()
    for identifier in normalized_acceptance_ids:
        matches = [
            key
            for key in acceptance_results
            if key == identifier or key.startswith(f"{identifier}_")
        ]
        if len(matches) != 1 or matches[0] in matched_result_keys:
            return None
        matched_result_keys.add(matches[0])
    authority = verification.get("authority")
    task_sha256 = verification.get("task_sha256")
    plan_sha256 = verification.get("plan_sha256")
    if (
        not isinstance(authority, str)
        or not authority
        or not isinstance(task_sha256, str)
        or SHA256_RE.fullmatch(task_sha256) is None
        or not isinstance(plan_sha256, str)
        or SHA256_RE.fullmatch(plan_sha256) is None
    ):
        return None

    bound_evidence: dict[str, Any] = {}
    for field in MACHINE_COMPLETION_BINDING_FIELDS:
        if field not in completion or field not in verification:
            continue
        if completion[field] != verification[field]:
            return None
        value = completion[field]
        if isinstance(value, str) and value:
            bound_evidence[field] = value
    if not bound_evidence:
        return None
    strong_identity_fields = {"merge_commit", "runtime_head", "source_commit"}
    if not any(
        field.endswith("sha256") or field in strong_identity_fields
        for field in bound_evidence
    ):
        return None
    for field, value in bound_evidence.items():
        if field.endswith("sha256") and SHA256_RE.fullmatch(value) is None:
            return None
        if (
            field in {"merge_commit", "runtime_head", "source_commit"}
            and re.fullmatch(r"[0-9a-f]{40}", value) is None
        ):
            return None

    material = {
        "schema_version": SCHEMA_VERSION,
        "kind": "bureau-machine-completion-closeout-latch",
        "task_id": request["task_id"],
        "observed_task_state": task_state,
        "task_document_sha256": snapshot.sha256,
        "completion_sha256": _sha256(completion),
        "verification_sha256": _sha256(verification),
        "verified_at": verified_at,
        "verification_authority": authority,
        "verification_task_sha256": task_sha256,
        "verification_plan_sha256": plan_sha256,
        "acceptance_result_count": len(acceptance_results),
        "acceptance_results_sha256": _sha256(acceptance_results),
        "bound_evidence": bound_evidence,
        "suppressed_effects": [
            "bureau_claim",
            "grabowski_resource_acquisition",
            "workspace_creation",
            "repeat_code_probe",
            "repeat_runtime_deployment",
            "repeat_connector_probe",
        ],
        "recommended_next_action": "terminalize-or-archive-through-bureau-lifecycle",
        "invalidates_when": [
            "task_document_sha256 changes",
            "completion.state is no longer verified",
            "completion and verification bindings diverge",
        ],
        "does_not_establish": [
            "a terminal Bureau task state",
            "permission to mutate the Bureau Registry",
            "completion independent of the bound task evidence",
        ],
    }
    return {**material, "latch_sha256": _sha256(material)}


def _expected_claim(request: dict[str, Any], task_id: str | None) -> dict[str, Any]:
    # Preserve pre-existing journal digests when the field is omitted.
    if "expected_claim" not in request:
        return {}
    claim = request["expected_claim"]
    if (
        not task_id or TASK_ID_RE.fullmatch(task_id) is None
        or not isinstance(claim, dict)
        or set(claim) != set(ExpectedClaim.__annotations__)
        or claim["expected_task_state"] != "ready"
        or not isinstance(claim["expected_task_spec_sha256"], str)
        or SHA256_RE.fullmatch(claim["expected_task_spec_sha256"]) is None
        or any(type(claim[k]) is not int or not 1 <= claim[k] < 2**63
               for k in ("attempt", "expected_task_revision"))
    ):
        raise ValueError("invalid expected_claim or missing exact task_id")
    return {"expected_claim": dict(claim)}


_CLAIM_EPOCH_LIMIT = 8


def _claim_key(request: dict[str, Any], renewal: int = 0) -> str:
    # One Bureau mutation per task/attempt, independent of host, route or planner.
    digest = _sha256([request["task_id"], request["expected_claim"]])
    return f"claim-intent:{digest}:{renewal}"


def _bureau_request_digest(request: dict[str, Any]) -> str:
    base = request["base_dir"]
    return _sha256({
        "schema_version": 1, "operation": "claim-intent",
        "worker_id": request["worker_id"], "kind": request["kind"],
        "capabilities": sorted(set(request["capabilities"])),
        "task_id": request["task_id"], "resource": request["resource"],
        "base_dir": str(Path(base).resolve()) if base else None,
        "approved": request["approval_level"] == "operator",
        "break_glass": request["approval_level"] == "break_glass",
        "approval_source": request["approval_source"],
    })


def _claim_readback_key(request: dict[str, Any]) -> str:
    # Only Bureau can establish that an expired issuance is still uncommitted.
    # Do not renew on an ambiguous reply, a live run or a different request.
    for renewal in range(_CLAIM_EPOCH_LIMIT):
        key = _claim_key(request, renewal)
        args = _bureau_arguments(
            "claim-intent-readback", registry_root=request["registry_root"],
            coordination_root=request["coordination_root"],
        )
        result = bureau._invoke_bureau(
            [*args, "--idempotency-key", key],
            timeout_seconds=CLAIM_PHASE_TIMEOUT_SECONDS,
        )
        details = {"task_id": request["task_id"], "idempotency_key": key}
        if (result.get("schema_version") != 1 or result.get("idempotency_key") != key
                or result.get("safe_to_retry_same_key") is not True):
            raise BureauPickupError("expected-claim-readback-required", details=details)
        if result.get("status") == "not-issued":
            return key
        if result.get("status") != "issued-uncommitted":
            run = result.get("run")
            if isinstance(run, dict):
                details["run_id"] = run.get("run_id")
            raise BureauPickupError("expected-claim-readback-required", details=details)
        intent, _ = _intent_identity(
            {"status": "existing-assignment", "envelope": {"claim_intent": result.get("intent")}},
            request,
        )
        _verify_expected_claim(result, intent, request, key)
        if result.get("expired") is False:
            return key
        if (result.get("expired") is not True
                or result.get("next_action") != "issue-new-intent-with-new-explicit-idempotency-key"):
            raise BureauPickupError("expected-claim-readback-required", details=details)
    raise BureauPickupError("expected-claim-renewal-limit", details=details)


def _verify_expected_claim(
    payload: dict[str, Any], intent: dict[str, Any], request: dict[str, Any],
    key: str | None = None,
) -> None:
    expected = request.get("expected_claim")
    if expected is None:
        return
    details = {"run_id": intent["run_id"], "task_id": intent["task_id"]}
    if payload.get("status") != ("issued-uncommitted" if key else "claim-intent"):
        raise BureauPickupError("expected-claim-readback-required", details=details)
    contract = payload.get("mutation_contract")
    handoff = payload.get("claim_commit_handoff")
    if key is None and isinstance(contract, dict):
        key = contract.get("idempotency_key")
    keys = intent["required_resource_keys"]
    metadata = {
        "task_id": intent["task_id"], "run_id": intent["run_id"],
        "claim_intent_sha256": intent["intent_sha256"],
    } if keys else None
    if (
        not isinstance(key, str)
        or key not in [_claim_key(request, n) for n in range(_CLAIM_EPOCH_LIMIT)]
        or not isinstance(handoff, dict)
        or _canonical_json(contract) != _canonical_json({
            "schema_version": 1, "idempotency_key": key,
            "request_sha256": _bureau_request_digest(request), **expected,
        })
        or _canonical_json(handoff.get("mutation_contract")) != _canonical_json(contract)
        or handoff.get("schema_version") != 1
        or handoff.get("claim_intent_readback") != {
            "operation": "claim-intent-readback", "idempotency_key": key,
        }
        or handoff.get("lease_binding_required") is not bool(keys)
        or handoff.get("required_lease_metadata") != metadata
        or handoff.get("commit_operation") != "claim-commit"
        or handoff.get("claim_intent_sha256") != intent["intent_sha256"]
        or any(handoff.get(k) != intent[k] for k in (
            "run_id", "task_id", "lease_owner_id", "required_resource_keys"
        ))
    ):
        raise BureauPickupError("expected-claim-mismatch", details=details)


def _normalize_request(
    request: dict[str, Any], *, allow_internal_bindings: bool = False
) -> dict[str, Any]:
    if not isinstance(request, dict):
        raise ValueError("request must be an object")
    allowed = {
        "worker_id",
        "expected_claim",
        "capabilities",
        "task_id",
        "resource",
        "kind",
        "base_dir",
        "approval_source",
        "approval_level",
        "lease_ttl_seconds",
        "create_workspace",
        "repository_scope_manifests",
        "nonconflict_proofs",
        "registry_root",
    }
    if allow_internal_bindings:
        allowed.add("coordination_root")
    extra = sorted(set(request) - allowed)
    if extra:
        raise ValueError(f"unsupported request fields: {extra}")
    worker_id = _text(request.get("worker_id"), label="worker_id", maximum=200)
    raw_task_id = request.get("task_id")
    task_id = (
        None
        if raw_task_id is None
        else _text(raw_task_id, label="task_id", maximum=200)
    )
    kind = _text(
        request.get("kind", "interactive-agent"), label="kind", maximum=128
    )
    approval_source = _text(
        request.get("approval_source", "grabowski_bureau_pickup_execute"),
        label="approval_source",
        maximum=512,
    )
    approval_level = _text(
        request.get("approval_level", "operator"),
        label="approval_level",
        maximum=32,
    )
    if approval_level not in {"operator", "break_glass"}:
        raise ValueError("approval_level must be operator or break_glass")
    registry_root = _normalize_registry_root(
        request.get("registry_root", str(bureau.BUREAU_ROOT))
    )
    coordination_root = _normalize_coordination_root(
        request.get("coordination_root", str(_default_coordination_root())),
        registry_root=registry_root,
    )
    resource = request.get("resource")
    if resource is not None:
        resource = _text(resource, label="resource", maximum=512)
    base_dir = request.get("base_dir")
    if base_dir is not None:
        base_dir = str(Path(_text(base_dir, label="base_dir", maximum=4096)).expanduser())
        if not Path(base_dir).is_absolute():
            raise ValueError("base_dir must be absolute")
    create_workspace = request.get("create_workspace", True)
    if not isinstance(create_workspace, bool):
        raise ValueError("create_workspace must be boolean")
    return {
        **_expected_claim(request, task_id),
        "worker_id": worker_id,
        "capabilities": _capabilities(request.get("capabilities")),
        "task_id": task_id,
        "resource": resource,
        "kind": kind,
        "base_dir": base_dir,
        "approval_source": approval_source,
        "approval_level": approval_level,
        "registry_root": registry_root,
        "coordination_root": coordination_root,
        "lease_ttl_seconds": _ttl(request.get("lease_ttl_seconds", 900)),
        "create_workspace": create_workspace,
        "repository_scope_manifests": _normalize_scope_manifests(
            request.get("repository_scope_manifests")
        ),
        "nonconflict_proofs": _normalize_nonconflict_proofs(
            request.get("nonconflict_proofs")
        ),
    }


def _bureau_arguments(
    command: str, *, registry_root: str, coordination_root: str | None
) -> list[str]:
    arguments = ["--root", registry_root]
    if coordination_root is not None:
        arguments.extend(["--state-root", coordination_root])
    arguments.extend(["--json", "--json-envelope", command])
    return arguments


def _claim_intent(request: dict[str, Any]) -> dict[str, Any]:
    arguments = _bureau_arguments(
        "claim-intent",
        registry_root=request["registry_root"],
        coordination_root=request["coordination_root"],
    )
    arguments.extend(["--worker", request["worker_id"]])
    arguments.extend(["--kind", request["kind"]])
    if request["task_id"] is not None:
        arguments.extend(["--task-id", request["task_id"]])
    for capability in request["capabilities"]:
        arguments.extend(["--capability", capability])
    if request["resource"]:
        arguments.extend(["--resource", request["resource"]])
    if request["base_dir"]:
        arguments.extend(["--base-dir", request["base_dir"]])
    arguments.append(
        "--break-glass" if request["approval_level"] == "break_glass" else "--approve"
    )
    arguments.extend(["--approval-source", request["approval_source"]])
    if "expected_claim" in request:
        key = _claim_readback_key(request)
        payload = bureau._invoke_bureau(
            [*arguments, "--idempotency-key", key],
            timeout_seconds=CLAIM_PHASE_TIMEOUT_SECONDS, include_runtime_identity=True,
            mutation=True, required_readback=[f"claim-intent-readback:{key}"],
        )
        if payload.get("status") == "claim-intent":
            contract = payload.get("mutation_contract")
            if not isinstance(contract, dict) or contract.get("idempotency_key") != key:
                raise BureauPickupError("expected-claim-mismatch", details={"idempotency_key": key})
        return payload
    return bureau._invoke_bureau(
        arguments,
        timeout_seconds=CLAIM_PHASE_TIMEOUT_SECONDS,
        include_runtime_identity=True,
    )


def _claim_intent_or_closeout(
    request: dict[str, Any],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    closeout_latch = _machine_completion_closeout_latch(request)
    if closeout_latch is not None:
        return None, closeout_latch
    ensured_coordination_root = _ensure_coordination_root(request["coordination_root"])
    if ensured_coordination_root != request["coordination_root"]:
        raise BureauPickupError("coordination-root-binding-changed")
    return _claim_intent(request), None


def _bounded_claim_rejection_value(value: Any) -> Any:
    raw = _canonical_json(value)
    if len(raw) <= MAX_CLAIM_REJECTION_VALUE_BYTES:
        return value
    return {
        "raw_omitted": True,
        "original_type": type(value).__name__,
        "size_bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def _claim_intent_rejection(payload: dict[str, Any]) -> BureauPickupError:
    status = payload.get("status")
    source_code = payload.get("code")
    token = source_code if isinstance(source_code, str) else status
    if (
        not isinstance(token, str)
        or re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", token) is None
    ):
        error_code = "claim-intent-not-ready"
    else:
        candidate = (
            token if token.startswith("claim-intent-") else f"claim-intent-{token}"
        )
        error_code = (
            candidate
            if len(candidate) <= MAX_CLAIM_REJECTION_CODE_BYTES
            else "claim-intent-not-ready"
        )

    details: dict[str, Any] = {
        "status": _bounded_claim_rejection_value(status),
        "source_code": _bounded_claim_rejection_value(source_code),
    }
    if payload.get("kind") == "grabowski_bureau_intake_adapter_failure":
        details["adapter_failure"] = _bounded_claim_rejection_value(
            {
                key: payload[key]
                for key in (
                    "schema_version",
                    "effect_started",
                    "retryable",
                    "ambiguity",
                    "required_readback",
                    "details",
                )
                if key in payload
            }
        )
    if payload.get("kind") == "bureau_approval_required":
        approval = payload.get("approval")
        if isinstance(approval, dict):
            details["approval"] = _bounded_claim_rejection_value(approval)
    detail = payload.get("detail")
    if isinstance(detail, str):
        try:
            detail = json.loads(detail)
        except json.JSONDecodeError:
            pass
    if detail is not None:
        details["detail"] = _bounded_claim_rejection_value(detail)

    runtime_identity = payload.get("runtime_identity")
    if isinstance(runtime_identity, dict):
        summary: dict[str, Any] = {}
        compatibility = runtime_identity.get("compatibility")
        if isinstance(compatibility, dict):
            summary["compatibility"] = compatibility
        registry = runtime_identity.get("registry")
        if isinstance(registry, dict):
            summary["registry"] = {
                key: registry.get(key)
                for key in (
                    "root",
                    "head",
                    "origin_main",
                    "head_equals_origin_main",
                    "dirty",
                )
                if key in registry
            }
        manifest = runtime_identity.get("manifest")
        if isinstance(manifest, dict):
            canonical_registry = manifest.get("canonical_registry")
            summary["manifest"] = {
                "source_commit": manifest.get("source_commit"),
                "canonical_registry_source_commit": (
                    canonical_registry.get("source_commit")
                    if isinstance(canonical_registry, dict)
                    else None
                ),
            }
        if summary:
            details["runtime_identity"] = _bounded_claim_rejection_value(summary)
    return BureauPickupError(error_code, details=details)


def _validate_claim_intent_resource_keys(value: Any) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(key, str) for key in value):
        raise BureauPickupError(
            "claim-intent-resource-set-invalid",
            details={
                "effect_started": False,
                "required_readback": ["claim-intent"],
                "resource_lease_contract_version": (
                    resources.RESOURCE_LEASE_CONTRACT_CURRENT_VERSION
                ),
            },
        )
    if value != sorted(set(value)):
        raise BureauPickupError(
            "claim-intent-resource-set-invalid",
            details={
                "effect_started": False,
                "required_readback": ["claim-intent"],
                "resource_lease_contract_version": (
                    resources.RESOURCE_LEASE_CONTRACT_CURRENT_VERSION
                ),
            },
        )
    for index, key in enumerate(value):
        key_sha256 = hashlib.sha256(key.encode("utf-8")).hexdigest()
        try:
            normalized = resources.normalize_resource_key(key)
        except ValueError as exc:
            raise BureauPickupError(
                "claim-intent-resource-key-invalid",
                details={
                    "effect_started": False,
                    "required_readback": ["claim-intent"],
                    "resource_key_index": index,
                    "resource_key_sha256": key_sha256,
                    "error_type": type(exc).__name__,
                    "resource_lease_contract_version": (
                        resources.RESOURCE_LEASE_CONTRACT_CURRENT_VERSION
                    ),
                },
            ) from None
        if normalized != key:
            raise BureauPickupError(
                "claim-intent-resource-key-noncanonical",
                details={
                    "effect_started": False,
                    "required_readback": ["claim-intent"],
                    "resource_key_index": index,
                    "resource_key_sha256": key_sha256,
                    "normalized_resource_key_sha256": hashlib.sha256(
                        normalized.encode("utf-8")
                    ).hexdigest(),
                    "resource_lease_contract_version": (
                        resources.RESOURCE_LEASE_CONTRACT_CURRENT_VERSION
                    ),
                },
            )
    return value


def _intent_identity(
    payload: dict[str, Any], request: dict[str, Any]
) -> tuple[dict[str, Any], bool]:
    status = payload.get("status")
    existing = status in {"existing-assignment", "existing-terminal"}
    if status == "claim-intent":
        intent = payload.get("intent")
    elif existing:
        envelope = payload.get("envelope")
        intent = envelope.get("claim_intent") if isinstance(envelope, dict) else None
    else:
        raise _claim_intent_rejection(payload)
    if not isinstance(intent, dict):
        raise BureauPickupError("claim-intent-missing")
    if RUN_ID_RE.fullmatch(str(intent.get("run_id", ""))) is None:
        raise BureauPickupError("claim-intent-run-id-invalid")
    selected_task_id = intent.get("task_id")
    if (
        not isinstance(selected_task_id, str)
        or TASK_ID_RE.fullmatch(selected_task_id) is None
    ):
        raise BureauPickupError("claim-intent-task-id-invalid")
    if request["task_id"] is not None and selected_task_id != request["task_id"]:
        raise BureauPickupError("claim-intent-task-mismatch")
    if intent.get("worker_id") != request["worker_id"]:
        raise BureauPickupError("claim-intent-worker-mismatch")
    digest = intent.get("intent_sha256")
    if not isinstance(digest, str) or SHA256_RE.fullmatch(digest) is None:
        raise BureauPickupError("claim-intent-digest-invalid")
    _validate_claim_intent_resource_keys(intent.get("required_resource_keys"))
    if intent.get("lease_owner_id") != f"bureau-run:{intent['run_id']}":
        raise BureauPickupError("claim-intent-owner-invalid")
    expires_at = intent.get("expires_at_unix")
    if not isinstance(expires_at, int):
        raise BureauPickupError("claim-intent-expiry-invalid")
    if not existing and expires_at <= int(time.time()):
        raise BureauPickupError("claim-intent-expired")
    return intent, existing


def _validate_intent_result(
    payload: dict[str, Any], request: dict[str, Any]
) -> tuple[dict[str, Any], bool]:
    intent, existing = _intent_identity(payload, request)
    _verify_expected_claim(payload, intent, request)
    return intent, existing


def _lease_metadata(intent: dict[str, Any], *, group: str) -> dict[str, Any]:
    return {
        "task_id": intent["task_id"],
        "run_id": intent["run_id"],
        "claim_intent_sha256": intent["intent_sha256"],
        "pickup_schema_version": SCHEMA_VERSION,
        "pickup_group": group,
        "resource_lease_contract_version": (
            resources.RESOURCE_LEASE_CONTRACT_CURRENT_VERSION
        ),
    }


def _intent_repository_scope_manifest(
    intent: dict[str, Any], resource_key: str
) -> dict[str, Any]:
    repository = resource_key.removeprefix("repo:")
    workspace = intent.get("workspace")
    if not isinstance(workspace, dict):
        raise BureauPickupError(
            "repository-scope-required",
            details={
                "resource_key": resource_key,
                "reason": "claim-intent-workspace-missing",
            },
        )
    if workspace.get("repository") != repository:
        raise BureauPickupError(
            "claim-intent-workspace-repository-mismatch",
            details={"resource_key": resource_key},
        )
    return {
        "schema_version": 1,
        "repository": repository,
        "task_id": intent["task_id"],
        "base_head": workspace.get("source_head_at_intent"),
        "head": workspace.get("source_head_at_intent"),
        "branch": workspace.get("workspace_branch"),
        "worktree": workspace.get("workspace_path"),
        "effects": ["write"],
        "paths": [repository],
        "components": [],
        "runtime_resources": [],
        "processes": [],
        "deployments": [],
        "migrations": [],
        "generated_artifacts": [],
        "shared_gates": [],
    }


def _read_repository_scope_identity(repository: str) -> tuple[str, str]:
    """Read an attached checkout, without trusting a parent repo or Git overrides."""
    path = Path(repository)
    if os.path.realpath(repository) != repository:
        raise BureauPickupError("read-repository-scope-identity-invalid")
    lines = bureau._git_identity_lines(path, "rev-parse", "--show-toplevel", "HEAD")
    ref = bureau._git_identity_lines(path, "symbolic-ref", "--quiet", "HEAD")
    if (
        lines is None or len(lines) != 2 or lines[0] != repository
        or re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", lines[1]) is None
        or ref is None or len(ref) != 1 or not ref[0].startswith("refs/heads/")
        or bureau._git_identity_lines(path, "rev-parse", ref[0]) != [lines[1]]
    ):
        raise BureauPickupError("read-repository-scope-identity-invalid")
    return lines[1], ref[0].removeprefix("refs/heads/")


def _missing_read_scope_keys(
    intent: dict[str, Any], request: dict[str, Any]
) -> list[str]:
    if intent.get("workspace") is not None:
        return []
    return [
        key for key in intent["required_resource_keys"]
        if key.startswith("repo:")
        and resources.scoped_repository_resource_root(key) is None
        and key not in request["repository_scope_manifests"]
    ]


def _derive_read_repository_scopes(
    intent: dict[str, Any], request: dict[str, Any]
) -> dict[str, dict[str, Any]]:
    """Resolve missing no-workspace read scopes from the exact selected TaskSpec.

    An absent workspace is not evidence of read authority. Resolve the same
    logical resource mapping used by Bureau and verify the spec digest against
    the intent. Explicit manifests and workspace-backed scopes stay unchanged.
    """
    missing = _missing_read_scope_keys(intent, request)
    if not missing:
        return {}
    if intent["expires_at_unix"] <= int(time.time()):
        raise BureauPickupError("claim-intent-expired")
    root = Path(request["registry_root"])
    task_id = intent["task_id"]
    task_path = root / "registry" / "tasks" / f"{task_id}.json"
    try:
        legacy_task = (
            _registry_json(task_path, label="read-scope-task")
            if os.path.lexists(task_path) else None
        )
        task, _authority = _authoritative_task_spec_for_recovery(
            legacy_task, task_id=task_id,
            coordination_root=request["coordination_root"],
        )
    except BureauPickupError as exc:
        raise BureauPickupError(
            "repository-scope-required",
            details={"reason": "authoritative-task-spec-unavailable", "cause_code": exc.code},
        ) from exc
    if (
        task.get("id") != task_id
        or _task_spec_revision_sha256(task) != intent.get("task_sha256")
        or task.get("state") in TERMINAL_BUREAU_TASK_STATES
    ):
        raise BureauPickupError("read-repository-scope-task-drift")

    claims = task.get("claims")
    if not isinstance(claims, list) or not all(isinstance(c, dict) for c in claims):
        raise BureauPickupError("read-repository-scope-claims-invalid")
    # A malformed resource document makes the identity mapping uncertain.
    # Fail closed rather than treating an incomplete registry as unique.
    entries = [
        _registry_json(path, label="read-scope-resource")
        for path in sorted((root / "registry" / "resources").glob("*.json"))
    ]
    derived = {}
    for key in missing:
        repository = key.removeprefix("repo:")
        matches = [entry for entry in entries if entry.get("grabowski_key") == key]
        if (
            len(matches) != 1
            or matches[0].get("type") != "git-repository"
            or matches[0].get("path") != repository
            or not isinstance(matches[0].get("id"), str)
            or sum(entry.get("id") == matches[0]["id"] for entry in entries) != 1
        ):
            raise BureauPickupError(
                "repository-scope-required",
                details={"resource_key": key, "reason": "read-claim-resource-ambiguous"},
            )
        relevant = [c for c in claims if c.get("resource") == matches[0]["id"]]
        if (
            len(relevant) != 1 or relevant[0].get("mode") != "read"
            or relevant[0].get("isolation", "none") != "none"
        ):
            raise BureauPickupError(
                "repository-scope-required",
                details={"resource_key": key, "reason": "unambiguous-read-claim-required"},
            )
        head, branch = _read_repository_scope_identity(repository)
        derived[key] = nonconflict.normalize_scope_manifest({
            "schema_version": 1,
            "repository": repository,
            "task_id": task_id,
            "base_head": head,
            "head": head,
            "branch": branch,
            "worktree": repository,
            "effects": ["read"],
            "paths": [repository],
            "components": [],
            "runtime_resources": [],
            "processes": [],
            "deployments": [],
            "migrations": [],
            "generated_artifacts": [],
            "shared_gates": [],
        })
    return derived


def _validate_derived_read_scope(
    intent: dict[str, Any], key: str, scope: dict[str, Any]
) -> dict[str, Any]:
    normalized = nonconflict.normalize_scope_manifest(scope)
    repository = key.removeprefix("repo:")
    if (
        intent.get("workspace") is not None
        or normalized["repository"] != repository
        or normalized["worktree"] != repository
        or normalized["task_id"] != intent["task_id"]
        or normalized["head"] != normalized["base_head"]
        or normalized["effects"] != ["read"]
        or normalized["paths"] != [repository]
        or any(normalized[axis] for axis in (
            "components", "runtime_resources", "processes", "deployments",
            "migrations", "generated_artifacts", "shared_gates",
        ))
    ):
        raise BureauPickupError("derived-read-repository-scope-invalid")
    return normalized


def _verify_derived_read_scope_identities(
    scopes: dict[str, dict[str, Any]]
) -> None:
    for scope in scopes.values():
        if _read_repository_scope_identity(scope["repository"]) != (
            scope["head"], scope["branch"],
        ):
            raise BureauPickupError("read-repository-scope-identity-drift")


def _bounded_work_admission_evidence(assessment: Any) -> dict[str, Any]:
    if not isinstance(assessment, dict):
        return {"assessment_present": False}
    evidence: dict[str, Any] = {"assessment_present": True}
    for key, limit in (
        ("kind", 128),
        ("repository", 1024),
        ("operation", 256),
        ("decision", 64),
        ("next_action", 1024),
    ):
        value = assessment.get(key)
        if isinstance(value, str) and value:
            evidence[key] = value[:limit]
    schema_version = assessment.get("schema_version")
    if isinstance(schema_version, int) and not isinstance(schema_version, bool):
        evidence["schema_version"] = schema_version
    assessment_sha256 = assessment.get("assessment_sha256")
    if isinstance(assessment_sha256, str) and SHA256_RE.fullmatch(assessment_sha256):
        evidence["assessment_sha256"] = assessment_sha256
    blocker_codes = assessment.get("blocker_codes")
    if isinstance(blocker_codes, list):
        evidence["blocker_codes"] = [
            value[:128]
            for value in blocker_codes[:16]
            if isinstance(value, str) and value
        ]
    raw_blockers = assessment.get("blockers")
    if isinstance(raw_blockers, list):
        evidence["blocker_count"] = len(raw_blockers)
        evidence["blockers_truncated"] = len(raw_blockers) > 16
        blockers: list[dict[str, str]] = []
        for raw in raw_blockers[:16]:
            if not isinstance(raw, dict):
                continue
            bounded: dict[str, str] = {}
            for key, limit in (
                ("code", 128),
                ("detail", 1024),
                ("path", 1024),
                ("state", 128),
                ("checkout_key", 256),
                ("owner_id", 256),
                ("resource_key", 1024),
            ):
                value = raw.get(key)
                if isinstance(value, str) and value:
                    bounded[key] = value[:limit]
            if bounded:
                blockers.append(bounded)
        evidence["blockers"] = blockers
    return evidence


def _acquisition_groups(
    intent: dict[str, Any], request: dict[str, Any],
    *, derived_repository_scopes: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    keys = list(intent["required_resource_keys"])
    derived = derived_repository_scopes or {}
    if not isinstance(derived, dict) or any(
        key not in keys or not key.startswith("repo:")
        or resources.scoped_repository_resource_root(key) is not None
        or key in request["repository_scope_manifests"]
        for key in derived
    ):
        raise BureauPickupError("derived-read-repository-scope-binding-invalid")
    bureau_keys = bureau_leases.bureau_resource_keys(keys)
    remaining = [key for key in keys if key not in bureau_keys]
    repo_keys = [key for key in remaining if key.startswith("repo:")]
    other_keys = [key for key in remaining if not key.startswith("repo:")]
    groups: list[dict[str, Any]] = []
    if bureau_keys:
        metadata = _lease_metadata(intent, group="bureau")
        metadata["bureau_expected_state"] = intent["intent_sha256"]
        groups.append(
            {
                "name": "bureau",
                "resource_keys": bureau_keys,
                "metadata": metadata,
                "nonconflict_proof": None,
                "ttl_seconds": (
                    min(request["lease_ttl_seconds"], 300)
                    if {
                        bureau_leases.BUREAU_WORKTREE_ADMIN_KEY,
                        bureau_leases.BUREAU_MERGE_GATE_KEY,
                    }.intersection(bureau_keys)
                    else request["lease_ttl_seconds"]
                ),
            }
        )
    for key in repo_keys:
        if resources.scoped_repository_resource_root(key) is not None:
            groups.append(
                {
                    "name": key,
                    "resource_keys": [key],
                    "metadata": _lease_metadata(intent, group=key),
                    "nonconflict_proof": request["nonconflict_proofs"].get(key),
                    "ttl_seconds": request["lease_ttl_seconds"],
                }
            )
            continue
        scope = request["repository_scope_manifests"].get(key)
        if key in derived:
            scope = _validate_derived_read_scope(intent, key, derived[key])
        if scope is None:
            if not request["create_workspace"]:
                raise BureauPickupError(
                    "repository-scope-required", details={"resource_key": key}
                )
            scope = _intent_repository_scope_manifest(intent, key)
        metadata = _lease_metadata(intent, group=key)
        metadata["scope_manifest"] = scope
        metadata["scope_manifest_complete"] = True
        groups.append(
            {
                "name": key,
                "resource_keys": [key],
                "metadata": metadata,
                "nonconflict_proof": request["nonconflict_proofs"].get(key),
                "ttl_seconds": request["lease_ttl_seconds"],
                **({"derived_repository_scope": True} if key in derived else {}),
            }
        )
    if other_keys:
        groups.append(
            {
                "name": "other",
                "resource_keys": other_keys,
                "metadata": _lease_metadata(intent, group="other"),
                "nonconflict_proof": request["nonconflict_proofs"].get("other"),
                "ttl_seconds": request["lease_ttl_seconds"],
            }
        )
    return groups


def _preflight_acquisition_groups(
    intent: dict[str, Any], request: dict[str, Any]
) -> list[dict[str, Any]]:
    """Build and validate the effect-free lease plan before journaling intent."""
    try:
        derived = _derive_read_repository_scopes(intent, request)
        groups = _acquisition_groups(
            intent, request, derived_repository_scopes=derived
        )
        for group in groups:
            metadata = group["metadata"]
            scope = metadata.get("scope_manifest")
            normalized_scope: dict[str, Any] | None = None
            if scope is not None:
                normalized_scope = nonconflict.normalize_scope_manifest(scope)
                broad_repository_keys = [
                    key
                    for key in group["resource_keys"]
                    if key.startswith("repo:")
                    and resources.scoped_repository_resource_root(key) is None
                ]
                expected_key = f"repo:{normalized_scope['repository']}"
                if broad_repository_keys and broad_repository_keys != [expected_key]:
                    raise ValueError(
                        "scope_manifest repository must match acquisition resource key"
                    )
                metadata["scope_manifest"] = normalized_scope
            proof = group["nonconflict_proof"]
            if proof is None:
                continue
            validated_proof = nonconflict.validate_public_proof(proof)
            expected_keys = sorted(group["resource_keys"])
            if validated_proof["requesting_owner"] != intent["lease_owner_id"]:
                raise nonconflict.NonConflictDenied(
                    "owner-drift",
                    "non-conflict proof owner does not match the claim intent",
                )
            if validated_proof["resource_keys"] != expected_keys:
                raise nonconflict.NonConflictDenied(
                    "resource-drift",
                    "non-conflict proof resources do not match the acquisition group",
                )
            expected_purpose = (
                f"Bureau coordinated pickup {intent['run_id']} group {group['name']}"
            )
            if (
                validated_proof["purpose_sha256"]
                != hashlib.sha256(expected_purpose.encode("utf-8")).hexdigest()
            ):
                raise nonconflict.NonConflictDenied(
                    "purpose-drift",
                    "non-conflict proof purpose does not match the acquisition group",
                )
            if normalized_scope is None:
                raise nonconflict.NonConflictDenied(
                    "requested-scope-missing",
                    "non-conflict exception requires metadata.scope_manifest",
                )
            if metadata.get("scope_manifest_complete") is not True:
                raise nonconflict.NonConflictDenied(
                    "requested-scope-unattested",
                    "requesting owner did not attest that the scope manifest is complete",
                )
            requested_scope = nonconflict.validate_resource_scope_binding(
                expected_keys, normalized_scope
            )
            if requested_scope != validated_proof["requested_scope"]:
                raise nonconflict.NonConflictDenied(
                    "scope-drift",
                    "requested scope changed after proof creation",
                )
            requested_ttl_seconds = group["ttl_seconds"]
            if type(requested_ttl_seconds) is not int or requested_ttl_seconds <= 0:
                raise ValueError("requested_ttl_seconds must be a positive integer")
            if (
                requested_ttl_seconds > nonconflict.MAX_PROOF_TTL_SECONDS
                or int(time.time()) + requested_ttl_seconds
                > validated_proof["expires_at_unix"]
            ):
                raise nonconflict.NonConflictDenied(
                    "lease-outlives-proof",
                    "requested lease would outlive the non-conflict proof",
                )
            group["nonconflict_proof"] = validated_proof
        return groups
    except BureauPickupError as exc:
        exc.details.setdefault("effect_started", False)
        exc.details.setdefault("required_readback", ["claim-intent"])
        raise
    except Exception as exc:
        raise BureauPickupError(
            "lease-acquisition-preflight-failed",
            details={
                "effect_started": False,
                "required_readback": ["claim-intent"],
                "error_type": type(exc).__name__,
            },
        ) from exc


def _validate_acquired_group(
    owner_id: str, group: dict[str, Any], result: dict[str, Any]
) -> None:
    if result.get("owner_id") != owner_id:
        raise BureauPickupError(
            "lease-acquisition-owner-mismatch",
            details={"group": group["name"]},
        )
    leases = result.get("leases")
    if not isinstance(leases, list):
        raise BureauPickupError(
            "lease-acquisition-snapshots-invalid",
            details={"group": group["name"]},
        )
    observed: dict[str, dict[str, Any]] = {}
    for lease in leases:
        if not isinstance(lease, dict) or not isinstance(lease.get("resource_key"), str):
            raise BureauPickupError(
                "lease-acquisition-snapshot-invalid",
                details={"group": group["name"]},
            )
        key = lease["resource_key"]
        if key in observed or lease.get("owner_id") != owner_id:
            raise BureauPickupError(
                "lease-acquisition-snapshot-binding-invalid",
                details={"group": group["name"], "resource_key": key},
            )
        observed[key] = lease
    expected = sorted(group["resource_keys"])
    if sorted(observed) != expected:
        raise BureauPickupError(
            "lease-acquisition-resource-set-mismatch",
            details={"group": group["name"], "expected": expected, "observed": sorted(observed),
            },
        )


def _acquire_groups(
    intent: dict[str, Any],
    request: dict[str, Any],
    run_dir: Path,
    *,
    groups: list[dict[str, Any]] | None = None,
    registry_binding: RegistryBinding | None = None,
) -> dict[str, Any]:
    acquired: list[dict[str, Any]] = []
    owner_id = intent["lease_owner_id"]
    if groups is None:
        groups = _acquisition_groups(
            intent, request,
            derived_repository_scopes=_derive_read_repository_scopes(intent, request),
        )
    derived = {
        group["name"]: group["metadata"]["scope_manifest"]
        for group in groups if group.get("derived_repository_scope") is True
    }
    authority_precondition = _pickup_lease_commit_precondition(
        intent,
        request,
        allow_unknown_run=True,
        registry_binding=registry_binding,
    )

    def commit_precondition() -> None:
        authority_precondition()
        if derived:
            if intent["expires_at_unix"] <= int(time.time()):
                raise BureauPickupError("claim-intent-expired")
            _verify_derived_read_scope_identities(derived)

    try:
        if derived:
            observed = _derive_read_repository_scopes(intent, request)
            if observed != derived:
                raise BureauPickupError("read-repository-scope-identity-drift")
        for index, group in enumerate(groups, start=1):
            result = resources.acquire_resources(
                owner_id,
                group["resource_keys"],
                purpose=f"Bureau coordinated pickup {intent['run_id']} group {group['name']}",
                ttl_seconds=group["ttl_seconds"],
                metadata=group["metadata"],
                nonconflict_proof=group["nonconflict_proof"],
                _commit_precondition=commit_precondition,
            )
            entry = {
                "group": group["name"],
                "resource_keys": group["resource_keys"],
                "result": result,
            }
            acquired.append(entry)
            _validate_acquired_group(owner_id, group, result)
            _write_bound_json(run_dir / f"lease-acquired-{index:02d}.json", entry)
    except Exception as exc:
        released = _compensate_acquisitions(owner_id, acquired, run_dir)
        details: dict[str, Any] = {
            "error_type": type(exc).__name__,
            "acquired_group_count": len(acquired),
            "compensation": released,
        }
        summary = None
        if isinstance(exc, work_admission.WorkAdmissionBlocked):
            summary = "lease-acquisition-work-admission-blocked"
            details.update(
                {
                    "cause_code": "work-admission-blocked",
                    "work_admission": _bounded_work_admission_evidence(
                        exc.assessment
                    ),
                }
            )
        raise BureauPickupError(
            "lease-acquisition-failed",
            details=details,
            summary=summary,
        ) from exc
    result = _acquisition_record(intent, acquired, derived)
    _write_bound_json(run_dir / "acquisition.json", result)
    return result


def _acquisition_record(intent, acquired, derived):
    owner_id = intent["lease_owner_id"]
    flattened = [
        lease
        for entry in acquired
        for lease in entry["result"].get("leases", [])
        if isinstance(lease, dict)
    ]
    result = {
        "schema_version": SCHEMA_VERSION,
        "owner_id": owner_id,
        "task_id": intent["task_id"],
        "run_id": intent["run_id"],
        "claim_intent_sha256": intent["intent_sha256"],
        "resource_lease_contract_version": (
            resources.RESOURCE_LEASE_CONTRACT_CURRENT_VERSION
        ),
        "resource_keys": intent["required_resource_keys"],
        "leases": flattened,
        "groups": acquired,
    }
    if derived:
        # Keep the original scope on the existing digest-bound acquisition
        # receipt. Replays must not derive a different HEAD from today's Git.
        result["derived_repository_scopes"] = derived
    result["acquisition_sha256"] = _sha256(result)
    return result


def _compensate_acquisitions(
    owner_id: str, acquired: list[dict[str, Any]], run_dir: Path
) -> dict[str, Any]:
    keys = sorted(
        {
            key
            for entry in acquired
            for key in entry.get("resource_keys", [])
            if isinstance(key, str)
        }
    )
    if not keys:
        return {"required": False, "released": []}
    try:
        result = resources.release_resources(owner_id, keys)
        payload = {"required": True, "status": "released", "result": result}
    except Exception as exc:
        payload = {
            "required": True,
            "status": "release-failed",
            "error_type": type(exc).__name__,
            "resource_keys": keys,
        }
    _write_bound_json(run_dir / "compensation.json", payload)
    return payload


def _lease_binding(intent: dict[str, Any], run_dir: Path) -> Path:
    path = run_dir / "lease-binding.json"
    _write_bound_json(
        path,
        {"owner_id": intent["lease_owner_id"], "task_id": intent["task_id"]},
    )
    return path


OWN_PR_CONVERGENCE_PROTOCOL = "operator-branch-cas-v1"
OWN_PR_CONVERGENCE_TIMEOUT_SECONDS = 120
OWN_PR_CONVERGENCE_INTENT_FILE = "own-pr-convergence-intent.json"
OWN_PR_CONVERGENCE_RESULT_FILE = "own-pr-convergence-result.json"
OWN_PR_CONVERGENCE_RECOVERY_FILE = "own-pr-convergence-recovery.json"
OWN_PR_CONVERGENCE_TERMINAL_FILE = "own-pr-convergence-native-terminal.json"


def _own_pr_convergence_plan(intent: dict[str, Any]) -> dict[str, Any] | None:
    approval = intent.get("operator_approval")
    continuation = approval.get("own_pr_continuation") if isinstance(approval, dict) else None
    if not isinstance(continuation, dict) or "fast_forward" not in continuation:
        return None
    proof = continuation["fast_forward"]
    workspace = intent.get("workspace")
    if (
        not isinstance(proof, dict)
        or proof.get("schema_version") != 1
        or proof.get("materialization") != OWN_PR_CONVERGENCE_PROTOCOL
        or not isinstance(workspace, dict)
        or continuation.get("workspace") != workspace
        or not isinstance(proof.get("preimage"), dict)
    ):
        raise BureauPickupError("own-pr-convergence-contract-unsupported")
    preimage = proof["preimage"]
    target, old_head = proof.get("target"), preimage.get("head")
    repo, path, branch = (
        workspace.get("repository"), workspace.get("workspace_path"),
        workspace.get("workspace_branch"),
    )
    slug, pr = continuation.get("repository"), continuation.get("pull_request")
    if (
        not all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value)
                for value in (target, old_head, continuation.get("base_oid")))
        or target == old_head or target != continuation.get("head_oid")
        or target != workspace.get("baseline_commit")
        or not all(isinstance(value, str) and value for value in (repo, path, branch))
        or branch in {"main", "master"}
        or not isinstance(slug, str) or re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", slug) is None
        or isinstance(pr, bool) or not isinstance(pr, int) or pr < 1
        or RUN_ID_RE.fullmatch(str(continuation.get("previous_run_id"))) is None
        or SHA256_RE.fullmatch(str(continuation.get("previous_envelope_sha256"))) is None
        or not isinstance(preimage.get("index_sha256"), str)
        or SHA256_RE.fullmatch(preimage["index_sha256"]) is None
        or not isinstance(preimage.get("physical_identity"), list)
        or len(preimage["physical_identity"]) != 3
    ):
        raise BureauPickupError("own-pr-convergence-plan-invalid")
    if (
        not Path(repo).is_absolute() or not Path(path).is_absolute()
        or Path(repo).resolve() != Path(repo) or Path(path).resolve() != Path(path)
        or path == repo
        or not {f"path:{path}", f"repo:{repo}:branch:{branch}",
                f"repo:{path}:branch:{branch}"}.issubset(intent["required_resource_keys"])
    ):
        raise BureauPickupError("own-pr-convergence-workspace-authority-invalid")
    return {
        "schema_version": SCHEMA_VERSION, "kind": OWN_PR_CONVERGENCE_PROTOCOL,
        "run_id": intent["run_id"], "task_id": intent["task_id"],
        "claim_intent_sha256": intent["intent_sha256"], "owner_id": intent["lease_owner_id"],
        "previous_run_id": continuation["previous_run_id"],
        "previous_envelope_sha256": continuation["previous_envelope_sha256"],
        "repository": slug, "pr": pr, "base_oid": continuation["base_oid"],
        "workspace_path": path, "branch": branch, "target": target, "preimage": preimage,
    }


def _own_pr_convergence_live_leases(
    intent: dict[str, Any], acquisition: dict[str, Any], *, minimum_seconds: int,
) -> list[dict[str, Any]]:
    _validate_acquisition(acquisition)
    if any(acquisition.get(key) != value for key, value in {
        "run_id": intent["run_id"], "task_id": intent["task_id"],
        "owner_id": intent["lease_owner_id"], "claim_intent_sha256": intent["intent_sha256"],
        "resource_keys": intent["required_resource_keys"],
    }.items()):
        raise BureauPickupError("own-pr-convergence-acquisition-drift")
    keys = intent["required_resource_keys"]
    original = {item["resource_key"]: item for item in acquisition["leases"]}
    live = resources.inspect_resources(keys)
    threshold = int(time.time()) + minimum_seconds
    if sorted(original) != keys or sorted(live) != keys or not all(
        _owner_lease_matches_snapshot(original[key], live[key])
        and live[key]["expires_at_unix"] > threshold for key in keys
    ):
        raise BureauPickupError("own-pr-convergence-lease-drift")
    return [_lease_snapshot(live[key]) for key in keys]


def _own_pr_convergence_observe(
    plan: dict[str, Any], *, index_lock_identity: tuple[int, int] | None = None,
) -> dict[str, Any]:
    """Reuse the existing branch-CAS preimage; also prove clean Git semantics."""
    path = Path(plan["workspace_path"])
    try:
        # Even a status/preimage read can invoke a configured clean filter
        # on a stat-dirty tracked file. Refuse before any such observation.
        # The native FD-bound check remains necessary immediately before Git.
        configured = operator._git_probe_bytes(
            path, ["config", "--name-only", "--get-regexp", r"^(filter\.|alias\.merge$)"],
        )
        if configured.returncode == 0 or configured.stdout:
            raise BureauPickupError("own-pr-convergence-native-helper-config")
        if configured.returncode != 1:
            raise BureauPickupError("own-pr-convergence-helper-config-observation-failed")
        actual = operator._git_branch_preimage(path)
        physical = actual["physical_checkout"]
        identities = [
            [physical[key]["path"], physical[key]["device"], physical[key]["inode"]]
            for key in ("root", "git_dir", "common_dir")
        ]
        git_dir = Path(physical["git_dir"]["path"])

        def read(*args: str) -> bytes:
            result = operator._git_probe_bytes(path, ["--no-replace-objects", *args])
            if result.returncode:
                raise BureauPickupError("own-pr-convergence-git-observation-failed")
            return result.stdout

        status = read("status", "--porcelain=v1", "-z", "--untracked-files=all",
                      "--ignore-submodules=none")
        flags = read("ls-files", "-v", "-z").split(b"\0")
        stages = read("ls-files", "--stage", "-z")
        index = (git_dir / "index").lstat()
        index_lock = git_dir / "index.lock"
        if index_lock_identity is None:
            index_lock_valid = not os.path.lexists(index_lock)
        else:
            lock = index_lock.lstat()
            index_lock_valid = (
                stat.S_ISREG(lock.st_mode) and lock.st_nlink == 1
                and (lock.st_dev, lock.st_ino) == index_lock_identity
            )
        if (
            actual["repository"] != str(path)
            or actual["branch"] != plan["branch"]
            or identities != plan["preimage"]["physical_identity"]
            or actual["operation_refs"] or status
            or not index_lock_valid
            or os.path.lexists(git_dir / "MERGE_AUTOSTASH")
            or not stat.S_ISREG(index.st_mode) or index.st_nlink != 1
            or read("rev-parse", "--is-shallow-repository").strip() != b"false"
            or any(not entry.startswith(b"H ") for entry in flags if entry)
            or any(entry.startswith(b"160000 ") or
                   entry.split(b"\t", 1)[0].split(b" ")[-1] != b"0"
                   for entry in stages.split(b"\0") if entry)
            or hashlib.sha256(stages).hexdigest() != actual["index_sha256"]
            or operator._git_branch_preimage(path) != actual
        ):
            raise BureauPickupError("own-pr-convergence-checkout-not-clean")
        if actual["head"] == plan["preimage"]["head"]:
            if actual["index_sha256"] != plan["preimage"]["index_sha256"]:
                raise BureauPickupError("own-pr-convergence-preimage-drift")
            read("merge-base", "--is-ancestor", actual["head"], plan["target"])
            if any(entry.startswith(b"160000 ") for entry in
                   read("ls-tree", "-r", "-z", plan["target"]).split(b"\0")):
                raise BureauPickupError("own-pr-convergence-target-submodule")
            return {"state": "preimage", "branch_preimage": actual}
        if actual["head"] == plan["target"]:
            return {"state": "target", "branch_preimage": actual}
        raise BureauPickupError("own-pr-convergence-head-drift")
    except BureauPickupError:
        raise
    except Exception as exc:
        raise BureauPickupError("own-pr-convergence-observation-unavailable",
                                details={"error_type": type(exc).__name__}) from exc


def _own_pr_convergence_pr_guard(plan: dict[str, Any]) -> None:
    """Re-observe exact published identity; Bureau revalidates full scope at commit."""
    result = operator.grabowski_github(
        ["api", f"repos/{plan['repository']}/pulls/{plan['pr']}", "--jq",
         "{state, head: {sha: .head.sha, ref: .head.ref, repo: .head.repo.full_name}, "
         "base: {sha: .base.sha, ref: .base.ref, repo: .base.repo.full_name}}"]
    )
    if result.get("returncode") != 0 or result.get("stdout_truncated"):
        raise BureauPickupError("own-pr-convergence-pr-observation-failed")
    try:
        observed = json.loads(result["stdout"])
        slug = plan["repository"].casefold()
        valid = (
            observed["state"] == "open"
            and observed["head"]["sha"] == plan["target"]
            and observed["head"]["ref"] == plan["branch"]
            and observed["head"]["repo"].casefold() == slug
            and observed["base"]["sha"] == plan["base_oid"]
            and observed["base"]["ref"] == "main"
            and observed["base"]["repo"].casefold() == slug
        )
    except (TypeError, KeyError, ValueError, AttributeError):
        valid = False
    if not valid:
        raise BureauPickupError("own-pr-convergence-pr-drift")


def _own_pr_convergence_release_unclaimed(
    intent: dict[str, Any], acquisition: dict[str, Any], run_dir: Path,
) -> None:
    # Only the exact original snapshots can be released. In particular the
    # branch-attempt overlay must have been restored, never generically cleared.
    snapshots = _own_pr_convergence_live_leases(intent, acquisition, minimum_seconds=0)
    released = resources.release_resources(
        intent["lease_owner_id"], intent["required_resource_keys"], expected_leases=snapshots,
    )
    _write_bound_json(run_dir / "compensation.json", {
        "required": True, "status": "released", "result": released,
    })


def _own_pr_convergence_process_identity() -> dict[str, Any]:
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    identity = operator._linux_process_identity(
        os.getpid(), os.getppid(), os.readlink("/proc/self/exe"), boot_id=boot_id,
    )
    if identity is None or not boot_id:
        raise BureauPickupError("own-pr-convergence-process-identity-unavailable")
    return identity


def _own_pr_convergence_process_gone(identity: dict[str, Any]) -> bool:
    """Never infer terminality from an unreadable process or a PID alone."""
    try:
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        pid, start_ticks = identity["pid"], identity["start_ticks"]
        if not boot_id or not isinstance(pid, int) or pid <= 0 or not isinstance(start_ticks, int):
            return False
        if boot_id != identity["boot_id"]:
            return True
        try:
            raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        except FileNotFoundError:
            return True
        end = raw.rfind(")")
        return end >= 0 and int(raw[end + 2:].split()[19]) != start_ticks
    except (OSError, KeyError, TypeError, ValueError, IndexError):
        return False


@contextmanager
def _own_pr_convergence_attempt_lock(
    run_dir: Path, *, operation: str = "own-pr-convergence"
):
    """Exclusive attempt lifetime, not lifetime of the long-lived MCP server.

    Lock the already private, descriptor-validated run directory. There is
    no independently replaceable sidecar lock or global coordination mutex.
    Recovery holds the same lock through readback and lease compensation.
    """
    path, fd = _open_run_directory(run_dir.name, create=False)
    try:
        if path != run_dir:
            raise BureauPickupError(f"{operation}-attempt-directory-drift")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise BureauPickupError(
                f"{operation}-effect-recovery-required",
                details={"run_id": run_dir.name, "attempt_in_flight": True,
                         "lease_retained": True},
            ) from exc
        except OSError as exc:
            raise BureauPickupError(f"{operation}-attempt-lock-unavailable") from exc
        _assert_private_directory_binding(fd, path, label="pickup-run")
        yield fd
    finally:
        os.close(fd)


def _own_pr_convergence_attempt_identity(run_dir: Path, fd: int) -> dict[str, Any]:
    _assert_private_directory_binding(fd, run_dir, label="pickup-run")
    metadata = os.fstat(fd)
    return {"schema_version": 1, "device": metadata.st_dev, "inode": metadata.st_ino}


def _own_pr_convergence_resources_overlap(left: list[str], right: list[str]) -> bool:
    # An unresolved effect outlives its TTL leases. Broad repository and
    # filesystem claims must therefore conflict here, not just at acquisition.
    # Preserve the exact identity of independently scoped repository branches.
    if set(left).intersection(right):
        return True

    def scopes(keys: list[str]) -> tuple[list[Path], list[Path], list[Path]]:
        paths, broad, scoped = [], [], []
        for key in keys:
            if key.startswith("path:"):
                paths.append(Path(key.removeprefix("path:")))
            elif key.startswith("repo:"):
                root = resources.scoped_repository_resource_root(key)
                if root is None:
                    broad.append(Path(key.removeprefix("repo:")))
                else:
                    scoped.append(Path(root))
        return paths, broad, scoped

    left_paths, left_broad, left_scoped = scopes(left)
    right_paths, right_broad, right_scoped = scopes(right)
    return (
        any(_paths_overlap(a, b) for a in left_paths for b in right_paths)
        or any(_paths_overlap(a, b) for a in left_broad
               for b in right_paths + right_broad + right_scoped)
        or any(_paths_overlap(a, b) for a in right_broad
               for b in left_paths + left_scoped)
        # Shared Git metadata is outside a linked worktree's path lease.
        or any(_paths_overlap(a, b / ".git") or b.is_relative_to(a)
               for a in left_paths for b in right_scoped)
        or any(_paths_overlap(a, b / ".git") or b.is_relative_to(a)
               for a in right_paths for b in left_scoped)
    )


def _own_pr_convergence_pending_guard(
    request: dict[str, Any], registry_binding: RegistryBinding, *,
    selected_task_id: str | None = None, selected_resource_keys: list[str] | None = None,
) -> None:
    """Settle only exact terminal/clean preclaim effects in the existing journal.

    A missing Bureau run is not proof of no Git effect. An unknown in-flight
    or partial checkout remains blocked across worker changes and lease expiry.
    """
    task_id = selected_task_id or request.get("task_id")
    if task_id is None:
        return
    for run_id in _journal_run_ids():
        run_dir = _absolute_path(STATE_ROOT) / "runs" / run_id
        marker_path = run_dir / OWN_PR_CONVERGENCE_INTENT_FILE
        if not os.path.lexists(marker_path):
            continue
        # Attribute the journal using the original claim/acquisition binding,
        # not the possibly damaged effect marker. A corrupt marker of a known
        # unrelated task must not block this pickup; ambiguous attribution
        # still fails closed.
        intent = _read_bound_json(run_dir / "intent.json", label="intent")
        acquisition = _read_bound_json(run_dir / "acquisition.json", label="acquisition")
        _validate_acquisition(acquisition)
        journal_task = intent.get("task_id")
        if (
            not isinstance(journal_task, str) or TASK_ID_RE.fullmatch(journal_task) is None
            or intent.get("run_id") != run_id or acquisition.get("run_id") != run_id
            or acquisition.get("task_id") != journal_task
            or acquisition.get("owner_id") != intent.get("lease_owner_id")
            or not SHA256_RE.fullmatch(str(intent.get("intent_sha256", "")))
            or acquisition.get("claim_intent_sha256") != intent["intent_sha256"]
            or acquisition.get("resource_keys") != intent.get("required_resource_keys")
        ):
            raise BureauPickupError("own-pr-convergence-journal-attribution-invalid",
                                    details={"run_id": run_id})
        foreign_task = journal_task != task_id
        if foreign_task and (
            selected_resource_keys is None
            or not _own_pr_convergence_resources_overlap(
                intent["required_resource_keys"], selected_resource_keys,
            )
        ):
            continue
        with _own_pr_convergence_attempt_lock(run_dir) as attempt_fd:
            marker = _read_bound_json(marker_path, label="own-pr-convergence-intent")
            plan = _own_pr_convergence_plan(intent)
            attempt = marker.get("branch_attempt")
            if (
                plan is None or any(marker.get(key) != value for key, value in plan.items())
                or plan["run_id"] != run_id or plan["task_id"] != journal_task
                or marker.get("acquisition_sha256") != acquisition["acquisition_sha256"]
                or not isinstance(attempt, dict)
                or attempt.get("owner_id") != intent["lease_owner_id"]
                or attempt.get("operation_id") != f"own-pr-convergence:{run_id}"
            ):
                raise BureauPickupError("own-pr-convergence-journal-binding-invalid",
                                        details={"run_id": run_id})
            stored_request = _read_bound_json(run_dir / "request.json", label="request")
            if stored_request.get("coordination_root") != request["coordination_root"]:
                raise BureauPickupError("own-pr-convergence-journal-root-drift",
                                        details={"run_id": run_id})
            coordination = _bound_bureau_call(
                registry_binding,
                lambda: _coordination_status(
                    run_id, registry_root=request["registry_root"],
                    coordination_root=request["coordination_root"],
                ),
            )
            if coordination.get("status") == "coordinated":
                if coordination.get("claim_intent_sha256") != intent["intent_sha256"]:
                    raise BureauPickupError("own-pr-convergence-run-binding-drift")
                # A committed run owns normal terminal/live lease settlement.
                continue
            if not _definitive_missing_run(coordination, expected_run_id=run_id):
                raise BureauPickupError("own-pr-convergence-run-readback-unknown",
                                        details={"run_id": run_id})
            marker_sha256 = _sha256(marker)
            terminal = None
            result_path = run_dir / OWN_PR_CONVERGENCE_RESULT_FILE
            recovery_path = run_dir / OWN_PR_CONVERGENCE_RECOVERY_FILE
            for path, label in ((result_path, "own-pr-convergence-result"),
                                (recovery_path, "own-pr-convergence-recovery")):
                if not os.path.lexists(path):
                    continue
                value = _read_bound_json(path, label=label)
                if value.get("intent_sha256") != marker_sha256:
                    raise BureauPickupError("own-pr-convergence-result-binding-drift")
                if value.get("outcome") in {"target", "preimage"}:
                    terminal = value["terminal_readback"]
                    if not isinstance(terminal, dict) or terminal.get("state") != value["outcome"]:
                        raise BureauPickupError("own-pr-convergence-terminal-readback-invalid")
                    break
            keys = intent["required_resource_keys"]
            original = {item["resource_key"]: item for item in acquisition["leases"]}
            rows = resources.list_resources(
                owner_id=intent["lease_owner_id"], include_expired=True, limit=len(keys) + 1,
            )
            exact_rows = sorted(original) == keys and sorted(
                item["resource_key"] for item in rows
            ) == keys and all(
                _owner_lease_matches_snapshot(original[item["resource_key"]], item) for item in rows
            )
            # A digest-bound terminal result with no remaining lease is
            # historical. Linux st_dev may change across a remount; no
            # recovery or release effect is permitted on this branch.
            if terminal is not None and not rows:
                continue
            if "attempt_lock" in marker and marker["attempt_lock"] != _own_pr_convergence_attempt_identity(run_dir, attempt_fd):
                raise BureauPickupError("own-pr-convergence-attempt-directory-drift")
            if foreign_task:
                # A different task cannot settle another task's uncertain
                # attempt merely because its TTL leases have expired.
                raise BureauPickupError("own-pr-convergence-overlapping-journal-recovery-required",
                                        details={"run_id": run_id, "lease_retained": True})
            if not exact_rows:
                # A completed native effect can lose its cleanup response before
                # restoring the overlay. Only a terminal record written by the
                # native controller after exact clean readback authorizes repair.
                native_path = run_dir / OWN_PR_CONVERGENCE_TERMINAL_FILE
                if "attempt_lock" not in marker or not os.path.lexists(native_path):
                    raise BureauPickupError("own-pr-convergence-recovery-lease-drift",
                                            details={"run_id": run_id, "lease_retained": True})
                native = _read_bound_json(native_path, label="own-pr-convergence-native-terminal")
                lease = native.get("attempt_lease")
                branch_key = f"repo:{plan['workspace_path']}:branch:{plan['branch']}"
                previous = original.get(branch_key)
                binding = resources._branch_mutation_attempt_binding(
                    operation_id=attempt["operation_id"], attempt_id=attempt["attempt_id"],
                    expected_preimage_sha256=attempt["expected_preimage_sha256"],
                )
                if (
                    native.get("schema_version") != SCHEMA_VERSION
                    or native.get("intent_sha256") != marker_sha256
                    or not isinstance(lease, dict) or previous is None
                    or any(lease.get(key) != value for key, value in {
                        "owner_id": intent["lease_owner_id"], "resource_key": branch_key,
                        "repository": plan["workspace_path"], "branch": plan["branch"],
                        "lease_origin": "preexisting",
                        "operation_id": attempt["operation_id"], "attempt_id": attempt["attempt_id"],
                        "expected_preimage_sha256": attempt["expected_preimage_sha256"],
                        "attempt_binding_sha256": binding["binding_sha256"],
                        "previous_metadata_sha256": previous["metadata_sha256"],
                        "previous_expires_at_unix": previous["expires_at_unix"],
                    }.items())
                    or not isinstance(lease.get("lease"), dict)
                    or sorted(original) != keys
                    or sorted(item["resource_key"] for item in rows) != keys
                    or not all(_owner_lease_matches_snapshot(
                        lease["lease"] if item["resource_key"] == branch_key
                        else original[item["resource_key"]], item,
                    ) for item in rows)
                ):
                    raise BureauPickupError("own-pr-convergence-terminal-overlay-drift")
                native_terminal = native.get("terminal_readback")
                if (
                    not isinstance(native_terminal, dict)
                    or native_terminal.get("state") not in {"target", "preimage"}
                    or terminal is not None and terminal != native_terminal
                    or _own_pr_convergence_observe(plan) != native_terminal
                    or native_terminal["state"] == "preimage"
                    and native_terminal["branch_preimage"]["preimage_sha256"]
                    != attempt["expected_preimage_sha256"]
                ):
                    raise BureauPickupError("own-pr-convergence-recovery-postimage-drift")
                fresh = _bound_bureau_call(
                    registry_binding,
                    lambda: _coordination_status(
                        run_id, registry_root=request["registry_root"],
                        coordination_root=request["coordination_root"],
                    ),
                )
                if not _definitive_missing_run(fresh, expected_run_id=run_id):
                    raise BureauPickupError("own-pr-convergence-recovery-run-drift")
                _assert_private_directory_binding(attempt_fd, run_dir, label="pickup-run")
                cleanup = resources.complete_branch_mutation_attempt(lease)
                if cleanup.get("action") != "restored":
                    raise BureauPickupError("own-pr-convergence-terminal-overlay-cleanup-invalid")
                rows = resources.list_resources(
                    owner_id=intent["lease_owner_id"], include_expired=True, limit=len(keys) + 1,
                )
                if sorted(item["resource_key"] for item in rows) != keys or not all(
                    _owner_lease_matches_snapshot(original[item["resource_key"]], item) for item in rows
                ):
                    raise BureauPickupError("own-pr-convergence-recovery-lease-drift")
            if "attempt_lock" not in marker and not _own_pr_convergence_process_gone(marker.get("process_identity", {})):
                # Historical markers predate the attempt-lock contract.
                raise BureauPickupError("own-pr-convergence-effect-recovery-required",
                                        details={"run_id": run_id, "lease_retained": True})
            # Exact lease snapshots exclude an in-flight branch-attempt overlay.
            # The held attempt lock (or legacy dead-controller proof) excludes a
            # concurrent later claim-commit. Partial/dirty state is never repaired blindly.
            try:
                observed = _own_pr_convergence_observe(plan)
            except BureauPickupError as exc:
                raise BureauPickupError("own-pr-convergence-partial-checkout-recovery-required",
                                        details={"run_id": run_id, "lease_retained": True}) from exc
            if (
                terminal is not None and observed != terminal
                or observed["state"] == "preimage"
                and observed["branch_preimage"]["preimage_sha256"] != attempt["expected_preimage_sha256"]
            ):
                raise BureauPickupError("own-pr-convergence-recovery-postimage-drift",
                                        details={"run_id": run_id})
            if terminal is None:
                _write_bound_json(recovery_path, {
                    "schema_version": SCHEMA_VERSION, "intent_sha256": marker_sha256,
                    "outcome": observed["state"], "terminal_readback": observed,
                    "does_not_establish": ["Git effect attribution"],
                })
            # Re-read absence before snapshot release. Do not invent a run,
            # effect result, or generic compensation from missing-run status alone.
            fresh = _bound_bureau_call(
                registry_binding,
                lambda: _coordination_status(
                    run_id, registry_root=request["registry_root"],
                    coordination_root=request["coordination_root"],
                ),
            )
            if not _definitive_missing_run(fresh, expected_run_id=run_id):
                raise BureauPickupError("own-pr-convergence-recovery-run-drift")
            _assert_private_directory_binding(attempt_fd, run_dir, label="pickup-run")
            released = resources.release_resources(
                intent["lease_owner_id"], keys,
                expected_leases=[_lease_snapshot(item) for item in rows],
            )
            _write_bound_json(run_dir / "compensation.json", {
                "required": True, "status": "released", "result": released,
            })


def _own_pr_convergence_native_ff(
    plan: dict[str, Any], attempt: dict[str, Any],
    intent: dict[str, Any], acquisition: dict[str, Any],
) -> dict[str, Any]:
    """Execute only the journaled, lease-bound own-PR convergence.

    This is not a generic Git invocation. The retained isolated workspace and
    its exact published target have already been authorized by the claim.
    The generic merge guard remains unchanged.
    """
    path = Path(plan["workspace_path"])
    try:
        before = _own_pr_convergence_observe(plan)
        if (
            plan["branch"] in {"main", "master"}
            or attempt["branch"] != plan["branch"]
            or attempt["owner_id"] != intent["lease_owner_id"]
            or attempt["operation_id"] != f"own-pr-convergence:{intent['run_id']}"
            or before["state"] != "preimage"
            or before["branch_preimage"]["preimage_sha256"] != attempt["expected_preimage_sha256"]
        ):
            raise BureauPickupError("own-pr-convergence-native-preimage-drift")
        _own_pr_convergence_live_leases(
            intent, acquisition, minimum_seconds=OWN_PR_CONVERGENCE_TIMEOUT_SECONDS + 60,
        )
        lease = resources.acquire_branch_mutation_attempt(
            attempt["owner_id"], str(path), attempt["branch"],
            operation_id=attempt["operation_id"], attempt_id=attempt["attempt_id"],
            expected_preimage_sha256=attempt["expected_preimage_sha256"],
            ttl_seconds=OWN_PR_CONVERGENCE_TIMEOUT_SECONDS + 30,
        )
    except Exception as exc:
        # This invocation has not dispatched Git, but acquisition may itself
        # have committed an overlay before its response was lost. The caller
        # may compensate only after an exact original-lease/preimage readback.
        raise BureauPickupError("own-pr-convergence-native-predispatch-failed",
                                details={"cause_code": getattr(exc, "code", type(exc).__name__)}) from exc
    original = {row["resource_key"]: row for row in acquisition["leases"]}
    branch_key = lease["resource_key"]
    dispatched = False
    cleanup_uncertain = False
    result: dict[str, Any] = {}
    refusal = None
    try:
        if (
            lease.get("lease_origin") != "preexisting"
            or branch_key not in original
            or lease.get("previous_metadata_sha256") != original[branch_key]["metadata_sha256"]
            or lease.get("previous_expires_at_unix") != original[branch_key]["expires_at_unix"]
        ):
            raise BureauPickupError("own-pr-convergence-native-branch-lease-drift")

        with ExitStack() as stack:
            descriptors = []
            for name, node in zip(
                ("root", "git_dir", "common_dir"), plan["preimage"]["physical_identity"],
            ):
                node_path, device, inode = node
                fd, metadata = physical_checkout._open_absolute_directory(
                    Path(node_path), label=f"own-PR {name}",
                )
                stack.callback(os.close, fd)
                if (metadata.st_dev, metadata.st_ino) != (device, inode):
                    raise BureauPickupError("own-pr-convergence-native-physical-drift")
                descriptors.append((node_path, fd, metadata))
            root, git_dir, common_dir = (
                f"/proc/{os.getpid()}/fd/{fd}" for _, fd, _ in descriptors
            )
            environment = operator._git_environment()
            environment.update({
                "GIT_WORK_TREE": root, "GIT_DIR": git_dir, "GIT_COMMON_DIR": common_dir,
                "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1",
                "GIT_GRAFT_FILE": "/dev/null",
                "GIT_ALLOW_PROTOCOL": "",
            })
            command = [
                operator._trusted_git_cli_path(), "--no-replace-objects",
                "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
                "-c", "core.editor=/dev/null", "-c", "merge.autostash=false",
                "-c", "submodule.recurse=false", "-c", "maintenance.auto=false",
                "-c", "gc.auto=0", "-c", "core.splitIndex=false",
            ]
            deadline = time.monotonic() + OWN_PR_CONVERGENCE_TIMEOUT_SECONDS

            def probe(
                *args: str, allowed: tuple[int, ...] = (0,), env: dict[str, str] | None = None,
            ) -> bytes:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise BureauPickupError("own-pr-convergence-native-deadline")
                completed = subprocess.run(
                    [*command, *args], cwd=root, env=environment if env is None else env,
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, timeout=min(remaining, 15), check=False,
                )
                if completed.returncode not in allowed:
                    raise BureauPickupError("own-pr-convergence-native-probe-failed")
                return completed.stdout

            def check_helper_policy(env: dict[str, str]) -> None:
                # The fixed fast-forward requires neither external filters
                # nor an alias. Preserve the owner's signature requirement.
                if probe("config", "--get-regexp", r"^(filter\.|alias\.merge$)",
                         allowed=(0, 1), env=env):
                    raise BureauPickupError("own-pr-convergence-native-helper-config")
                if probe("config", "--type=bool", "--get", "merge.verifySignatures",
                         allowed=(0, 1), env=env).strip() not in (b"", b"false"):
                    raise BureauPickupError("own-pr-convergence-native-signature-config")

            check_helper_policy(environment)
            if (
                probe("symbolic-ref", "--quiet", "HEAD").strip()
                != f"refs/heads/{plan['branch']}".encode()
                or probe("rev-parse", "--verify", "HEAD").strip()
                != plan["preimage"]["head"].encode()
                or hashlib.sha256(probe("ls-files", "--stage", "-z")).hexdigest()
                != plan["preimage"]["index_sha256"]
                or probe("status", "--porcelain=v1", "-z", "--untracked-files=all",
                         "--ignore-submodules=none")
            ):
                raise BureauPickupError("own-pr-convergence-native-bound-preimage-drift")
            probe("merge-base", "--is-ancestor", plan["preimage"]["head"], plan["target"])
            for node_path, _, metadata in descriptors:
                physical_checkout._assert_absolute_directory_node(
                    Path(node_path), metadata, label="own-PR checkout",
                )
            if _own_pr_convergence_observe(plan) != before:
                raise BureauPickupError("own-pr-convergence-native-final-preimage-drift")
            remaining_seconds = int(deadline - time.monotonic())
            live = resources.inspect_resources(intent["required_resource_keys"])
            expected = {**original, branch_key: lease["lease"]}
            if set(live) != set(expected) or not all(
                _owner_lease_matches_snapshot(expected[key], live[key])
                and live[key]["expires_at_unix"] > int(time.time()) + remaining_seconds + 30
                for key in expected
            ):
                raise BureauPickupError("own-pr-convergence-native-final-lease-drift")
            if remaining_seconds <= 0 or intent["expires_at_unix"] <= int(time.time()):
                raise BureauPickupError("own-pr-convergence-native-deadline")
            # Keep the actual index locked while the detached merge computes
            # its new index. A prepared Git ref transaction locks the named
            # branch and its attached HEAD. Neither operation can dereference
            # a caller-retargeted HEAD to mutate a different branch.
            git_fd = descriptors[1][1]
            ref = f"refs/heads/{plan['branch']}"
            old, target = plan["preimage"]["head"], plan["target"]
            probe("check-ref-format", ref)
            if probe("rev-parse", "--shared-index-path").strip():
                raise BureauPickupError("own-pr-convergence-native-split-index")
            if os.path.lexists(Path(git_dir) / "config.worktree"):
                raise BureauPickupError("own-pr-convergence-native-worktree-config")
            lock_fd = os.open(
                "index.lock", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                | os.O_CLOEXEC, 0o600, dir_fd=git_fd,
            )
            lock_stat = os.fstat(lock_fd)
            expected_lock_mode = stat.S_IMODE(lock_stat.st_mode)
            lock_published = False
            ref_commit_started = False
            process = None

            def check_index_lock() -> None:
                observed_lock = os.stat("index.lock", dir_fd=git_fd, follow_symlinks=False)
                if (
                    (lock_stat.st_dev, lock_stat.st_ino)
                    != (observed_lock.st_dev, observed_lock.st_ino)
                    or stat.S_IMODE(observed_lock.st_mode) != expected_lock_mode
                    or not stat.S_ISREG(observed_lock.st_mode)
                    or observed_lock.st_nlink != 1
                ):
                    raise BureauPickupError("own-pr-convergence-native-index-lock-drift")

            def read_index() -> tuple[bytes, int]:
                fd = os.open("index", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                             dir_fd=git_fd)
                with os.fdopen(fd, "rb") as stream:
                    observed_index = os.fstat(stream.fileno())
                    if not stat.S_ISREG(observed_index.st_mode) or observed_index.st_nlink != 1:
                        raise BureauPickupError("own-pr-convergence-native-index-identity")
                    data = stream.read(128 * 1024 * 1024 + 1)
                    if len(data) > 128 * 1024 * 1024:
                        raise BureauPickupError("own-pr-convergence-native-index-bound")
                    return data, stat.S_IMODE(observed_index.st_mode)

            try:
                original_index, index_mode = read_index()
                # Persist ownership evidence before dispatch; an interrupted
                # operation is never authorized to delete a foreign lock.
                _write_bound_json(
                    _run_directory(intent["run_id"]) / "own-pr-convergence-index-lock.json",
                    {
                        "schema_version": SCHEMA_VERSION,
                        "owner_id": attempt["owner_id"], "operation_id": attempt["operation_id"],
                        "git_dir": plan["preimage"]["physical_identity"][1],
                        "device": lock_stat.st_dev, "inode": lock_stat.st_ino,
                        "original_index_sha256": hashlib.sha256(original_index).hexdigest(),
                    },
                )
                process = subprocess.Popen(
                    [*command, "update-ref", "--stdin"], cwd=root, env=environment,
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    bufsize=0, start_new_session=True,
                )
                assert process.stdin is not None and process.stdout is not None

                def transaction(line: str, *, ack: str | None = None) -> None:
                    payload = (line + "\n").encode()
                    if process.stdin.write(payload) != len(payload):
                        raise BureauPickupError("own-pr-convergence-native-ref-write")
                    if ack is None:
                        return
                    response = bytearray()
                    while len(response) < 64 and not response.endswith(b"\n"):
                        remaining = deadline - time.monotonic()
                        if remaining <= 0 or not select.select(
                            [process.stdout], [], [], remaining,
                        )[0]:
                            raise BureauPickupError("own-pr-convergence-native-ref-timeout")
                        byte = os.read(process.stdout.fileno(), 1)
                        if not byte:
                            break
                        response.extend(byte)
                    if bytes(response) != (ack + ": ok\n").encode():
                        raise BureauPickupError("own-pr-convergence-native-ref-rejected")

                transaction("start", ack="start")
                transaction("option no-deref")
                transaction(f"update {ref} {target} {old}")
                transaction("prepare", ack="prepare")
                # Git's files-ref backend locks HEAD as a side effect of
                # updating its referent. Require that lock and recheck the
                # full preimage after both native locks are held.
                head_lock = os.stat("HEAD.lock", dir_fd=git_fd, follow_symlinks=False)
                if not stat.S_ISREG(head_lock.st_mode) or head_lock.st_nlink != 1:
                    raise BureauPickupError("own-pr-convergence-native-head-lock")
                # A symbolic branch ref is not the direct ref authorized by
                # the pickup. no-deref prevents retargeting even if it races
                # the preflight; reject it instead of replacing that symref.
                probe("symbolic-ref", "--quiet", ref, allowed=(1,))
                if (
                    probe("symbolic-ref", "--quiet", "HEAD").strip() != ref.encode()
                    or probe("rev-parse", "--verify", "HEAD").strip() != old.encode()
                    or _own_pr_convergence_observe(
                        plan, index_lock_identity=(lock_stat.st_dev, lock_stat.st_ino),
                    ) != before
                    or read_index()[0] != original_index
                ):
                    raise BureauPickupError("own-pr-convergence-native-locked-preimage-drift")
                check_index_lock()

                with tempfile.TemporaryDirectory(prefix="own-pr-ff-", dir=git_dir) as private:
                    private_dir = Path(private)
                    (private_dir / "HEAD").write_text(old + "\n")
                    (private_dir / "index").write_bytes(original_index)
                    private_environment = {
                        **environment, "GIT_DIR": private, "GIT_INDEX_FILE": str(private_dir / "index"),
                    }
                    # includeIf.gitdir may select different effective policy
                    # in this detached Gitdir. Inspect the actual dispatch
                    # environment before running any helper-capable command.
                    check_helper_policy(private_environment)
                    remaining_seconds = int(deadline - time.monotonic())
                    live = resources.inspect_resources(intent["required_resource_keys"])
                    if (
                        remaining_seconds <= 0
                        or intent["expires_at_unix"] <= int(time.time())
                        or set(live) != set(expected)
                        or not all(
                            _owner_lease_matches_snapshot(expected[key], live[key])
                            and live[key]["expires_at_unix"] > int(time.time()) + remaining_seconds + 30
                            for key in expected
                        )
                    ):
                        raise BureauPickupError("own-pr-convergence-native-locked-lease-drift")
                    dispatched = True
                    result = operator._run(
                        [*command, "merge", "--ff-only", "--no-autostash",
                         "--no-overwrite-ignore", "--no-edit", "--no-stat", target],
                        cwd=Path(root), environment=private_environment,
                        timeout_seconds=remaining_seconds, max_output_bytes=65536,
                    )
                    if result.get("timed_out") is not False or result.get("returncode") is None:
                        raise BureauPickupError("own-pr-convergence-native-exit-unknown")
                    if result["returncode"] == 0:
                        if (
                            probe("rev-parse", "--verify", "HEAD", env=private_environment).strip()
                            != target.encode()
                            or probe("status", "--porcelain=v1", "-z", "--untracked-files=all",
                                     "--ignore-submodules=none", env=private_environment)
                        ):
                            raise BureauPickupError("own-pr-convergence-native-private-postimage")
                        probe("diff", "--cached", "--quiet", "--no-ext-diff",
                              "--no-textconv", target, "--", env=private_environment)
                        with (private_dir / "index").open("rb") as stream:
                            updated_index = stream.read(128 * 1024 * 1024 + 1)
                        if len(updated_index) > 128 * 1024 * 1024:
                            raise BureauPickupError("own-pr-convergence-native-index-bound")
                        check_index_lock()
                        if read_index()[0] != original_index:
                            raise BureauPickupError("own-pr-convergence-native-index-drift")
                        with os.fdopen(os.dup(lock_fd), "wb") as stream:
                            stream.write(updated_index)
                            stream.flush()
                            os.fchmod(stream.fileno(), index_mode)
                            # Only this successful, intentional mode change is
                            # allowed; the initial device/inode remain fixed.
                            expected_lock_mode = index_mode
                            os.fsync(stream.fileno())
                        check_index_lock()
                        # Persist the prepared target index's identity before
                        # dispatching the ref commit. If its result becomes
                        # uncertain, retain these exact bytes for reconciliation.
                        os.fsync(git_fd)
                        _write_bound_json(
                            _run_directory(intent["run_id"]) / "own-pr-convergence-prepared-index.json",
                            {
                                "schema_version": SCHEMA_VERSION,
                                "owner_id": attempt["owner_id"], "operation_id": attempt["operation_id"],
                                "git_dir": plan["preimage"]["physical_identity"][1],
                                "device": lock_stat.st_dev, "inode": lock_stat.st_ino,
                                "mode": expected_lock_mode,
                                "original_index_sha256": hashlib.sha256(original_index).hexdigest(),
                                "prepared_index_sha256": hashlib.sha256(updated_index).hexdigest(),
                                "prepared_index_bytes": len(updated_index),
                                "ref": ref, "old": old, "target": target,
                            },
                        )
                        check_index_lock()
                        # A failed write or acknowledgement does not establish
                        # that the ref commit did not happen.
                        ref_commit_started = True
                        transaction("commit", ack="commit")
                        process.stdin.close()
                        if process.wait(timeout=max(1, deadline - time.monotonic())) != 0:
                            raise BureauPickupError("own-pr-convergence-native-ref-exit")
                        if (
                            probe("symbolic-ref", "--quiet", "HEAD").strip() != ref.encode()
                            or probe("rev-parse", "--verify", ref).strip() != target.encode()
                        ):
                            raise BureauPickupError("own-pr-convergence-native-ref-postimage")
                        check_index_lock()
                        os.replace("index.lock", "index", src_dir_fd=git_fd, dst_dir_fd=git_fd)
                        lock_published = True
                        os.fsync(git_fd)
                    else:
                        transaction("abort", ack="abort")
            finally:
                try:
                    if process is not None:
                        # EOF aborts any uncommitted prepared transaction.
                        if process.stdin is not None and not process.stdin.closed:
                            process.stdin.close()
                        try:
                            process.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            cleanup_uncertain = True
                            process.kill()
                            process.wait(timeout=2)
                            raise BureauPickupError("own-pr-convergence-native-ref-cleanup-unknown")
                        if process.stdout is not None:
                            process.stdout.close()
                except BaseException:
                    cleanup_uncertain = True
                    raise
                finally:
                    try:
                        if not lock_published:
                            check_index_lock()
                            if not ref_commit_started:
                                os.unlink("index.lock", dir_fd=git_fd)
                            # After commit dispatch, never discard the prepared
                            # index on an uncertain or acknowledged ref effect.
                    except BaseException:
                        cleanup_uncertain = True
                        raise
                    finally:
                        os.close(lock_fd)
    except Exception as exc:
        if dispatched or cleanup_uncertain:
            # Unknown or interrupted effects retain their exact attempt marker.
            raise
        refusal = getattr(exc, "code", type(exc).__name__)

    if dispatched and (result.get("timed_out") is not False or result.get("returncode") is None):
        raise BureauPickupError("own-pr-convergence-native-exit-unknown")
    # A proven predispatch refusal must restore the exact attempt overlay
    # even if a foreign lock or checkout drift prevents terminal observation.
    # Retain the original leases and journal until the ordinary pending guard
    # can establish the clean preimage; never settle an uncertain Git effect.
    if not dispatched:
        cleanup = resources.complete_branch_mutation_attempt(lease)
    try:
        terminal = _own_pr_convergence_observe(plan)
        postimage = terminal["branch_preimage"]["preimage_sha256"]
        if (
            (not dispatched or terminal["state"] == "preimage")
            and (terminal["state"] != "preimage" or postimage != attempt["expected_preimage_sha256"])
        ):
            raise BureauPickupError("own-pr-convergence-native-terminal-drift")
    except Exception as exc:
        if not dispatched and cleanup.get("action") == "restored":
            raise BureauPickupError("own-pr-convergence-native-predispatch-failed",
                                    details={"cause_code": getattr(exc, "code", type(exc).__name__)}) from exc
        raise
    if dispatched:
        # Journal the terminal native observation before the cleanup CAS.
        # A lost cleanup response must not erase the only recovery authority.
        run_dir = _run_directory(intent["run_id"])
        marker = _read_bound_json(run_dir / OWN_PR_CONVERGENCE_INTENT_FILE,
                                  label="own-pr-convergence-intent")
        if marker.get("branch_attempt") != attempt:
            raise BureauPickupError("own-pr-convergence-terminal-attempt-drift")
        _write_bound_json(run_dir / OWN_PR_CONVERGENCE_TERMINAL_FILE, {
            "schema_version": SCHEMA_VERSION, "intent_sha256": _sha256(marker),
            "attempt_lease": lease, "terminal_readback": terminal,
        })
        cleanup = resources.complete_branch_mutation_attempt(lease)
    receipt = {
        **attempt, "kind": "grabowski_own_pr_convergence_native_receipt",
        "repository": str(path), "effect_attempted": dispatched,
        "dispatch_state": "terminal" if dispatched else "not-dispatched",
        "lease_origin": lease["lease_origin"], "lease_cleanup": cleanup,
        "attempt_binding_sha256": lease["attempt_binding_sha256"],
        "postimage_sha256": postimage, "error_type": refusal,
        "command_argv_sha256": result.get("argv_sha256"),
        "command_returncode": result.get("returncode"),
    }
    receipt["receipt_sha256"] = _sha256(receipt)
    return {**result, "branch_mutation": receipt}


def _own_pr_convergence_effect(
    intent: dict[str, Any], acquisition: dict[str, Any], run_dir: Path,
    *, request: dict[str, Any], registry_binding: RegistryBinding,
    attempt_lock_fd: int | None,
) -> None:
    plan = _own_pr_convergence_plan(intent)
    if plan is None:
        return
    if attempt_lock_fd is None:
        raise BureauPickupError("own-pr-convergence-attempt-lock-missing")
    attempt_lock = _own_pr_convergence_attempt_identity(run_dir, attempt_lock_fd)
    marker_path = run_dir / OWN_PR_CONVERGENCE_INTENT_FILE
    if os.path.lexists(marker_path):
        raise BureauPickupError("own-pr-convergence-existing-attempt-requires-readback",
                                details={"run_id": intent["run_id"]})
    # Any failure before the durable effect intent is a genuine no-effect
    # refusal. Check all original owner leases, not only the branch lease.
    try:
        prior = _bound_bureau_call(
            registry_binding,
            lambda: _coordination_status(
                plan["previous_run_id"], registry_root=request["registry_root"],
                coordination_root=request["coordination_root"],
            ),
        )
        prior_run = prior.get("run") if isinstance(prior, dict) else None
        if not isinstance(prior_run, dict) or any(
            prior_run.get(key) != value for key, value in {
                "run_id": plan["previous_run_id"], "task_id": intent["task_id"],
                "state": "failed", "workspace_path": plan["workspace_path"],
                "workspace_branch": plan["branch"],
                "envelope_sha256": plan["previous_envelope_sha256"],
            }.items()
        ):
            raise BureauPickupError("own-pr-convergence-prior-run-drift")
        _own_pr_convergence_pr_guard(plan)
        operator._require_operator_mutation(
            "git_cli", path=plan["workspace_path"], repo=plan["workspace_path"],
        )
        observed = _own_pr_convergence_observe(plan)
        if observed["state"] != "preimage":
            raise BureauPickupError("own-pr-convergence-preimage-changed")
        _assert_registry_binding(registry_binding)
        _own_pr_convergence_live_leases(
            intent, acquisition, minimum_seconds=OWN_PR_CONVERGENCE_TIMEOUT_SECONDS + 60,
        )
        if intent["expires_at_unix"] <= int(time.time()):
            raise BureauPickupError("own-pr-convergence-intent-expired")
        process_identity = _own_pr_convergence_process_identity()
    except Exception:
        # No Git mutation has been dispatched by this call. Never release
        # if another attempt has already journaled this same run.
        if not os.path.lexists(marker_path):
            _own_pr_convergence_release_unclaimed(intent, acquisition, run_dir)
        raise
    attempt = {
        "schema_version": 1, "owner_id": intent["lease_owner_id"],
        "operation_id": f"own-pr-convergence:{intent['run_id']}", "attempt_id": "fast-forward-1",
        "branch": plan["branch"],
        "expected_preimage_sha256": observed["branch_preimage"]["preimage_sha256"],
    }
    marker = {**plan, "acquisition_sha256": acquisition["acquisition_sha256"],
              "branch_attempt": attempt, "process_identity": process_identity,
              "attempt_lock": attempt_lock,
              "dispatch_nonce": os.urandom(16).hex()}
    marker_sha256 = _write_bound_json(marker_path, marker)
    result: dict[str, Any] | None = None
    terminal: dict[str, Any] | None = None
    error_type = None
    try:
        result = _own_pr_convergence_native_ff(plan, attempt, intent, acquisition)
        receipt = result.get("branch_mutation")
        if (
            isinstance(receipt, dict)
            and (receipt.get("effect_attempted") is True or (
                receipt.get("kind") == "grabowski_own_pr_convergence_native_receipt"
                and receipt.get("effect_attempted") is False
                and receipt.get("dispatch_state") == "not-dispatched"
            ))
            and receipt.get("repository") == plan["workspace_path"]
            and receipt.get("branch") == plan["branch"]
            and receipt.get("owner_id") == attempt["owner_id"]
            and receipt.get("operation_id") == attempt["operation_id"]
            and receipt.get("attempt_id") == attempt["attempt_id"]
            and receipt.get("expected_preimage_sha256") == attempt["expected_preimage_sha256"]
            and receipt.get("lease_origin") == "preexisting"
            and isinstance(receipt.get("lease_cleanup"), dict)
            and receipt["lease_cleanup"].get("action") == "restored"
            and isinstance(receipt.get("receipt_sha256"), str)
            and SHA256_RE.fullmatch(receipt["receipt_sha256"])
        ):
            terminal = _own_pr_convergence_observe(plan)
            _own_pr_convergence_live_leases(intent, acquisition, minimum_seconds=0)
            if (
                receipt.get("postimage_sha256") != terminal["branch_preimage"]["preimage_sha256"]
                or receipt.get("effect_attempted") is False and terminal["state"] != "preimage"
            ):
                terminal = None
            if (terminal is not None and terminal["state"] == "preimage" and
                    terminal["branch_preimage"]["preimage_sha256"] != attempt["expected_preimage_sha256"]):
                terminal = None
        # A terminal branch attempt with exact clean target readback is
        # sufficient even if its command response was an error. Never replay.
    except Exception as exc:
        error_type = getattr(exc, "code", type(exc).__name__)
        terminal = None
        if error_type == "own-pr-convergence-native-predispatch-failed":
            try:
                observed = _own_pr_convergence_observe(plan)
                _own_pr_convergence_live_leases(intent, acquisition, minimum_seconds=0)
                if (
                    observed["state"] == "preimage"
                    and observed["branch_preimage"]["preimage_sha256"]
                    == attempt["expected_preimage_sha256"]
                ):
                    terminal = observed
            except Exception:
                # No exact no-effect proof: retain the journal and leases.
                pass
    receipt = result.get("branch_mutation") if isinstance(result, dict) else None
    outcome = terminal["state"] if terminal is not None else "unknown"
    _write_bound_json(run_dir / OWN_PR_CONVERGENCE_RESULT_FILE, {
        "schema_version": SCHEMA_VERSION, "intent_sha256": marker_sha256,
        "outcome": outcome, "terminal_readback": terminal,
        "branch_receipt": receipt, "error_type": error_type,
    })
    if outcome == "target":
        return
    if outcome == "preimage":
        _own_pr_convergence_release_unclaimed(intent, acquisition, run_dir)
        raise BureauPickupError("own-pr-convergence-not-applied",
                                details={"run_id": intent["run_id"], "retryable_after_fresh_claim": True})
    raise BureauPickupError("own-pr-convergence-effect-recovery-required", details={
        "run_id": intent["run_id"], "journal": str(run_dir),
        "lease_retained": True, "retryable": False,
    })


def _commit_claim(
    intent: dict[str, Any], request: dict[str, Any], run_dir: Path
) -> dict[str, Any]:
    intent_path = run_dir / "intent.json"
    arguments = _bureau_arguments(
        "claim-commit",
        registry_root=request["registry_root"],
        coordination_root=request["coordination_root"],
    )
    arguments.extend(["--intent", str(intent_path)])
    if intent["required_resource_keys"]:
        lease_path = _lease_binding(intent, run_dir)
        arguments.extend(["--lease-binding", str(lease_path)])
    if request["create_workspace"]:
        arguments.append("--workspace")
    return bureau._invoke_bureau(
        arguments,
        timeout_seconds=CLAIM_PHASE_TIMEOUT_SECONDS,
        mutation=True,
        required_readback=[
            f"bureau_run:{intent['run_id']}",
            f"grabowski_leases:{intent['lease_owner_id']}",
        ],
    )


def _coordination_status(
    run_id: str, *, registry_root: str, coordination_root: str | None,
    activity_id: str | None = None,
) -> dict[str, Any]:
    arguments = [
        *_bureau_arguments(
            "claim-coordination-status",
            registry_root=registry_root,
            coordination_root=coordination_root,
        ),
        run_id,
    ]
    if activity_id is not None:
        arguments.extend(["--activity-id", activity_id])
    return bureau._invoke_bureau(arguments)


def _definitive_missing_run(
    payload: dict[str, Any], *, expected_run_id: str
) -> bool:
    if payload.get("status") == "coordinated" or payload.get("run") is not None:
        return False
    code = payload.get("code")
    if code in {"unknown-run", "state-error-unknown-run"}:
        return True
    if code != "state-error":
        return False
    detail = payload.get("detail")
    if not isinstance(detail, str) or RUN_ID_RE.fullmatch(expected_run_id) is None:
        return False
    match = re.fullmatch(
        r"unknown run (BUR-RUN-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{10})",
        detail.strip(),
    )
    return match is not None and match.group(1) == expected_run_id


def _pickup_lease_commit_precondition(
    intent: dict[str, Any],
    request: dict[str, Any],
    *,
    allow_unknown_run: bool,
    registry_binding: RegistryBinding | None = None,
):
    """Return the final read-only Bureau authority check for one lease writer."""

    def check() -> None:
        def read_status() -> dict[str, Any]:
            return _coordination_status(
                intent["run_id"],
                registry_root=request["registry_root"],
                coordination_root=request["coordination_root"],
            )

        payload = (
            read_status()
            if registry_binding is None
            else _bound_bureau_call(registry_binding, read_status)
        )
        if not isinstance(payload, dict):
            raise BureauPickupError("pickup-lease-authority-readback-invalid")
        if _definitive_missing_run(payload, expected_run_id=intent["run_id"]):
            if allow_unknown_run:
                return
            raise BureauPickupError("pickup-lease-authority-run-missing")
        if payload.get("status") != "coordinated":
            raise BureauPickupError(
                "pickup-lease-authority-unavailable",
                details={
                    "status": payload.get("status"),
                    "code": payload.get("code"),
                },
            )
        run = payload.get("run")
        if not isinstance(run, dict):
            raise BureauPickupError("pickup-lease-authority-run-missing")
        expected = {
            "run_id": intent["run_id"],
            "task_id": intent["task_id"],
            "worker_id": intent["worker_id"],
        }
        mismatches = {
            key: {"expected": value, "observed": run.get(key)}
            for key, value in expected.items()
            if run.get(key) != value
        }
        if mismatches:
            raise BureauPickupError(
                "pickup-lease-authority-identity-drift",
                details={"mismatches": mismatches},
            )
        if payload.get("claim_intent_sha256") != intent["intent_sha256"]:
            raise BureauPickupError("pickup-lease-authority-intent-drift")
        state = run.get("state")
        if state in TERMINAL_EXECUTION_STATES:
            raise BureauPickupError(
                "pickup-lease-authority-terminal",
                details={"state": state, "error": run.get("error")},
            )
        if state not in ACTIVE_EXECUTION_STATES or run.get("error") is not None:
            raise BureauPickupError(
                "pickup-lease-authority-not-active",
                details={"state": state, "error": run.get("error")},
            )

    return check


def _validate_claim_readback(
    payload: dict[str, Any],
    intent: dict[str, Any],
    acquisition: dict[str, Any],
) -> dict[str, Any]:
    if payload.get("status") != "coordinated":
        raise BureauPickupError(
            "claim-readback-not-coordinated",
            details={"status": payload.get("status")},
        )
    run = payload.get("run")
    if not isinstance(run, dict):
        raise BureauPickupError("claim-readback-run-missing")
    expected_run = {
        "run_id": intent["run_id"],
        "task_id": intent["task_id"],
        "worker_id": intent["worker_id"],
    }
    mismatches = {
        key: {"expected": expected, "observed": run.get(key)}
        for key, expected in expected_run.items()
        if run.get(key) != expected
    }
    if mismatches:
        raise BureauPickupError(
            "claim-readback-run-binding-mismatch", details={"mismatches": mismatches}
        )
    if payload.get("claim_intent_sha256") != intent["intent_sha256"]:
        raise BureauPickupError("claim-readback-intent-mismatch")
    expected_acquisition = {
        "run_id": intent["run_id"],
        "task_id": intent["task_id"],
        "owner_id": intent["lease_owner_id"],
        "claim_intent_sha256": intent["intent_sha256"],
        "resource_keys": intent["required_resource_keys"],
    }
    acquisition_mismatches = {
        key: {"expected": expected, "observed": acquisition.get(key)}
        for key, expected in expected_acquisition.items()
        if acquisition.get(key) != expected
    }
    if acquisition_mismatches:
        raise BureauPickupError(
            "claim-readback-acquisition-binding-mismatch",
            details={"mismatches": acquisition_mismatches},
        )
    expected_keys = intent["required_resource_keys"]
    release = payload.get("release")
    if not isinstance(release, dict):
        raise BureauPickupError("claim-readback-release-missing")
    release_mismatches = {}
    expected_required = bool(expected_keys)
    if release.get("required") is not expected_required:
        release_mismatches["required"] = {
            "expected": expected_required,
            "observed": release.get("required"),
        }
    expected_release = {
        "owner_id": intent["lease_owner_id"],
        "resource_keys": expected_keys,
        "claim_intent_sha256": intent["intent_sha256"],
    }
    release_mismatches.update(
        {
            key: {"expected": expected, "observed": release.get(key)}
            for key, expected in expected_release.items()
            if release.get(key) != expected
        }
    )
    if release_mismatches:
        raise BureauPickupError(
            "claim-readback-release-binding-mismatch",
            details={"mismatches": release_mismatches},
        )
    if payload.get("blocking") is not False:
        raise BureauPickupError(
            "claim-readback-blocking-or-incomplete",
            details={"blocking": payload.get("blocking")},
        )
    return run


def _recover_after_commit(
    intent: dict[str, Any],
    acquisition: dict[str, Any],
    run_dir: Path,
    *,
    registry_root: str,
    coordination_root: str,
    registry_binding: dict[str, Any],
) -> dict[str, Any]:
    try:
        status = _bound_bureau_call(
            registry_binding,
            lambda: _coordination_status(
                intent["run_id"],
                registry_root=registry_root,
                coordination_root=coordination_root,
            ),
        )
        _write_bound_json(run_dir / "commit-readback.json", status)
    except Exception as exc:
        failure = {
            "status": "recovery-required",
            "readback_error_type": type(exc).__name__,
            "readback_error_code": (
                exc.code if isinstance(exc, BureauPickupError) else None
            ),
            "lease_owner_id": intent["lease_owner_id"],
            "resource_keys": intent["required_resource_keys"],
            "does_not_establish": [
                "a bound Bureau run",
                "permission to release leases",
                "safe retry without another readback",
            ],
        }
        try:
            _write_bound_json(run_dir / "commit-readback-failure.json", failure)
        except Exception:
            pass
        return failure
    if _definitive_missing_run(status, expected_run_id=intent["run_id"]):
        return {
            "status": "commit-not-applied",
            "coordination": status,
            "compensation": _compensate_acquisitions(
                intent["lease_owner_id"], acquisition["groups"], run_dir
            ),
        }
    try:
        run = _validate_claim_readback(status, intent, acquisition)
    except BureauPickupError as exc:
        failure = {
            "status": "recovery-required",
            "readback_error_type": type(exc).__name__,
            "readback_error_code": exc.code,
            "lease_owner_id": intent["lease_owner_id"],
            "resource_keys": intent["required_resource_keys"],
            "does_not_establish": [
                "a bound Bureau run",
                "permission to release leases",
                "safe retry without another readback",
            ],
        }
        _write_bound_json(run_dir / "commit-readback-failure.json", failure)
        return failure
    return {
        "status": "recovered",
        "run": run,
        "coordination": status,
        "coordination_sha256": _sha256(status),
        "acquisition": acquisition,
    }


def _lease_snapshot(value: dict[str, Any]) -> dict[str, Any]:
    # Resource CAS mutation helpers accept exactly the canonical lease snapshot
    # fields.  reclaimed_from_owner is historical provenance, not lease identity
    # for renew/rebind CAS.
    return {key: value[key] for key in LEASE_IDENTITY_FIELDS}


def _owner_lease_matches_snapshot(
    expected: dict[str, Any], observed: dict[str, Any]
) -> bool:
    """Exact owner-lease identity vs stored snapshot; missing leases are caller-handled."""
    for field in LEASE_IDENTITY_FIELDS:
        if expected.get(field) != observed.get(field):
            return False
    if "reclaimed_from_owner" in expected or "reclaimed_from_owner" in observed:
        if expected.get("reclaimed_from_owner") != observed.get("reclaimed_from_owner"):
            return False
    return True


def _owner_lease_matches_terminal_lineage(
    expected: dict[str, Any], observed: dict[str, Any]
) -> bool:
    """Bind terminal release to owner lineage while allowing valid renewal/reacquire."""
    return all(
        expected.get(field) == observed.get(field)
        for field in ("resource_key", "owner_id", "metadata_sha256")
    )


def _lease_timestamp(value: dict[str, Any], field: str) -> int | None:
    timestamp = value.get(field)
    if not isinstance(timestamp, int) or isinstance(timestamp, bool):
        return None
    return timestamp


def _foreign_lease_is_strict_successor(
    expected: dict[str, Any], observed: dict[str, Any]
) -> bool:
    """Prove that a foreign lease began strictly after the stored owner lease expired."""
    if expected.get("resource_key") != observed.get("resource_key"):
        return False
    expected_owner = expected.get("owner_id")
    observed_owner = observed.get("owner_id")
    if (
        not isinstance(expected_owner, str)
        or not expected_owner
        or not isinstance(observed_owner, str)
        or not observed_owner
        or observed_owner == expected_owner
    ):
        return False
    expected_acquired = _lease_timestamp(expected, "acquired_at_unix")
    expected_updated = _lease_timestamp(expected, "updated_at_unix")
    expected_expires = _lease_timestamp(expected, "expires_at_unix")
    observed_acquired = _lease_timestamp(observed, "acquired_at_unix")
    observed_updated = _lease_timestamp(observed, "updated_at_unix")
    observed_expires = _lease_timestamp(observed, "expires_at_unix")
    if None in {
        expected_acquired,
        expected_updated,
        expected_expires,
        observed_acquired,
        observed_updated,
        observed_expires,
    }:
        return False
    assert expected_acquired is not None
    assert expected_updated is not None
    assert expected_expires is not None
    assert observed_acquired is not None
    assert observed_updated is not None
    assert observed_expires is not None
    if (
        expected_updated < expected_acquired
        or expected_updated >= expected_expires
        or expected_expires <= expected_acquired
    ):
        return False
    if (
        observed_updated < observed_acquired
        or observed_updated >= observed_expires
        or observed_expires <= observed_acquired
    ):
        return False
    return observed_acquired > expected_expires

def _journal_run_ids() -> list[str]:
    root = _absolute_path(STATE_ROOT)
    parent_descriptor = _open_existing_directory_chain(
        root.parent, label="pickup-state-parent"
    )
    root_descriptor = runs_descriptor = -1
    try:
        try:
            root_path, root_descriptor = _open_or_create_private_child(
                parent_descriptor,
                root.parent,
                root.name,
                label="pickup-root",
                create=False,
            )
            runs_path, runs_descriptor = _open_or_create_private_child(
                root_descriptor,
                root_path,
                "runs",
                label="pickup-runs",
                create=False,
            )
        except BureauPickupError as exc:
            if exc.code in {
                "pickup-root-directory-missing",
                "pickup-runs-directory-missing",
            }:
                return []
            raise
        _assert_private_directory_binding(root_descriptor, root_path, label="pickup-root")
        _assert_private_directory_binding(runs_descriptor, runs_path, label="pickup-runs")
        names = os.listdir(runs_descriptor)
        if len(names) > MAX_JOURNAL_REPLAY_RUNS:
            raise BureauPickupError(
                "existing-assignment-journal-scan-too-large",
                details={"limit": MAX_JOURNAL_REPLAY_RUNS, "observed": len(names)},
            )
        return sorted(
            (name for name in names if RUN_ID_RE.fullmatch(name) is not None),
            reverse=True,
        )
    finally:
        os.close(parent_descriptor)
        if root_descriptor >= 0:
            os.close(root_descriptor)
        if runs_descriptor >= 0:
            os.close(runs_descriptor)


def _claim_rejection_allows_journal_replay(
    error: BureauPickupError, request: dict[str, Any]
) -> bool:
    if error.code in {
        "claim-intent-runtime-drift-blocked",
        "claim-intent-stale-runtime-blocked",
    }:
        return True
    if error.code != "claim-intent-state-error":
        return False
    detail = error.details.get("detail")
    if not isinstance(detail, str):
        return False
    prefix = f"request binding mismatch for existing assignment {request['task_id']}: "
    if not detail.startswith(prefix):
        return False
    digests = detail[len(prefix) :]
    match = re.fullmatch(
        r"expected=([0-9a-f]{64}) actual=([0-9a-f]{64})", digests
    )
    return match is not None and match.group(1) != match.group(2)


def _journaled_existing_assignment_after_claim_rejection(
    request: dict[str, Any],
    registry_binding: RegistryBinding,
) -> tuple[dict[str, Any], RegistryBinding, dict[str, Any], dict[str, Any]] | None:
    if not registry_binding["explicit"]:
        return None
    candidates: list[
        tuple[dict[str, Any], RegistryBinding, dict[str, Any], dict[str, Any], Path]
    ] = []
    for run_id in _journal_run_ids():
        run_dir = _absolute_path(STATE_ROOT) / "runs" / run_id
        try:
            stored_payload = _read_bound_json(run_dir / "request.json", label="request")
        except BureauPickupError as exc:
            if exc.code.startswith("request-"):
                continue
            raise
        stored_payload = dict(stored_payload)
        binding_marker = _normalize_registry_binding_marker(
            stored_payload.pop("registry_binding_sha256", None)
        )
        if "coordination_root" not in stored_payload:
            if Path(request["coordination_root"]) != _legacy_coordination_root():
                continue
            stored_payload["coordination_root"] = request["coordination_root"]
        if "registry_root" in stored_payload:
            try:
                _normalize_registry_root(stored_payload["registry_root"])
            except ValueError as exc:
                if isinstance(exc.__cause__, (FileNotFoundError, NotADirectoryError)):
                    continue
                raise
        stored_request = _normalize_request(
            stored_payload, allow_internal_bindings=True
        )
        if stored_request != request:
            continue
        stored_binding = _read_journal_registry_binding(
            run_dir,
            stored_request["registry_root"],
            expected_sha256=binding_marker,
        )
        if stored_binding["identity"] != registry_binding["identity"]:
            raise BureauPickupError(
                "existing-assignment-registry-binding-mismatch",
                details={"run_id": run_id},
            )
        intent = _scope_document(run_dir, "intent")
        synthetic = {
            "status": "existing-assignment",
            "run": {"run_id": run_id, "state": "assigned"},
            "envelope": {"claim_intent": intent},
        }
        validated_intent, _existing = _intent_identity(
            synthetic, stored_request
        )
        if validated_intent["run_id"] != run_id:
            raise BureauPickupError("existing-assignment-journal-run-mismatch")
        acquisition = _scope_document(run_dir, "acquisition")
        _validate_acquisition(acquisition)
        if acquisition.get("claim_intent_sha256") != intent["intent_sha256"]:
            raise BureauPickupError("existing-assignment-acquisition-mismatch")
        candidates.append(
            (synthetic, stored_binding, stored_request, acquisition, run_dir)
        )
    if not candidates:
        return None
    if len(candidates) != 1:
        raise BureauPickupError(
            "existing-assignment-journal-ambiguous",
            details={
                "task_id": request["task_id"],
                "worker_id": request["worker_id"],
                "candidate_run_ids": [item[0]["run"]["run_id"] for item in candidates],
            },
        )
    synthetic, stored_binding, stored_request, acquisition, _run_dir = candidates[0]
    intent = synthetic["envelope"]["claim_intent"]
    coordination = _bound_bureau_call(
        stored_binding,
        lambda: _coordination_status(
            intent["run_id"],
            registry_root=stored_request["registry_root"],
            coordination_root=stored_request["coordination_root"],
        ),
    )
    try:
        _validate_claim_readback(coordination, intent, acquisition)
    except BureauPickupError as exc:
        if exc.code != "claim-readback-blocking-or-incomplete":
            raise
    run = coordination.get("run")
    if not isinstance(run, dict):
        raise BureauPickupError("claim-readback-run-missing")
    synthetic["status"] = (
        "existing-assignment"
        if run.get("state") in {"assigned", "running", "verifying"}
        else "existing-terminal"
    )
    synthetic["run"] = run
    return synthetic, stored_binding, stored_request, coordination



def _request_without_registry_root(request: dict[str, Any]) -> dict[str, Any]:
    payload = dict(request)
    payload.pop("registry_root", None)
    return payload


def _registry_json(path: Path, *, label: str) -> dict[str, Any]:
    try:
        snapshot = bureau._read_regular_file_snapshot(
            path, label=label, max_bytes=MAX_REQUEST_BYTES
        )
    except (OSError, RuntimeError) as exc:
        raise BureauPickupError(
            f"{label}-read-failed", details=_runtime_error_details(exc, path=str(path))
        ) from None
    try:
        value = json.loads(snapshot.raw)
    except json.JSONDecodeError:
        raise BureauPickupError(f"{label}-invalid") from None
    if not isinstance(value, dict):
        raise BureauPickupError(f"{label}-invalid")
    return value


def _registry_successor_proof(
    stored_binding: RegistryBinding, current_binding: RegistryBinding
) -> dict[str, Any]:
    stored = _validate_registry_binding_identity(stored_binding["identity"])
    current = _validate_registry_binding_identity(current_binding["identity"])
    if (
        stored.get("kind") != "canonical-registry-binding"
        or current.get("kind") != "canonical-registry-binding"
    ):
        raise BureauPickupError("orphan-recovery-requires-canonical-registry")
    before = stored["source_commit"]
    after = current["source_commit"]
    if before != after:
        lines = bureau._git_identity_lines(
            bureau_leases.BUREAU_REPOSITORY_ROOT,
            "merge-base",
            "--is-ancestor",
            before,
            after,
        )
        if lines is None:
            raise BureauPickupError(
                "orphan-recovery-registry-source-not-ancestor",
                details={"stored_source_commit": before, "current_source_commit": after,
                },
            )
    return {
        "repository": str(bureau_leases.BUREAU_REPOSITORY_ROOT),
        "stored_source_commit": before,
        "current_source_commit": after,
        "stored_registry_binding_sha256": stored["binding_sha256"],
        "current_registry_binding_sha256": current["binding_sha256"],
        "ancestor_proven": True,
    }


def _authoritative_task_spec_for_recovery(
    registry_task: dict[str, Any] | None,
    *,
    task_id: str,
    coordination_root: str | None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    if coordination_root is None:
        if registry_task is None:
            raise BureauPickupError(
                "orphan-recovery-task-missing", details={"task_id": task_id}
            )
        return registry_task, {"kind": "legacy-git-bootstrap", "revision": None}
    state_root = Path(coordination_root)
    state_db = state_root / "bureau.sqlite3"
    try:
        metadata = os.lstat(state_db)
    except FileNotFoundError:
        raise BureauPickupError(
            "orphan-recovery-state-db-missing", details={"path": str(state_db)}
        ) from None
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise BureauPickupError(
            "orphan-recovery-state-db-unsafe", details={"path": str(state_db)}
        )
    try:
        connection = sqlite3.connect(
            f"file:{state_db}?mode=ro", uri=True, timeout=5
        )
        connection.row_factory = sqlite3.Row
        try:
            tables = {
                str(row[0])
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' "
                    "AND name IN ('task_specs','task_spec_revisions')"
                )
            }
            if tables != {"task_specs", "task_spec_revisions"}:
                raise BureauPickupError("orphan-recovery-task-spec-schema-drift")
            count = int(connection.execute("SELECT COUNT(*) FROM task_specs").fetchone()[0])
            if count == 0:
                if registry_task is None:
                    raise BureauPickupError(
                        "orphan-recovery-task-missing", details={"task_id": task_id}
                    )
                return registry_task, {
                    "kind": "legacy-git-bootstrap",
                    "revision": None,
                }
            row = connection.execute(
                "SELECT p.current_revision AS current_revision, "
                "p.spec_sha256 AS pointer_sha256, "
                "r.revision AS revision, r.parent_revision AS parent_revision, "
                "r.spec_sha256 AS revision_sha256, r.spec_json AS spec_json "
                "FROM task_specs p JOIN task_spec_revisions r "
                "ON r.task_id=p.task_id AND r.revision=p.current_revision "
                "WHERE p.task_id=?",
                (task_id,),
            ).fetchone()
        finally:
            connection.close()
    except BureauPickupError:
        raise
    except (sqlite3.Error, OSError, ValueError, TypeError) as exc:
        raise BureauPickupError(
            "orphan-recovery-task-spec-read-failed",
            details={"path": str(state_db), "error_type": type(exc).__name__},
        ) from exc
    if row is None:
        raise BureauPickupError(
            "orphan-recovery-authoritative-task-missing",
            details={"task_id": task_id},
        )
    revision = int(row["revision"])
    current_revision = int(row["current_revision"])
    parent = row["parent_revision"]
    parent_revision = None if parent is None else int(parent)
    pointer_sha256 = row["pointer_sha256"]
    revision_sha256 = row["revision_sha256"]
    if (
        revision < 1
        or current_revision != revision
        or parent_revision != (None if revision == 1 else revision - 1)
        or not isinstance(pointer_sha256, str)
        or SHA256_RE.fullmatch(pointer_sha256) is None
        or pointer_sha256 != revision_sha256
    ):
        raise BureauPickupError("orphan-recovery-task-spec-pointer-drift")
    try:
        spec = json.loads(str(row["spec_json"]))
    except (TypeError, json.JSONDecodeError) as exc:
        raise BureauPickupError("orphan-recovery-task-spec-json-invalid") from exc
    if not isinstance(spec, dict) or spec.get("id") != task_id:
        raise BureauPickupError("orphan-recovery-task-spec-id-drift")
    if _sha256(spec) != revision_sha256:
        raise BureauPickupError("orphan-recovery-task-spec-digest-drift")
    return spec, {
        "kind": "bureau-state-store-task-specs",
        "revision": revision,
        "spec_sha256": revision_sha256,
        "state_db": str(state_db),
    }


def _task_spec_revision_sha256(task: dict[str, Any]) -> str:
    revision = json.loads(json.dumps(task))
    revision.pop("state", None)
    metadata = revision.get("metadata")
    if isinstance(metadata, dict):
        metadata.pop("verification", None)
        if not metadata:
            revision.pop("metadata", None)
    return _sha256(revision)


def _file_successor_proof(directory, intent, task, authority, *, active=False):
    """Constrain an additive preview. Only Bureau can issue the successor."""
    # An active parent may have an exact same-scope confirmation.
    # Bureau revalidates the parent and reviewed publication before any lease effect.
    commit = _read_bound_json(directory / "commit-result.json", label="commit-result")
    before = commit["envelope"].get("task")
    if (
        not isinstance(before, dict) or before.get("id") != intent["task_id"]
        or _task_spec_revision_sha256(before) != intent["task_sha256"]
        or intent.get("operator_approval", {}).get("active_scope_amendment")
        or (_has_scope_link(intent) and not (
            active and intent["operator_approval"]["orphan_scope_amendment"].get("same_scope") is True
            and intent["operator_approval"]["orphan_scope_amendment"].get("added_resource_keys") == []
            and _scope_document(directory, "intent") == intent
        ))
        or authority.get("kind") != "bureau-state-store-task-specs"
        or authority["revision"] < 2
    ):
        raise BureauPickupError("orphan-recovery-task-drift")
    old = before.get("execution", {}).get("grabowski_resources")
    new = task.get("execution", {}).get("grabowski_resources")
    repo = before.get("execution", {}).get("working_repository")
    if (
        not isinstance(old, list) or not old or not isinstance(new, list)
        or not isinstance(repo, str) or not Path(repo).is_absolute() or repo == "/"
        or repo != (intent.get("workspace") or {}).get("repository")
        or len(new) != len(old) + 1 or new[:-1] != old
        or any(not isinstance(k, str) or not k.startswith(f"path:{repo}/")
               or str(Path(k[5:])) != k[5:] or ".." in Path(k[5:]).parts
               or ".git" in Path(k[5:]).parts for k in new)
        or len(set(new)) != len(new) or sorted(old) != intent["required_resource_keys"]
    ):
        raise BureauPickupError("orphan-recovery-task-drift")
    prior, revised = json.loads(json.dumps([before, task]))
    revised["execution"]["grabowski_resources"] = old
    for spec in (prior, revised):
        if isinstance(spec.get("metadata"), dict):
            spec["metadata"].pop("operator_intake", None)
    if _task_spec_revision_sha256(prior) != _task_spec_revision_sha256(revised):
        raise BureauPickupError("orphan-recovery-task-drift")
    return {
        "task_sha256": _task_spec_revision_sha256(task),
        "previous_spec_sha256": _sha256(before), "task_revision": authority["revision"],
        "added_resource_keys": new[-1:], "required_resource_keys": sorted(new),
    }


def _current_registry_revision_proof(
    current_binding: RegistryBinding,
    intent: dict[str, Any],
    *,
    coordination_root: str | None = None,
    successor_dir: Path | None = None,
    active: bool = False,
) -> dict[str, Any]:
    identity = _validate_registry_binding_identity(current_binding["identity"])
    if identity.get("kind") != "canonical-registry-binding":
        raise BureauPickupError("orphan-recovery-requires-canonical-registry")
    task_id = intent["task_id"]
    root = Path(identity["registry_root"])
    task_path = root / "registry" / "tasks" / f"{task_id}.json"
    registry_task = None
    if os.path.lexists(task_path):
        registry_task = _registry_json(
            task_path,
            label="orphan-recovery-task",
        )
        if registry_task.get("id") != task_id:
            raise BureauPickupError("orphan-recovery-task-id-drift")
    task, task_authority = _authoritative_task_spec_for_recovery(
        registry_task, task_id=task_id, coordination_root=coordination_root
    )
    task_sha256 = _task_spec_revision_sha256(task)
    initiative_id = task.get("initiative")
    if (
        not isinstance(initiative_id, str)
        or TASK_ID_RE.fullmatch(initiative_id) is None
    ):
        raise BureauPickupError("orphan-recovery-initiative-invalid")
    initiative = _registry_json(
        root / "registry" / "initiatives" / f"{initiative_id}.json",
        label="orphan-recovery-initiative",
    )
    if initiative.get("id") != initiative_id:
        raise BureauPickupError("orphan-recovery-initiative-id-drift")
    plan = initiative.get("current_plan") or {}
    if not isinstance(plan, dict):
        raise BureauPickupError("orphan-recovery-plan-invalid")
    plan_sha256 = _sha256(plan)
    addition = None
    if task_sha256 != intent.get("task_sha256") and successor_dir is not None:
        addition = _file_successor_proof(successor_dir, intent, task, task_authority, active=active)
        # CAS still addresses the original run, not the new TaskSpec.
        task_sha256 = intent["task_sha256"]
    if task_sha256 != intent.get("task_sha256"):
        raise BureauPickupError(
            "orphan-recovery-task-drift",
            details={
                "expected_task_sha256": intent.get("task_sha256"),
                "observed_task_sha256": task_sha256,
            },
        )
    if plan_sha256 != intent.get("plan_sha256"):
        raise BureauPickupError(
            "orphan-recovery-plan-drift",
            details={
                "expected_plan_sha256": intent.get("plan_sha256"),
                "observed_plan_sha256": plan_sha256,
            },
        )
    task_state = task.get("state")
    if not isinstance(task_state, str) or not task_state:
        raise BureauPickupError("orphan-recovery-task-state-invalid")
    if task_state in TERMINAL_BUREAU_TASK_STATES:
        raise BureauPickupError(
            "orphan-recovery-task-terminal",
            details={"task_id": task_id, "task_state": task_state},
        )
    return {
        "task_id": task_id,
        "initiative_id": initiative_id,
        "task_sha256": task_sha256,
        "plan_sha256": plan_sha256,
        "task_state": task_state,
        "task_authority": task_authority,
        **({"file_successor": addition} if addition else {}),
    }


def _journal_run_identity(run_dir: Path, intent: dict[str, Any]) -> dict[str, Any]:
    committed = _read_bound_json(run_dir / "commit-result.json", label="commit-result")
    envelope = committed.get("envelope")
    run = committed.get("run")
    if not isinstance(envelope, dict) or not isinstance(run, dict):
        raise BureauPickupError("orphan-recovery-journal-commit-invalid")
    envelope_sha256 = _sha256(envelope)
    if _has_scope_link(intent):
        confirmed = _scope_confirmation(run_dir, envelope_sha256)
        if confirmed is None or confirmed["intent"] != intent:
            raise BureauPickupError("orphan-scope-journal-drift")
        envelope_sha256 = confirmed["envelope_sha256"]
        # Verify the root against its own commit. A reviewed amendment may
        # legitimately change the task hash but never the run or plan.
        if run.get("task_sha256") != envelope["claim_intent"]["task_sha256"]:
            raise BureauPickupError("orphan-scope-journal-drift")
        run = {**run, "task_sha256": intent["task_sha256"]}
    workspace = intent.get("workspace")
    expected = {
        "run_id": intent["run_id"],
        "task_id": intent["task_id"],
        "worker_id": intent["worker_id"],
        "task_sha256": intent["task_sha256"],
        "plan_sha256": intent["plan_sha256"],
        "workspace_path": workspace.get("workspace_path") if isinstance(workspace, dict) else None,
        "workspace_branch": workspace.get("workspace_branch") if isinstance(workspace, dict) else None,
    }
    mismatches = {
        key: {"expected": value, "observed": run.get(key)}
        for key, value in expected.items()
        if run.get(key) != value
    }
    if mismatches:
        raise BureauPickupError(
            "orphan-recovery-journal-run-drift", details={"mismatches": mismatches}
        )
    attempt = run.get("attempt")
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
        raise BureauPickupError("orphan-recovery-journal-attempt-invalid")
    return {
        **expected,
        "attempt": attempt,
        "envelope_sha256": envelope_sha256,
    }


def _validate_recoverable_orphan(
    coordination: dict[str, Any],
    intent: dict[str, Any],
    acquisition: dict[str, Any],
    journal_identity: dict[str, Any],
) -> dict[str, Any]:
    if coordination.get("status") != "coordinated":
        raise BureauPickupError(
            "orphan-recovery-coordination-unavailable",
            details={"status": coordination.get("status"), "code": coordination.get("code"),
            },
        )
    run = coordination.get("run")
    if not isinstance(run, dict):
        raise BureauPickupError("orphan-recovery-run-missing")
    expected = {
        key: journal_identity[key]
        for key in (
            "run_id",
            "task_id",
            "worker_id",
            "task_sha256",
            "plan_sha256",
            "envelope_sha256",
            "attempt",
            "workspace_path",
            "workspace_branch",
        )
    }
    mismatches = {
        key: {"expected": value, "observed": run.get(key)}
        for key, value in expected.items()
        if run.get(key) != value
    }
    if mismatches:
        raise BureauPickupError(
            "orphan-recovery-run-identity-drift", details={"mismatches": mismatches}
        )
    if run.get("state") != "orphaned" or run.get("error") != ORPHAN_RESUME_ERROR:
        raise BureauPickupError(
            "orphan-recovery-run-not-eligible",
            details={"state": run.get("state"), "error": run.get("error")},
        )
    if any(
        run.get(field) is not None
        for field in (
            "external_system",
            "external_id",
            "external_state",
            "external_observed_at",
        )
    ):
        raise BureauPickupError("orphan-recovery-external-binding-present")
    reservations = run.get("reservations")
    if reservations not in (None, []):
        raise BureauPickupError("orphan-recovery-reservations-present")
    if coordination.get("claim_intent_sha256") != intent["intent_sha256"]:
        raise BureauPickupError("orphan-recovery-intent-drift")
    release = coordination.get("release")
    if not isinstance(release, dict):
        raise BureauPickupError("orphan-recovery-release-binding-missing")
    expected_release = {
        "owner_id": intent["lease_owner_id"],
        "resource_keys": intent["required_resource_keys"],
        "claim_intent_sha256": intent["intent_sha256"],
    }
    if any(release.get(key) != value for key, value in expected_release.items()):
        raise BureauPickupError("orphan-recovery-release-binding-drift")
    if (
        acquisition.get("run_id") != intent["run_id"]
        or acquisition.get("task_id") != intent["task_id"]
    ):
        raise BureauPickupError("orphan-recovery-acquisition-run-drift")
    if (
        acquisition.get("owner_id") != intent["lease_owner_id"]
        or acquisition.get("claim_intent_sha256") != intent["intent_sha256"]
    ):
        raise BureauPickupError("orphan-recovery-acquisition-owner-drift")
    return run


def _compensated_unapplied_journal(
    run_dir: Path,
    intent: dict[str, Any],
    acquisition: dict[str, Any],
    request: dict[str, Any],
    current_binding: RegistryBinding,
) -> bool:
    """Recognize a fully compensated non-commit, never an unbound live run."""
    commit = _read_bound_json(run_dir / "commit-result.json", label="commit-result")
    if (
        commit.get("status") in {"claimed", "existing-assignment", "existing-terminal"}
        or commit.get("run") is not None
        or commit.get("envelope") is not None
    ):
        return False
    _validate_acquisition(acquisition)
    expected = {
        "run_id": intent["run_id"], "task_id": intent["task_id"],
        "owner_id": intent["lease_owner_id"],
        "claim_intent_sha256": intent["intent_sha256"],
        "resource_keys": intent["required_resource_keys"],
    }
    if any(acquisition.get(key) != value for key, value in expected.items()):
        return False
    # The historical failure alone is insufficient; require original missing-run
    # evidence (or an explicitly pre-effect refusal), compensation, and live readback.
    if not (commit.get("effect_started") is False and commit.get("ambiguity") is not True):
        try:
            prior = _read_bound_json(run_dir / "commit-readback.json", label="commit-readback")
        except BureauPickupError:
            return False
        if not _definitive_missing_run(prior, expected_run_id=intent["run_id"]):
            return False
    keys = intent["required_resource_keys"]
    if keys:
        try:
            compensation = _read_bound_json(run_dir / "compensation.json", label="compensation")
        except BureauPickupError:
            return False
        result = compensation.get("result")
        if (
            compensation.get("required") is not True
            or compensation.get("status") != "released"
            or not isinstance(result, dict)
            or result.get("owner_id") != intent["lease_owner_id"]
            or result.get("force") is not False
        ):
            return False
        acquired = acquisition.get("leases")
        released = result.get("released")
        if not isinstance(acquired, list) or not isinstance(released, list):
            return False
        if not all(isinstance(x, dict) and isinstance(x.get("resource_key"), str)
                   for x in acquired + released):
            return False
        old = {x["resource_key"]: x for x in acquired}
        done = {x["resource_key"]: x for x in released}
        if (len(old) != len(acquired) or len(done) != len(released)
                or sorted(old) != keys or sorted(done) != keys):
            return False
        if not all(old[k].get("owner_id") == intent["lease_owner_id"]
                   and _owner_lease_matches_snapshot(old[k], done[k]) for k in keys):
            return False
        for key in keys:
            live = resources.inspect_resource(key)
            if live is not None and live.get("owner_id") == intent["lease_owner_id"]:
                return False
    fresh = _bound_bureau_call(
        current_binding,
        lambda: _coordination_status(
            intent["run_id"], registry_root=request["registry_root"],
            coordination_root=request["coordination_root"],
        ),
    )
    return isinstance(fresh, dict) and _definitive_missing_run(
        fresh, expected_run_id=intent["run_id"]
    )


def _completed_orphan_reconciliation(
    run_dir: Path,
    coordination: dict[str, Any],
    intent: dict[str, Any],
    acquisition: dict[str, Any],
    journal_identity: dict[str, Any],
    stored_binding: RegistryBinding,
) -> bool:
    """Distinguish a released terminal orphan from a resumable assignment."""
    terminal_present = os.path.lexists(run_dir / "terminal-readback.json")
    release_present = os.path.lexists(run_dir / "release-result.json")
    try:
        receipt = _read_bound_json(
            run_dir / "orphan-reconcile.json", label="orphan-reconcile"
        )
    except BureauPickupError as exc:
        if exc.code != "orphan-reconcile-missing":
            raise
        # Public terminal release is independently valid. Do not require an
        # orphan-reconcile receipt from a different operation.
        if any(os.path.lexists(run_dir / name) for name in (
            "orphan-pre-effect.json", "orphan-fail-result.json",
        )) or any(
            child
            for pattern in ("orphan-pre-effect-retry-*.json", "orphan-fail-unknown*.json")
            for child in run_dir.glob(pattern)
        ):
            raise BureauPickupError("orphan-reconciliation-incomplete")
        if not terminal_present and not release_present:
            return False
        if not terminal_present or not release_present:
            raise BureauPickupError("orphan-reconciliation-incomplete")
        receipt = None

    terminal = _read_bound_json(
        run_dir / "terminal-readback.json", label="terminal-readback"
    )
    if receipt is not None:
        material = dict(receipt)
        digest = material.pop("receipt_sha256", None)
        if _sha256(material) != digest:
            raise BureauPickupError("orphan-reconciliation-receipt-drift")
        expected = {
            "schema_version": SCHEMA_VERSION,
            "kind": "grabowski_bureau_pickup_orphan_reconcile_receipt",
            "status": "reconciled",
            "run_id": intent["run_id"],
            "expected_registry_binding_sha256": stored_binding["identity"]["binding_sha256"],
            "expected_lease_sha256": acquisition["acquisition_sha256"],
        }
        if any(receipt.get(key) != value for key, value in expected.items()):
            raise BureauPickupError("orphan-reconciliation-binding-drift")
        if _sha256(terminal) != receipt.get("terminal_readback_sha256"):
            raise BureauPickupError("orphan-reconciliation-terminal-drift")
        observed_digest = _coordination_cas_sha256(terminal)
        expected_digest = receipt.get("expected_coordination_sha256")
        if (
            not isinstance(expected_digest, str)
            or receipt.get("observed_coordination_sha256") != observed_digest
            or expected_digest not in (
                {observed_digest} | _read_orphan_pre_effect_coordination_digests(run_dir)
            )
        ):
            raise BureauPickupError("orphan-reconciliation-coordination-drift")
    _validate_recoverable_orphan(terminal, intent, acquisition, journal_identity)
    _validate_recoverable_orphan(coordination, intent, acquisition, journal_identity)
    # Lease availability changes after release. The durable run and its
    # authority, not the transient lease diagnostic, must remain identical.
    if any(terminal.get(key) != coordination.get(key) for key in (
        "run", "release", "claim_intent_sha256", "stored_lease_binding",
    )):
        raise BureauPickupError("orphan-reconciliation-current-run-drift")
    release = _read_bound_json(run_dir / "release-result.json", label="release-result")
    released = release.get("released_resource_keys")
    preserved = release.get("preserved_resource_keys")
    if (
        (receipt is not None and receipt.get("release_status") not in (
            "released", "already-released",
        ))
        or release.get("owner_id") != acquisition["owner_id"]
        or not isinstance(released, list)
        or not isinstance(preserved, list)
        or not all(isinstance(key, str) for key in released + preserved)
        or sorted(released + preserved) != sorted(acquisition["resource_keys"])
        or (receipt is not None and preserved != receipt.get("preserved_resource_keys"))
    ):
        raise BureauPickupError("orphan-reconciliation-release-drift")
    released_snapshots = release.get("released")
    original_by_key = {
        row["resource_key"]: row for row in acquisition["leases"]
    }
    if (
        not isinstance(released_snapshots, list)
        or not all(
            isinstance(row, dict)
            and isinstance(row.get("resource_key"), str)
            and row["resource_key"] in original_by_key
            and _owner_lease_matches_terminal_lineage(
                original_by_key[row["resource_key"]], row
            )
            for row in released_snapshots
        )
        or sorted(row["resource_key"] for row in released_snapshots) != sorted(released)
        or (
            bool(released)
            and (release.get("force") is not False or release.get("snapshot_guarded") is not True)
        )
        or (not released and release.get("status") != "no-op")
    ):
        raise BureauPickupError("orphan-reconciliation-release-drift")
    owner, live_keys, _preserved, _snapshots = _verify_release_binding(
        intent["run_id"], coordination, acquisition
    )
    if owner != acquisition["owner_id"] or live_keys:
        raise BureauPickupError("orphan-reconciliation-owner-still-live")
    return True


def _journaled_orphan_recovery_candidate(
    request: dict[str, Any], current_binding: RegistryBinding,
    *, resume_only: tuple[str, str] | None = None,
) -> dict[str, Any] | None:
    pinned = "expected_claim" in request
    if current_binding["explicit"] and not pinned:
        return None
    candidates: list[dict[str, Any]] = []
    requested_identity = _request_without_registry_root(request)
    for run_id in _journal_run_ids():
        run_dir = _absolute_path(STATE_ROOT) / "runs" / run_id
        try:
            stored_payload = _read_bound_json(run_dir / "request.json", label="request")
        except BureauPickupError as exc:
            if exc.code.startswith("request-"):
                continue
            raise
        stored_payload = dict(stored_payload)
        marker = _normalize_registry_binding_marker(
            stored_payload.pop("registry_binding_sha256", None)
        )
        if "coordination_root" not in stored_payload:
            if Path(request["coordination_root"]) != _legacy_coordination_root():
                continue
            stored_payload["coordination_root"] = request["coordination_root"]
        try:
            stored_request = _normalize_request(
                stored_payload, allow_internal_bindings=True
            )
        except ValueError:
            continue
        if pinned:
            # Discovery is by task and StateStore. This grants no right to
            # resume another worker's assignment.
            if (stored_request["coordination_root"] != request["coordination_root"]
                    or stored_request["task_id"] not in (None, request["task_id"])):
                continue
        elif _request_without_registry_root(stored_request) != requested_identity:
            continue
        intent = _scope_document(run_dir, "intent")
        if pinned and intent.get("task_id") != request["task_id"]:
            if stored_request["task_id"] is None:
                continue
            raise BureauPickupError("orphan-recovery-journal-run-mismatch")
        synthetic = {
            "status": "existing-assignment",
            "run": {"run_id": run_id, "state": "orphaned"},
            "envelope": {"claim_intent": intent},
        }
        validated_intent, _ = _intent_identity(synthetic, stored_request)
        if validated_intent["run_id"] != run_id:
            raise BureauPickupError("orphan-recovery-journal-run-mismatch")
        try:
            acquisition = _scope_document(run_dir, "acquisition")
            journal_identity = _journal_run_identity(run_dir, validated_intent)
        except BureauPickupError as exc:
            if exc.code == "acquisition-missing":
                continue
            if exc.code == "commit-result-missing":
                if not pinned:
                    continue
                journal_identity = None
            elif exc.code == "orphan-recovery-journal-commit-invalid" and _compensated_unapplied_journal(
                run_dir, validated_intent, acquisition, request, current_binding
            ):
                continue
            else:
                raise
        _validate_acquisition(acquisition)
        coordination = _bound_bureau_call(
            current_binding,
            lambda: _coordination_status(
                run_id,
                registry_root=request["registry_root"],
                coordination_root=request["coordination_root"],
            ),
        )
        run = coordination.get("run") if isinstance(coordination, dict) else None
        state = run.get("state") if isinstance(run, dict) else None
        if pinned:
            # In particular, a missing commit reply is not proof of failure.
            if (journal_identity is None or not isinstance(run, dict)
                    or coordination.get("status") != "coordinated"
                    or run.get("run_id") != run_id or run.get("task_id") != request["task_id"]
                    or coordination.get("claim_intent_sha256") != intent["intent_sha256"]
                    or not isinstance(state, str) or state not in TERMINAL_EXECUTION_STATES
                    or run.get("external_state") not in (None, "succeeded", "failed", "cancelled")):
                raise BureauPickupError(
                    "expected-claim-readback-required", details={"run_id": run_id, "state": state}
                )
        already_resumed = state in ACTIVE_EXECUTION_STATES
        if not already_resumed and state != "orphaned":
            continue
        stored_binding = _read_journal_registry_binding(
            run_dir,
            stored_request["registry_root"],
            expected_sha256=marker,
        )
        if stored_binding["identity"].get("kind") != "canonical-registry-binding":
            raise BureauPickupError(
                "orphan-recovery-requires-canonical-registry",
                details={"run_id": run_id},
            )
        if _completed_orphan_reconciliation(
            run_dir, coordination, validated_intent, acquisition,
            journal_identity, stored_binding,
        ):
            continue
        if pinned and not (
            resume_only is not None and resume_only == (run_id, _coordination_cas_sha256(coordination))
            and state == "orphaned" and intent["kind"] == "interactive-agent"
            and requested_identity == _request_without_registry_root(stored_request)
            and request["expected_claim"]["attempt"] == run["attempt"]
            and request["approval_level"] == "operator" and request["create_workspace"]
            and coordination.get("lease", {}).get("status") == "terminal-released-or-expired"
        ):
            raise BureauPickupError(
                "expected-claim-readback-required", details={"run_id": run_id, "state": state}
            )
        if already_resumed and coordination.get("claim_intent_sha256") != intent["intent_sha256"]:
            _confirmed_scope(run_dir, intent, journal_identity, coordination)
        elif already_resumed:
            _validate_resumed_run(
                coordination,
                validated_intent,
                acquisition,
                journal_identity,
                allow_lease_repair=True,
            )
        elif state == "orphaned":
            _validate_recoverable_orphan(
                coordination, validated_intent, acquisition, journal_identity
            )
        else:
            continue
        candidates.append(
            {
                "run_dir": run_dir,
                "stored_request": stored_request,
                "stored_binding": stored_binding,
                "intent": validated_intent,
                "acquisition": acquisition,
                "journal_identity": journal_identity,
                "coordination": coordination,
                "already_resumed": already_resumed,
            }
        )
    if not candidates:
        return None
    if len(candidates) != 1:
        raise BureauPickupError(
            "orphan-recovery-journal-ambiguous",
            details={
                "task_id": request["task_id"],
                "worker_id": request["worker_id"],
                "candidate_run_ids": [item["intent"]["run_id"] for item in candidates],
            },
        )
    return candidates[0]


def _validated_registry_recovery_receipt(
    value: dict[str, Any],
    *,
    candidate: dict[str, Any],
) -> dict[str, Any]:
    digest = value.get("receipt_sha256")
    payload = dict(value)
    payload.pop("receipt_sha256", None)
    if (
        not isinstance(digest, str)
        or SHA256_RE.fullmatch(digest) is None
        or _sha256(payload) != digest
    ):
        raise BureauPickupError("orphan-recovery-registry-receipt-digest-drift")
    intent = candidate["intent"]
    journal_identity = candidate["journal_identity"]
    expected = {
        "schema_version": SCHEMA_VERSION,
        "kind": REGISTRY_BINDING_RECOVERY_KIND,
        "run_id": intent["run_id"],
        "task_id": intent["task_id"],
        "worker_id": intent["worker_id"],
        "claim_intent_sha256": intent["intent_sha256"],
        "task_sha256": intent["task_sha256"],
        "plan_sha256": intent["plan_sha256"],
        "envelope_sha256": journal_identity["envelope_sha256"],
        "stored_registry_binding_sha256": candidate["stored_binding"]["identity"][
            "binding_sha256"
        ],
    }
    drift = {
        field: {"expected": expected_value, "observed": value.get(field)}
        for field, expected_value in expected.items()
        if value.get(field) != expected_value
    }
    if drift:
        raise BureauPickupError(
            "orphan-recovery-registry-receipt-identity-drift",
            details={"drift": drift},
        )
    ancestry = value.get("ancestry")
    current_binding_sha256 = value.get("current_registry_binding_sha256")
    current_source_commit = (
        ancestry.get("current_source_commit") if isinstance(ancestry, dict) else None
    )
    if (
        not isinstance(current_binding_sha256, str)
        or SHA256_RE.fullmatch(current_binding_sha256) is None
        or not isinstance(current_source_commit, str)
        or re.fullmatch(r"[0-9a-f]{40}", current_source_commit) is None
    ):
        raise BureauPickupError("orphan-recovery-registry-receipt-lineage-invalid")
    predecessor = value.get("predecessor_receipt_sha256")
    if predecessor is not None and (
        not isinstance(predecessor, str) or SHA256_RE.fullmatch(predecessor) is None
    ):
        raise BureauPickupError("orphan-recovery-registry-receipt-lineage-invalid")
    return value


def _registry_recovery_receipt_chain(
    candidate: dict[str, Any],
) -> list[dict[str, Any]]:
    run_dir = candidate["run_dir"]
    try:
        names = sorted(os.listdir(run_dir))
    except OSError as exc:
        raise BureauPickupError(
            "orphan-recovery-registry-receipt-read-failed",
            details=_runtime_error_details(exc),
        ) from exc
    matching = [
        name
        for name in names
        if name == "registry-binding-recovery.json"
        or re.fullmatch(r"registry-binding-recovery-[0-9a-f]{16}\.json", name)
    ]
    if not matching:
        return []
    if len(matching) > 64:
        raise BureauPickupError(
            "orphan-recovery-registry-receipt-chain-too-large",
            details={"count": len(matching), "limit": 64},
        )
    by_digest: dict[str, dict[str, Any]] = {}
    for name in matching:
        receipt = _validated_registry_recovery_receipt(
            _read_bound_json(run_dir / name, label="registry-binding-recovery"),
            candidate=candidate,
        )
        digest = receipt["receipt_sha256"]
        if digest in by_digest and by_digest[digest] != receipt:
            raise BureauPickupError("orphan-recovery-registry-receipt-digest-collision")
        by_digest[digest] = receipt
    roots = [
        receipt
        for receipt in by_digest.values()
        if receipt.get("predecessor_receipt_sha256") is None
    ]
    if len(roots) != 1:
        raise BureauPickupError(
            "orphan-recovery-registry-receipt-lineage-drift",
            details={"root_count": len(roots)},
        )
    ordered = [roots[0]]
    seen = {roots[0]["receipt_sha256"]}
    while len(seen) < len(by_digest):
        children = [
            receipt
            for receipt in by_digest.values()
            if receipt.get("predecessor_receipt_sha256") == ordered[-1]["receipt_sha256"]
            and receipt["receipt_sha256"] not in seen
        ]
        if len(children) != 1:
            raise BureauPickupError(
                "orphan-recovery-registry-receipt-lineage-drift",
                details={"child_count": len(children)},
            )
        ordered.append(children[0])
        seen.add(children[0]["receipt_sha256"])
    return ordered


def _ensure_registry_binding_recovery_receipt(
    candidate: dict[str, Any],
    current_binding: RegistryBinding,
    ancestry: dict[str, Any],
    revision: dict[str, Any],
) -> dict[str, Any]:
    intent = candidate["intent"]
    journal_identity = candidate["journal_identity"]
    chain = _registry_recovery_receipt_chain(candidate)
    current_binding_sha256 = current_binding["identity"]["binding_sha256"]
    if (
        chain
        and chain[-1].get("current_registry_binding_sha256") == current_binding_sha256
    ):
        return chain[-1]
    if any(
        existing.get("current_registry_binding_sha256") == current_binding_sha256
        for existing in chain[:-1]
    ):
        raise BureauPickupError(
            "orphan-recovery-registry-receipt-lineage-drift",
            details={"reason": "registry-binding-rollback"},
        )

    predecessor = chain[-1] if chain else None
    if predecessor is not None:
        prior_source = predecessor["ancestry"]["current_source_commit"]
        current_source = ancestry["current_source_commit"]
        if prior_source != current_source:
            lines = bureau._git_identity_lines(
                bureau_leases.BUREAU_REPOSITORY_ROOT,
                "merge-base",
                "--is-ancestor",
                prior_source,
                current_source,
            )
            if lines is None:
                raise BureauPickupError(
                    "orphan-recovery-registry-receipt-lineage-drift",
                    details={
                        "prior_source_commit": prior_source,
                        "current_source_commit": current_source,
                    },
                )

    receipt = {
        "schema_version": SCHEMA_VERSION,
        "kind": REGISTRY_BINDING_RECOVERY_KIND,
        "run_id": intent["run_id"],
        "task_id": intent["task_id"],
        "worker_id": intent["worker_id"],
        "claim_intent_sha256": intent["intent_sha256"],
        "task_sha256": intent["task_sha256"],
        "plan_sha256": intent["plan_sha256"],
        "envelope_sha256": journal_identity["envelope_sha256"],
        "stored_registry_binding_sha256": candidate["stored_binding"]["identity"][
            "binding_sha256"
        ],
        "current_registry_binding_sha256": current_binding_sha256,
        "predecessor_receipt_sha256": (
            predecessor["receipt_sha256"] if predecessor is not None else None
        ),
        "ancestry": ancestry,
        "current_revision": revision,
        "history_preserved": [
            "registry-binding.json",
            "request.json",
            "intent.json",
            "acquisition.json",
        ],
    }
    receipt["receipt_sha256"] = _sha256(receipt)
    path = (
        candidate["run_dir"] / "registry-binding-recovery.json"
        if predecessor is None
        else candidate["run_dir"]
        / f"registry-binding-recovery-{current_binding_sha256[:16]}.json"
    )
    if os.path.lexists(path):
        existing = _validated_registry_recovery_receipt(
            _read_bound_json(path, label="registry-binding-recovery"),
            candidate=candidate,
        )
        if existing != receipt:
            raise BureauPickupError("orphan-recovery-registry-receipt-drift")
        return existing
    _write_bound_json(path, receipt)
    return receipt


def _current_lease_metadata_identity(
    resource_key: str, expected_metadata: dict[str, Any]
) -> dict[str, Any]:
    key = resources.normalize_resource_key(resource_key)
    try:
        with resources._resource_readonly_sqlite(resources.RESOURCE_DB) as connection:
            resources._validate_resource_schema_current(connection)
            row = connection.execute(
                "SELECT metadata_sha256, metadata_json FROM leases WHERE resource_key=?",
                (key,),
            ).fetchone()
    except Exception as exc:
        raise BureauPickupError(
            "orphan-recovery-lease-metadata-read-failed",
            details={"resource_key": key, "error_type": type(exc).__name__},
        ) from exc
    if row is None:
        raise BureauPickupError(
            "orphan-recovery-lease-readback-missing", details={"resource_key": key}
        )
    try:
        observed = json.loads(row["metadata_json"])
    except (json.JSONDecodeError, TypeError) as exc:
        raise BureauPickupError(
            "orphan-recovery-lease-metadata-invalid", details={"resource_key": key}
        ) from exc
    if not isinstance(observed, dict):
        raise BureauPickupError(
            "orphan-recovery-lease-metadata-invalid", details={"resource_key": key}
        )
    _, observed_sha256 = resources._metadata(observed)
    if observed_sha256 != row["metadata_sha256"]:
        raise BureauPickupError(
            "orphan-recovery-lease-metadata-integrity-drift",
            details={"resource_key": key},
        )
    sanitized = bureau_leases.sanitize_bureau_metadata([key], dict(expected_metadata))
    expected = {} if sanitized is None else sanitized
    observed_identity = resources._lease_identity_metadata(
        observed, preserve_task_attempt=False
    )
    expected_identity = resources._lease_identity_metadata(
        expected, preserve_task_attempt=False
    )
    if observed_identity != expected_identity:
        raise BureauPickupError(
            "orphan-recovery-lease-metadata-identity-drift",
            details={"resource_key": key},
        )
    return observed_identity


def _orphan_recovery_original_leases(
    intent: dict[str, Any], acquisition: dict[str, Any]
) -> dict[str, dict[str, Any]]:
    by_key = {
        item["resource_key"]: item
        for item in acquisition.get("leases", [])
        if isinstance(item, dict) and isinstance(item.get("resource_key"), str)
    }
    if sorted(by_key) != intent["required_resource_keys"]:
        raise BureauPickupError("orphan-recovery-lease-journal-incomplete")
    return by_key


def _orphan_recovery_receipt(
    path: Path, expected: dict[str, Any]
) -> dict[str, Any]:
    value = _read_bound_json(path, label="orphan-recovery-journal")
    payload = dict(value)
    digest = payload.pop("receipt_sha256", None)
    if (
        not isinstance(digest, str)
        or SHA256_RE.fullmatch(digest) is None
        or _sha256(payload) != digest
        or any(value.get(key) != item for key, item in expected.items())
    ):
        raise BureauPickupError("orphan-recovery-journal-drift")
    return value


def _orphan_recovery_write_receipt(
    path: Path, payload: dict[str, Any]
) -> dict[str, Any]:
    receipt = {**payload, "receipt_sha256": _sha256(payload)}
    _write_bound_json(path, receipt)
    return receipt


def _orphan_lease_generation(
    value: Any, identity: dict[str, Any], keys: list[str]
) -> list[dict[str, Any]]:
    if not keys and value == []:
        return []
    return _validated_lease_repair_generation(
        value, _sha256(value),
        {"required_resource_keys": keys, "lease_owner_id": identity["owner_id"]},
    )


def _orphan_lease_identities(
    generation: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    return [
        {key: item[key] for key in ("resource_key", "owner_id", "metadata_sha256")}
        for item in generation
    ]


def _orphan_rebind_transition(
    before: list[dict[str, Any]], after: list[dict[str, Any]],
) -> None:
    if len(before) != len(after) or any(
        old["resource_key"] != new["resource_key"]
        or old["owner_id"] != new["owner_id"]
        or old["acquired_at_unix"] != new["acquired_at_unix"]
        or old["metadata_sha256"] != new["metadata_sha256"]
        or new["updated_at_unix"] < old["expires_at_unix"]
        or new["expires_at_unix"] <= old["expires_at_unix"]
        for old, new in zip(before, after)
    ):
        raise BureauPickupError("orphan-recovery-attempt-effect-drift")


def _orphan_lease_attempt(
    run_dir: Path,
    identity: dict[str, Any],
    plans: list[dict[str, Any]],
    before: list[dict[str, Any]],
    *, prefix: str = "",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Bind dispatch to exact snapshots, retaining every prior attempt.

    A pending attempt can resume only with exact unchanged preimages or
    journaled effects matching the current live generation. An unjournaled
    changed snapshot is not proof of our effect.
    """
    base = {**identity, "kind": "grabowski_bureau_pickup_orphan_lease_attempt"}
    receipt_identity = {
        **identity, "kind": "grabowski_bureau_pickup_orphan_lease_recovery",
    }
    old_receipt = run_dir / f"{prefix}orphan-lease-recovery.json"
    if os.path.lexists(old_receipt):
        _orphan_recovery_receipt(old_receipt, receipt_identity)
    elif any(re.fullmatch(r"orphan-lease-effect-\d+\.json", p.name.removeprefix(prefix))
             for p in run_dir.glob(f"{prefix}orphan-lease-effect-*.json")):
        raise BureauPickupError("orphan-recovery-legacy-effect-uncertain")

    pending = []
    completed = []
    bound_child_names: set[str] = set()
    for path in sorted(run_dir.glob(f"{prefix}orphan-lease-attempt-*.json")):
        attempt = _orphan_recovery_receipt(path, base)
        digest = attempt["receipt_sha256"]
        if path.name != f"{prefix}orphan-lease-attempt-{digest}.json":
            raise BureauPickupError("orphan-recovery-attempt-identity-drift")
        initial = _orphan_lease_generation(
            attempt.get("before"), identity, identity["resource_keys"]
        )
        original = {item["resource_key"]: item for item in initial}
        expected = dict(original)
        groups = attempt.get("groups")
        if not isinstance(groups, list) or len(groups) != len(plans):
            raise BureauPickupError("orphan-recovery-attempt-scope-drift")
        actions: list[dict[str, Any]] = []
        rebound: list[dict[str, Any]] = []
        outstanding = []
        for index, (plan, binding) in enumerate(zip(plans, groups), start=1):
            group = plan["group"]
            if not isinstance(binding, dict):
                raise BureauPickupError("orphan-recovery-attempt-scope-drift")
            keys = binding.get("resource_keys")
            if (
                binding.get("group") != group["name"]
                or not _valid_lease_repair_resource_keys(keys)
                or not set(keys).issubset(group["resource_keys"])
            ):
                raise BureauPickupError("orphan-recovery-attempt-scope-drift")
            effect_path = run_dir / f"{prefix}orphan-lease-effect-{digest}-{index:02d}.json"
            bound_child_names.add(effect_path.name)
            if os.path.lexists(effect_path):
                if not keys or any(outstanding):
                    raise BureauPickupError("orphan-recovery-attempt-effect-drift")
                effect = _orphan_recovery_receipt(effect_path, {
                    **identity, "kind": "grabowski_bureau_pickup_orphan_lease_effect",
                    "attempt_sha256": digest, "group": group["name"],
                    "method": "same-owner-rebind", "resource_keys": keys,
                    "before": [original[key] for key in keys],
                })
                after = _orphan_lease_generation(effect.get("after"), identity, keys)
                _orphan_rebind_transition([original[key] for key in keys], after)
                expected.update({item["resource_key"]: item for item in after})
                rebound.extend(after)
                actions.append({"group": group["name"], "method": "same-owner-rebind",
                    "resource_keys": keys, "effect_receipt_sha256": effect["receipt_sha256"]})
                outstanding.append([])
            else:
                outstanding.append(keys)
        generation = [expected[key] for key in identity["resource_keys"]]
        result_path = run_dir / f"{prefix}orphan-lease-recovery-{digest}.json"
        compensation_path = run_dir / f"{prefix}orphan-lease-compensation-{digest}.json"
        bound_child_names.update((result_path.name, compensation_path.name))
        if os.path.lexists(result_path):
            if any(outstanding) or os.path.lexists(compensation_path):
                raise BureauPickupError("orphan-recovery-attempt-result-drift")
            completed.append(_orphan_recovery_receipt(result_path, {
                **receipt_identity, "attempt_sha256": digest,
                "lease_generation": generation,
                "lease_generation_sha256": _sha256(generation),
                "lease_identities": _orphan_lease_identities(generation),
                "actions": actions,
            }))
        else:
            if os.path.lexists(compensation_path):
                raise BureauPickupError("orphan-recovery-compensated-attempt-requires-readback")
            pending.append((attempt, actions, rebound, generation, outstanding))
    # A missing attempt parent must not turn its effect/result into
    # invisible history or authorize another CAS. Legacy and live-only
    # receipts have their own (non-attempt) identity formats.
    for pattern in (
        f"{prefix}orphan-lease-effect-*.json",
        f"{prefix}orphan-lease-recovery-*.json",
        f"{prefix}orphan-lease-compensation-*.json",
    ):
        for child in run_dir.glob(pattern):
            if child.name in bound_child_names:
                continue
            if (
                re.fullmatch(r"orphan-lease-effect-\d+\.json", child.name.removeprefix(prefix))
                or child.name.removeprefix(prefix) == "orphan-lease-recovery-compensation.json"
                or re.fullmatch(
                    r"orphan-lease-recovery-live-[0-9a-f]{64}\.json", child.name.removeprefix(prefix)
                )
            ):
                continue
            raise BureauPickupError(
                "orphan-recovery-attempt-child-unbound",
                details={"journal": child.name},
            )
    if len(pending) > 1:
        raise BureauPickupError("orphan-recovery-multiple-pending-attempts")
    expired_by_group = [
        sorted(item["resource_key"] for item in plan["expired"]) for plan in plans
    ]
    if pending:
        attempt, actions, rebound, generation, outstanding = pending[0]
        if generation != before or outstanding != expired_by_group:
            raise BureauPickupError("orphan-recovery-attempt-effect-uncertain")
        return attempt, actions, rebound, completed

    if any(expired_by_group):
        groups = [
            {"group": plan["group"]["name"], "resource_keys": keys}
            for plan, keys in zip(plans, expired_by_group)
        ]
        payload = {**base, "before": before, "groups": groups}
        digest = _sha256(payload)
        attempt = _orphan_recovery_write_receipt(
            run_dir / f"{prefix}orphan-lease-attempt-{digest}.json", payload
        )
        return attempt, [], [], completed
    return None, [], [], completed


def _reacquire_orphaned_assignment_leases(
    intent: dict[str, Any],
    request: dict[str, Any],
    acquisition: dict[str, Any],
    run_dir: Path,
    *,
    allow_expired_rebind: bool = False,
) -> dict[str, Any]:
    original_by_key = _orphan_recovery_original_leases(intent, acquisition)
    groups = _acquisition_groups(
        intent, request,
        derived_repository_scopes=acquisition.get("derived_repository_scopes"),
    )
    expected_metadata_by_key = {
        key: group["metadata"]
        for group in groups
        for key in group["resource_keys"]
    }
    now = resources._now()
    plans: list[dict[str, Any]] = []
    for group in groups:
        keys = list(group["resource_keys"])
        purpose = f"Bureau coordinated pickup {intent['run_id']} group {group['name']}"
        for key in keys:
            original = original_by_key[key]
            if original.get("purpose") != purpose:
                raise BureauPickupError(
                    "orphan-recovery-lease-purpose-drift",
                    details={"resource_key": key, "group": group["name"]},
                )
        live: list[dict[str, Any]] = []
        expired: list[dict[str, Any]] = []
        for key in keys:
            observed = resources.inspect_resource(key)
            if observed is not None:
                if observed.get("owner_id") != intent["lease_owner_id"]:
                    raise BureauPickupError(
                        "orphan-recovery-lease-foreign-owner",
                        details={"resource_key": key, "owner_id": observed.get("owner_id"),
                        },
                    )
                if observed.get("purpose") != purpose:
                    raise BureauPickupError(
                        "orphan-recovery-live-lease-binding-drift",
                        details={"resource_key": key},
                    )
                if observed.get("metadata_sha256") != original_by_key[key].get(
                    "metadata_sha256"
                ):
                    _current_lease_metadata_identity(key, group["metadata"])
                live.append(observed)
                continue
            persisted = _persisted_resource_lease(key)
            if persisted is None:
                raise BureauPickupError(
                    "orphan-recovery-expired-lease-history-missing",
                    details={"resource_key": key},
                )
            if persisted.get("owner_id") != intent["lease_owner_id"]:
                raise BureauPickupError(
                    "orphan-recovery-lease-foreign-owner",
                    details={"resource_key": key, "owner_id": persisted.get("owner_id"),
                    },
                )
            if persisted.get("purpose") != purpose or persisted.get(
                "metadata_sha256"
            ) != original_by_key[key].get("metadata_sha256"):
                raise BureauPickupError(
                    "orphan-recovery-lease-history-drift",
                    details={"resource_key": key},
                )
            if persisted["expires_at_unix"] > now:
                raise BureauPickupError(
                    "orphan-recovery-lease-readback-drift",
                    details={"resource_key": key},
                )
            expired.append(persisted)
        short = [
            item for item in live if item.get("expires_at_unix", 0) < now + 60
        ]
        if short:
            raise BureauPickupError(
                "orphan-recovery-live-lease-too-short",
                details={
                    "group": group["name"],
                    "resource_keys": [item["resource_key"] for item in short],
                },
            )
        plans.append(
            {
                "group": group,
                "purpose": purpose,
                "expired": expired,
                "live": live,
            }
        )

    # Do not mutate an early group until every group has passed lineage and
    # ownership validation. Recovery installs internal guards here; normalized
    # external requests cannot supply these callable values.
    pre_effect_guard = request.get("_orphan_recovery_pre_effect_guard")
    if pre_effect_guard is not None and not callable(pre_effect_guard):
        raise BureauPickupError("orphan-recovery-run-guard-invalid")
    derived = acquisition.get("derived_repository_scopes") or {}
    # A still-live original lease can be resumed with its frozen identity.
    # An expired lease is a new effect: never silently rebind a stale Git scope.
    if derived and any(plan["expired"] for plan in plans):
        authority_guard = pre_effect_guard

        def verify_recovery_scope() -> None:
            if authority_guard is not None:
                authority_guard()
            _verify_derived_read_scope_identities(derived)

        pre_effect_guard = verify_recovery_scope
    if pre_effect_guard is not None:
        pre_effect_guard()

    if not allow_expired_rebind:
        expired_keys = [
            item["resource_key"]
            for plan in plans
            for item in plan["expired"]
        ]
        if expired_keys:
            raise BureauPickupError(
                "orphan-recovery-lease-not-live-for-resume",
                details={"resource_keys": sorted(expired_keys)},
            )

    identity = {
        "schema_version": SCHEMA_VERSION,
        "run_id": intent["run_id"],
        "task_id": intent["task_id"],
        "owner_id": intent["lease_owner_id"],
        "claim_intent_sha256": intent["intent_sha256"],
        "resource_keys": intent["required_resource_keys"],
    }
    before = sorted(
        [_lease_snapshot(item) for plan in plans for item in plan["live"] + plan["expired"]],
        key=lambda item: item["resource_key"],
    )
    # Each amended claim owns its repair history. Original filenames stay valid.
    prefix = ""
    if _has_scope_link(intent):
        if not SHA256_RE.fullmatch(intent["intent_sha256"]):
            raise BureauPickupError("orphan-scope-claim-invalid")
        prefix = f"scope-{intent['intent_sha256']}-"
    attempt, actions, rebound_after_snapshots, completed = _orphan_lease_attempt(
        run_dir, identity, plans, before, prefix=prefix
    )
    attempt_digest = attempt["receipt_sha256"] if attempt is not None else None

    def _raise_compensated_lease_effect_failure(exc: Exception) -> None:
        compensation: dict[str, Any] = {
            "required": True,
            "status": "pending",
            "resource_keys": [
                item["resource_key"] for item in rebound_after_snapshots
            ],
            "cause_code": getattr(exc, "code", None),
            "error_type": type(exc).__name__,
        }
        try:
            released = resources.release_resources(
                intent["lease_owner_id"],
                [item["resource_key"] for item in rebound_after_snapshots],
                expected_leases=rebound_after_snapshots,
            )
            compensation.update({"status": "released", "result": released})
        except Exception as release_exc:
            compensation.update(
                {
                    "status": "release-failed",
                    "release_error_type": type(release_exc).__name__,
                }
            )
        assert attempt_digest is not None
        compensation = _orphan_recovery_write_receipt(
            run_dir / f"{prefix}orphan-lease-compensation-{attempt_digest}.json",
            {**identity, **compensation, "attempt_sha256": attempt_digest,
             "kind": "grabowski_bureau_pickup_orphan_lease_compensation"},
        )
        raise BureauPickupError(
            "orphan-recovery-lease-effect-failed",
            details={
                "cause_code": getattr(exc, "code", None),
                "error_type": type(exc).__name__,
                "effect_count": len(actions),
                "compensation": compensation,
            },
        ) from exc

    try:
        for index, plan in enumerate(plans, start=1):
            group = plan["group"]
            purpose = plan["purpose"]
            expired = plan["expired"]
            if not expired:
                continue
            expired_keys = sorted(item["resource_key"] for item in expired)
            result = resources.rebind_same_owner_resources(
                intent["lease_owner_id"],
                expired_keys,
                purpose=purpose,
                ttl_seconds=group["ttl_seconds"],
                metadata=group["metadata"],
                expected_current_leases=[_lease_snapshot(item) for item in expired],
                expected_original_leases=[
                    _lease_snapshot(original_by_key[key]) for key in expired_keys
                ],
                _commit_precondition=pre_effect_guard,
            )
            result_leases = result.get("leases")
            if not isinstance(result_leases, list):
                raise BureauPickupError(
                    "orphan-recovery-lease-rebind-result-invalid",
                    details={"group": group["name"]},
                )
            after = sorted(
                [_lease_snapshot(item) for item in result_leases
                 if isinstance(item, dict) and item.get("resource_key") in expired_keys],
                key=lambda item: item["resource_key"],
            )
            if sorted(item["resource_key"] for item in after) != sorted(expired_keys):
                raise BureauPickupError(
                    "orphan-recovery-lease-rebind-result-invalid",
                    details={"group": group["name"]},
                )
            rebound_after_snapshots.extend(after)
            rebound_group = {**group, "resource_keys": expired_keys}
            _validate_acquired_group(
                intent["lease_owner_id"], rebound_group, result
            )
            assert attempt_digest is not None
            effect = {
                **identity,
                "kind": "grabowski_bureau_pickup_orphan_lease_effect",
                "attempt_sha256": attempt_digest,
                "group": group["name"],
                "method": "same-owner-rebind",
                "resource_keys": expired_keys,
                "before": sorted(
                    [_lease_snapshot(item) for item in expired],
                    key=lambda item: item["resource_key"],
                ),
                "after": after,
            }
            _orphan_rebind_transition(effect["before"], effect["after"])
            effect = _orphan_recovery_write_receipt(
                run_dir / f"{prefix}orphan-lease-effect-{attempt_digest}-{index:02d}.json",
                effect,
            )
            actions.append(
                {
                    "group": group["name"],
                    "method": "same-owner-rebind",
                    "resource_keys": expired_keys,
                    "effect_receipt_sha256": effect["receipt_sha256"],
                }
            )

        post_effect_guard = request.get("_orphan_recovery_post_effect_guard")
        if post_effect_guard is not None:
            if not callable(post_effect_guard):
                raise BureauPickupError("orphan-recovery-post-effect-guard-invalid")
            post_effect_guard()
    except Exception as exc:
        if not rebound_after_snapshots:
            raise
        _raise_compensated_lease_effect_failure(exc)

    current_leases: list[dict[str, Any]] = []
    try:
        for key in intent["required_resource_keys"]:
            observed = resources.inspect_resource(key)
            original = original_by_key[key]
            if observed is None:
                raise BureauPickupError(
                    "orphan-recovery-lease-readback-missing",
                    details={"resource_key": key},
                )
            if observed.get("owner_id") != intent["lease_owner_id"]:
                raise BureauPickupError(
                    "orphan-recovery-lease-foreign-owner",
                    details={
                        "resource_key": key,
                        "owner_id": observed.get("owner_id"),
                    },
                )
            if observed.get("metadata_sha256") != original.get("metadata_sha256"):
                _current_lease_metadata_identity(key, expected_metadata_by_key[key])
            if observed.get("expires_at_unix", 0) < resources._now() + 60:
                raise BureauPickupError(
                    "orphan-recovery-lease-too-short", details={"resource_key": key}
                )
            snapshot = _lease_snapshot(observed)
            expected_after = next(
                (item for item in rebound_after_snapshots if item["resource_key"] == key),
                next(item for item in before if item["resource_key"] == key),
            )
            if snapshot != expected_after:
                raise BureauPickupError("orphan-recovery-lease-readback-drift")
            current_leases.append(snapshot)
    except Exception as exc:
        if not rebound_after_snapshots:
            raise
        _raise_compensated_lease_effect_failure(exc)
    receipt_identity = {
        **identity,
        "kind": "grabowski_bureau_pickup_orphan_lease_recovery",
    }
    generation_sha256 = _sha256(current_leases)
    if attempt_digest is None:
        matches = [prior for prior in completed if prior["lease_generation"] == current_leases]
        live_path = run_dir / f"{prefix}orphan-lease-recovery-live-{generation_sha256}.json"
        if os.path.lexists(live_path):
            matches.append(_orphan_recovery_receipt(live_path, {
                **receipt_identity, "attempt_sha256": None,
                "lease_generation": current_leases,
                "lease_generation_sha256": generation_sha256,
                "lease_identities": _orphan_lease_identities(current_leases),
                "actions": [],
            }))
        if len(matches) > 1:
            raise BureauPickupError("orphan-recovery-lease-receipt-ambiguous")
        if matches:
            return matches[0]
    receipt = {
        **receipt_identity,
        "attempt_sha256": attempt_digest,
        "lease_generation": current_leases,
        "lease_generation_sha256": generation_sha256,
        "actions": actions,
        "lease_identities": _orphan_lease_identities(current_leases),
    }
    suffix = attempt_digest or f"live-{generation_sha256}"
    return _orphan_recovery_write_receipt(
        run_dir / f"{prefix}orphan-lease-recovery-{suffix}.json", receipt
    )


def _scope_confirmation_path(run_dir, prior):
    if not _has_scope_link(prior):
        return run_dir / "orphan-scope-confirmed.json"
    return run_dir / f"orphan-scope-confirmed-{prior['intent_sha256']}.json"


def _scope_confirmation(run_dir, envelope_sha256=None):
    """Follow immutable confirmations from the original commit, never a pending apply."""
    if not os.path.lexists(run_dir / "orphan-scope-confirmed.json"):
        return None
    prior = _read_bound_json(run_dir / "intent.json", label="intent")
    if envelope_sha256 is None:
        commit = _read_bound_json(run_dir / "commit-result.json", label="commit-result")
        envelope_sha256 = _sha256(commit["envelope"])
    seen = set()
    confirmed = None
    while os.path.lexists(path := _scope_confirmation_path(run_dir, prior)):
        claim = prior["intent_sha256"]
        if claim in seen:
            raise BureauPickupError("orphan-scope-confirmation-cycle")
        seen.add(claim)
        confirmed = _orphan_recovery_receipt(path, {
            "run_id": run_dir.name, "previous_intent_sha256": claim,
            "previous_envelope_sha256": envelope_sha256,
        })
        _check_scope_link(prior, confirmed["intent"], envelope_sha256)
        prior = confirmed["intent"]
        envelope_sha256 = confirmed["envelope_sha256"]
    return confirmed


def _scope_document(run_dir: Path, label: str) -> dict[str, Any]:
    confirmed = _scope_confirmation(run_dir)
    if confirmed is None:
        return _read_bound_json(run_dir / f"{label}.json", label=label)
    return confirmed[label]

def _has_scope_link(intent):
    approval = intent.get("operator_approval", {})
    return bool(approval.get("orphan_scope_amendment") or approval.get("active_scope_amendment"))


def _check_active_scope_link(prior, successor, envelope):
    approval = successor["operator_approval"]
    link = approval["active_scope_amendment"]
    added = link.get("added_resource_key")
    keys = prior["required_resource_keys"]
    original = prior.get("operator_approval", {}).get("orphan_scope_amendment")
    if (
        "orphan_scope_amendment" in approval
        or prior["operator_approval"].get("active_scope_amendment")
        or (original is not None and (
            original.get("same_scope") is not True or original.get("added_resource_keys") != []
        ))
        or any(prior.get(k) != successor.get(k) for k in (
            "run_id", "worker_id", "task_id", "plan_sha256", "lease_owner_id", "workspace",
        ))
        or successor["task_sha256"] == prior["task_sha256"]
        or link.get("previous_intent_sha256") != prior["intent_sha256"]
        or link.get("previous_envelope_sha256") != envelope
        or not SHA256_RE.fullmatch(link.get("preview_sha256") or "")
        or not isinstance(added, str) or not added.startswith("path:") or added in keys
        or not all(k.startswith("path:") for k in keys)
        or successor["required_resource_keys"] != sorted(keys + [added])
        or successor["intent_sha256"] != _sha256({
            k: v for k, v in successor.items() if k != "intent_sha256"
        })
    ):
        raise BureauPickupError("active-scope-journal-drift")


def _check_scope_link(prior, successor, envelope):
    if "active_scope_amendment" in successor["operator_approval"]:
        return _check_active_scope_link(prior, successor, envelope)
    transition = successor["operator_approval"]["orphan_scope_amendment"]
    keys = prior["required_resource_keys"]
    added = transition.get("added_resource_keys")
    changed = prior["task_sha256"] != successor["task_sha256"]
    if (
        transition.get("previous_task_sha256") != prior["task_sha256"]
        or transition.get("task_sha256") != successor["task_sha256"]
        or transition.get("previous_intent_sha256") != prior["intent_sha256"]
        or transition.get("previous_envelope_sha256") != envelope
        or successor["intent_sha256"] != _sha256({
            k: v for k, v in successor.items() if k != "intent_sha256"
        })
        or not isinstance(added, list) or len(added) != int(changed)
        or successor["required_resource_keys"] != sorted(keys + added)
        or transition.get("required_resource_keys") != successor["required_resource_keys"]
        or (changed and (
            "same_scope" in transition or not added[0].startswith("path:")
            or not re.fullmatch(r"operator-intake:[0-9a-f]{64}",
                                transition.get("publication_idempotency_key") or "")
        ))
    ):
        raise BureauPickupError("orphan-scope-journal-drift")


def _checked_scope_preview(
    preview, original, run, spec, head, binding_sha, addition=None,
):
    if preview.get("status") != "scope-amendment-preview":
        raise BureauPickupError("orphan-scope-preview-rejected",
                                details={"code": preview.get("code")})
    successor = preview["intent"]
    amendment = dict(preview["amendment"])
    digest = amendment.pop("amendment_sha256")
    claim = successor["intent_sha256"]
    expected = {
        "same_scope": True, "added_resource_keys": [],
        "previous_intent_sha256": original["intent_sha256"],
        "previous_lease_binding_sha256": binding_sha,
        "previous_envelope_sha256": run["envelope_sha256"],
        "previous_updated_at": run["updated_at"], "workspace_head": head,
        "task_spec_sha256": spec, "previous_spec_sha256": spec,
        "run_id": run["run_id"], "plan_sha256": run["plan_sha256"],
        "previous_task_sha256": run["task_sha256"], "task_sha256": run["task_sha256"],
        "required_resource_keys": original["required_resource_keys"], "intent_sha256": claim,
    }
    baseline = original
    if addition:
        if (
            "same_scope" in amendment or "previous_lease_binding_sha256" in amendment
            or not re.fullmatch(r"operator-intake:[0-9a-f]{64}",
                                amendment.get("publication_idempotency_key") or "")
        ):
            raise BureauPickupError("orphan-scope-preview-drift")
        del expected["same_scope"], expected["previous_lease_binding_sha256"]
        expected.update(addition)
        baseline = {**original, "task_sha256": addition["task_sha256"],
                    "required_resource_keys": addition["required_resource_keys"]}
    elif amendment.get("same_scope") is not True:
        raise BureauPickupError("orphan-scope-preview-drift")
    if (
        not binding_sha or not spec
        or preview["approval_decision"].get("allowed") is not True
        or any(amendment.get(k) != v for k, v in expected.items())
        or successor != {**baseline, "intent_sha256": claim,
                         "operator_approval": successor["operator_approval"]}
        or claim == original["intent_sha256"]
        or claim != _sha256({k: v for k, v in successor.items() if k != "intent_sha256"})
        or digest != _sha256(amendment)
        or successor["operator_approval"]["orphan_scope_amendment"] != {
            k: v for k, v in amendment.items() if k != "intent_sha256"
        }
    ):
        raise BureauPickupError("orphan-scope-preview-drift")
    return successor, digest


def _confirmed_scope(run_dir, original, identity, status):
    """Recover even after a lost apply reply, using the actual acquisition only."""
    binding = status.get("stored_lease_binding")
    if not isinstance(binding, dict) or not isinstance(binding.get("lease_snapshots"), list):
        raise BureauPickupError("orphan-recovery-intent-drift")
    generation = binding["lease_snapshots"]
    pending = _orphan_recovery_receipt(
        run_dir / f"orphan-scope-{_sha256(generation)}.json",
        {"previous_intent_sha256": original["intent_sha256"],
         "previous_envelope_sha256": identity["envelope_sha256"], "run_id": run_dir.name},
    )
    successor, acquisition = pending["intent"], pending["acquisition"]
    _check_scope_link(original, successor, identity["envelope_sha256"])
    _validate_acquisition(acquisition)
    envelope = status["run"]["envelope_sha256"]
    if (
        not SHA256_RE.fullmatch(envelope) or envelope == identity["envelope_sha256"]
        or binding["owner_id"] != original["lease_owner_id"]
        or binding["resource_keys"] != successor["required_resource_keys"]
        or acquisition["claim_intent_sha256"] != successor["intent_sha256"]
        or generation != [_lease_snapshot(row) for row in acquisition["leases"]]
    ):
        raise BureauPickupError("orphan-scope-generation-drift")
    revised = {**identity, "envelope_sha256": envelope, "task_sha256": successor["task_sha256"]}
    _validate_resumed_run(status, successor, acquisition, revised)
    return {**pending, "envelope_sha256": envelope}


def _scope_recovery_keys_supported(intent):
    keys = intent["required_resource_keys"]
    if all(k.startswith(("path:", "host:")) for k in keys):
        return True
    # Preserve the original implicit guard. A branch, a second repository,
    # or paths outside this workspace need a different Bureau authorization.
    repo = (intent.get("workspace") or {}).get("repository")
    if not isinstance(repo, str) or not Path(repo).is_absolute() or repo == "/":
        return False
    guard = f"repo:{repo}"
    if keys == [guard]:
        # Only a coordinated interactive checkout can request this preview.
        # Bureau still proves the original guard, clean baseline and expiry.
        rid = intent.get("run_id")
        return bool(intent.get("kind") == "interactive-agent"
                    and isinstance(rid, str)
                    and RUN_ID_RE.fullmatch(rid)
                    and intent.get("lease_owner_id") == "bureau-run:" + rid
                    and intent["workspace"].get("workspace_path")
                    and intent["workspace"].get("workspace_branch"))
    paths = [k for k in keys if k != guard]
    return bool(
        keys == sorted(set(keys)) and guard in keys and paths
        and all(k.startswith(f"path:{repo}/")
                and ".." not in Path(k[5:]).parts
                and str(Path(k[5:])) == k[5:] for k in paths)
    )


def _scope_guard_admission(candidate, successor, run):
    """Use Bureau's proven expired guard even if the resource row was reclaimed."""
    original = candidate["intent"]
    workspace = original["workspace"]
    repo = workspace["repository"]
    key = f"repo:{repo}"
    owner = original["lease_owner_id"]
    transition = successor["operator_approval"]["orphan_scope_amendment"]
    binding = candidate["coordination"]["stored_lease_binding"]
    expired = [row for row in binding.get("lease_snapshots", []) if row["resource_key"] == key]
    issued = [row for row in candidate["acquisition"]["leases"] if row["resource_key"] == key]
    if (
        len(expired) != 1 or len(issued) != 1
        or transition.get("same_scope") is not True
        or transition.get("previous_intent_sha256") != original["intent_sha256"]
        or transition["previous_lease_binding_sha256"] != binding["lease_binding_sha256"]
        or expired[0]["owner_id"] != owner or issued[0]["owner_id"] != owner
        or expired[0]["metadata_sha256"] != issued[0]["metadata_sha256"]
        or expired[0]["expires_at_unix"] > transition.get("orphan_observed_at_unix", -1)
        or run["workspace_path"] != workspace["workspace_path"]
        or run["workspace_branch"] != workspace["workspace_branch"]
    ):
        raise BureauPickupError("orphan-scope-guard-binding-drift")

    def assess(*, requested_scope, **options):
        path, branch = run["workspace_path"], run["workspace_branch"]
        head = transition["workspace_head"]
        if (
            options["repo"] != repo or options["owner_id"] != owner
            or requested_scope["worktree"] != path or requested_scope["branch"] != branch
            or requested_scope["repository"] != repo
        ):
            raise BureauPickupError("orphan-scope-guard-target-drift")
        inventory = work_admission._default_inventory(repo)
        targets = [row for row in inventory["worktrees"] if row.get("path") == path]
        if (
            len(targets) != 1 or targets[0].get("is_main") or targets[0].get("detached")
            or targets[0].get("branch") != branch or targets[0].get("head") != head
            or work_admission._lifecycle_owners(targets[0]) - {owner}
        ):
            raise BureauPickupError("orphan-scope-guard-checkout-drift")
        # Admission observes the retained HEAD. The original source HEAD and
        # successor claim remain intact in the persisted lease metadata.
        return work_admission.require_repository_admission(
            **{**options, "target_path": path, "branch": branch,
               "source_kind": "expired_same_owner_lease",
               "source_id": expired[0]["metadata_sha256"]},
            requested_scope={**requested_scope, "head": head},
            inventory_loader=lambda _: inventory,
        )

    return assess


def _acquire_scope_generation(
    successor, groups, guard, run, directory, digest, live, assessor=None,
):
    """Acquire each native group with its own proof, and bind one sorted generation."""
    keys = successor["required_resource_keys"]
    owner = successor["lease_owner_id"]
    acquired, held = [], {}
    # Only the repository guard may precede the exact file group. Never
    # infer ownership from a matching owner ID after a process interruption.
    partial = {
        "run_id": run["run_id"], "amendment_sha256": digest,
        "groups_sha256": _sha256(groups),
    }

    def partial_path():
        return directory / f"orphan-scope-guard-{_sha256(held)}.json"

    if live:
        if len(groups) != 2 or sorted(live) != groups[0]["resource_keys"]:
            raise BureauPickupError("orphan-scope-pending-ownership-drift")
        held = {k: _lease_snapshot(v) for k, v in live.items()}
        saved = _orphan_recovery_receipt(partial_path(), partial)
        result = saved["result"]
        _validate_acquired_group(owner, groups[0], result)
        if {v["resource_key"]: _lease_snapshot(v) for v in result["leases"]} != held:
            raise BureauPickupError("orphan-scope-partial-generation-drift")
        acquired.append({"group": groups[0]["name"], "resource_keys": sorted(live),
                         "result": result})

    def precondition():
        observed = resources.inspect_resources(keys)
        if guard() != run or {k: _lease_snapshot(v) for k, v in observed.items()} != held:
            raise BureauPickupError("orphan-scope-precondition-drift")

    try:
        for group in groups[len(acquired):]:
            name, subset = group["name"], group["resource_keys"]
            result = resources.acquire_resources(
                owner, subset, purpose=f"Bureau coordinated pickup {run['run_id']} group {name}",
                ttl_seconds=group["ttl_seconds"], metadata=group["metadata"],
                nonconflict_proof=group["nonconflict_proof"], _commit_precondition=precondition,
                admission_assessor=assessor if name.startswith("repo:") else None,
                _bureau_scope_generation=True,
            )
            _validate_acquired_group(owner, group, result)
            held.update({row["resource_key"]: _lease_snapshot(row) for row in result["leases"]})
            acquired.append({"group": name, "resource_keys": subset, "result": result})
            if len(acquired) < len(groups):
                _orphan_recovery_write_receipt(partial_path(), {**partial, "result": result})
        if len(groups) > 1:
            precondition()
        # Bureau orders its binding by resource key, independently of acquisition order.
        acquired.sort(key=lambda entry: entry["resource_keys"][0])
        acquisition = _acquisition_record(successor, acquired, {})
        if [row["resource_key"] for row in acquisition["leases"]] != keys:
            raise BureauPickupError("orphan-scope-generation-order-drift")
        return acquisition
    except Exception:
        if held:
            resources.release_resources(owner, sorted(held),
                                        expected_leases=[held[k] for k in sorted(held)])
        raise


def _resume_same_scope(request, binding, candidate, revision, guard, observe):
    original = candidate["intent"]
    directory = candidate["run_dir"]
    identity = candidate["journal_identity"]
    run = guard()
    spec = revision["task_authority"]["spec_sha256"]
    head = bureau._git_identity_lines(Path(run["workspace_path"]), "rev-parse", "HEAD")
    if not head or len(head) != 1 or not re.fullmatch("[0-9a-f]{40}", head[0]):
        raise BureauPickupError("orphan-scope-workspace-head-invalid")
    options = [
        "--approve-scope-amendment", "--scope-approval-source", request["approval_source"],
        "--expected-task-spec-sha256", spec, "--expected-workspace-head", head[0],
    ]

    def invoke(*mode):
        return _bound_bureau_call(binding, lambda: _resume_orphaned_run(
            request, original, run, identity["envelope_sha256"], revision_proof=revision,
            scope_options=[*options, *mode],
        ))

    successor, digest = _checked_scope_preview(
        invoke("--scope-amendment-preview"), original, run, spec, head[0],
        candidate["coordination"]["stored_lease_binding"]["lease_binding_sha256"],
        revision.get("file_successor"),
    )
    keys = successor["required_resource_keys"]
    groups = _preflight_acquisition_groups(successor, request)
    other = [k for k in keys if not k.startswith("repo:")]
    expected = {"other": other} if other else {}
    expected.update({k: [k] for k in keys if k.startswith("repo:")})
    if (
        not _scope_recovery_keys_supported(successor) or len(groups) != len(expected)
        or {g["name"]: g["resource_keys"] for g in groups} != expected
        or any(g.get("derived_repository_scope") for g in groups)
    ):
        raise BureauPickupError("orphan-scope-group-drift")
    owner = successor["lease_owner_id"]

    live = resources.inspect_resources(keys)
    if live and sorted(live) == keys:
        # A previous process may have journaled acquisition but never reached apply.
        # Only the exact recorded generation and a fresh identical preview can resume.
        if any(row["owner_id"] != owner for row in live.values()):
            raise BureauPickupError("orphan-scope-pending-ownership-drift")
        generation = [_lease_snapshot(live[key]) for key in keys]
        pending = _orphan_recovery_receipt(directory / f"orphan-scope-{_sha256(generation)}.json", {
            "run_id": run["run_id"], "previous_intent_sha256": original["intent_sha256"],
            "previous_envelope_sha256": identity["envelope_sha256"],
        })
        acquisition = pending["acquisition"]
        _validate_acquisition(acquisition)
        if (
            acquisition["owner_id"] != owner or acquisition["resource_keys"] != keys
            or acquisition["claim_intent_sha256"] != pending["intent"]["intent_sha256"]
            or generation != [_lease_snapshot(row) for row in acquisition["leases"]]
            or guard() != run
        ):
            raise BureauPickupError("orphan-scope-pending-generation-drift")
        if pending["intent"] != successor or pending["amendment_sha256"] != digest:
            resources.release_resources(owner, keys, expected_leases=generation)
            raise BureauPickupError("orphan-scope-pending-preview-drift")
    else:
        acquisition = _acquire_scope_generation(
            successor, groups, guard, run, directory, digest, live,
            _scope_guard_admission(candidate, successor, run)
            if any(k.startswith("repo:") for k in keys) else None,
        )
        generation = [_lease_snapshot(row) for row in acquisition["leases"]]
        try:
            _orphan_recovery_write_receipt(directory / f"orphan-scope-{_sha256(generation)}.json", {
                "run_id": run["run_id"], "previous_intent_sha256": original["intent_sha256"],
                "previous_envelope_sha256": identity["envelope_sha256"],
                "amendment_sha256": digest, "intent": successor, "acquisition": acquisition,
            })
        except Exception:
            resources.release_resources(owner, keys, expected_leases=generation)
            raise
    # The journal write itself may have raced with an expiry or a replacement.
    if revision.get("file_successor") and guard() != run:
        raise BureauPickupError("orphan-scope-pre-apply-run-drift")
    current = resources.inspect_resources(keys)
    if sorted(current) != keys or [_lease_snapshot(current[k]) for k in keys] != generation:
        raise BureauPickupError("orphan-scope-pre-apply-generation-drift")
    try:
        reply = invoke("--scope-amendment-apply", digest)
    except Exception:
        reply = None
    status = observe()
    if status.get("run") == run and status.get("claim_intent_sha256") == original["intent_sha256"]:
        _validate_recoverable_orphan(status, original, candidate["acquisition"], identity)
        resources.release_resources(owner, keys, expected_leases=generation)
        raise BureauPickupError(
            "orphan-scope-apply-rejected",
            details={"code": reply.get("code") if isinstance(reply, dict) else None},
        )
    return status, reply



def amend_assigned_file_scope(run_id, *, worker_id, expected_envelope, approval_source):
    """Controller-only operation. No new pickup, recovery or release of prior leases."""
    if not RUN_ID_RE.fullmatch(run_id) or not approval_source.strip():
        raise BureauPickupError("active-scope-invalid-request")
    directory = _absolute_path(STATE_ROOT) / "runs" / run_id
    with _own_pr_convergence_attempt_lock(directory, operation="active-scope"):
        binding = _root_binding_for_run(run_id)
        registry = binding["registry_binding"]
        original = _scope_document(directory, "intent")
        identity = _journal_run_identity(directory, original)
        if (
            original["worker_id"] != worker_id or identity["envelope_sha256"] != expected_envelope
            or not binding["coordination_root"] or not identity["workspace_path"]
        ):
            raise BureauPickupError("active-scope-identity-drift")
        revision = _current_registry_revision_proof(
            registry, original, coordination_root=binding["coordination_root"],
            successor_dir=directory, active=True,
        )
        addition = revision.get("file_successor")
        if not addition:
            raise BureauPickupError("active-scope-requires-reviewed-child")
        request = {
            "registry_root": binding["registry_root"],
            "coordination_root": binding["coordination_root"],
            "lease_ttl_seconds": 3600, "repository_scope_manifests": {},
            "nonconflict_proofs": {}, "create_workspace": True,
        }

        def observe():
            return _coordination_status_for_binding(run_id, binding)[0]

        status = observe()
        run = status["run"]
        pending = directory / f"active-scope-{expected_envelope}.json"
        before = {"run_id": run_id, "previous_envelope_sha256": expected_envelope,
                  "previous_intent_sha256": original["intent_sha256"]}
        if os.path.lexists(pending):
            saved = _orphan_recovery_receipt(pending, before)
            proposal, run = saved["proposal"], saved["run"]
            if approval_source != proposal["active_preimage"]["approval_source"]:
                raise BureauPickupError("active-scope-approval-drift")
        else:
            _validate_resumed_run(status, original, _scope_document(directory, "acquisition"), identity)
            if run["state"] != "assigned" or run.get("external_id"):
                raise BureauPickupError("active-scope-invalid-assignment")
        heads = bureau._git_identity_lines(Path(run["workspace_path"]), "rev-parse", "HEAD")
        if len(heads) != 1 or not re.fullmatch("[0-9a-f]{40}", heads[0]):
            raise BureauPickupError("active-scope-invalid-head")

        def invoke(operation, *flags):
            return _bound_bureau_call(registry, lambda: _resume_orphaned_run(
                request, original, run, expected_envelope, revision_proof=revision,
                operation=operation, scope_options=[
                    "--approve-scope-amendment", "--scope-approval-source", approval_source,
                    "--expected-task-spec-sha256", revision["task_authority"]["spec_sha256"],
                    "--expected-workspace-head", heads[0], *flags,
                ],
            ))

        if not os.path.lexists(pending):
            preview = invoke("active-scope-preview")
            proposal = invoke("active-scope-prepare", "--preview-sha256", preview["preview_sha256"])
            if proposal["active_preimage"] != preview["active_preimage"]:
                raise BureauPickupError("active-scope-preview-drift")
        successor = proposal["intent"]
        _check_active_scope_link(original, successor, expected_envelope)
        parent = proposal["active_preimage"]
        digest = _sha256(parent)
        keys = successor["required_resource_keys"]
        if (
            proposal["status"] != "active-scope-prepared"
            or successor["operator_approval"]["active_scope_amendment"]["preview_sha256"] != digest
            or addition["added_resource_keys"] != [parent["added_resource_key"]]
            or addition["task_sha256"] != successor["task_sha256"]
            or addition["required_resource_keys"] != keys
        ):
            raise BureauPickupError("active-scope-proposal-drift")
        groups = _preflight_acquisition_groups(successor, request)
        if len(groups) != 1 or groups[0]["name"] != "other" or groups[0]["resource_keys"] != keys:
            raise BureauPickupError("active-scope-group-drift")
        group = groups[0]
        if not os.path.lexists(pending):
            _orphan_recovery_write_receipt(pending, {**before, "proposal": proposal, "run": run})
        snapshots = parent["lease_snapshots"]
        def journal_path(rows):
            return directory / f"active-scope-acquired-{_sha256(rows)}.json"

        def generation():
            current = resources.inspect_resources(keys)
            return [_lease_snapshot(current[k]) for k in keys if k in current]

        def record(result):
            _validate_acquired_group(successor["lease_owner_id"], group, result)
            evidence = _acquisition_record(successor, [
                {"group": "other", "resource_keys": keys, "result": result}
            ], {})
            _validate_acquisition(evidence)
            observed = [_lease_snapshot(lease) for lease in evidence["leases"]]
            _orphan_recovery_write_receipt(journal_path(observed), {
                **before, "amendment_sha256": digest, "acquisition": evidence,
            })

        live = generation()
        if live == snapshots:
            if invoke("active-scope-preview").get("preview_sha256") != digest:
                raise BureauPickupError("active-scope-pre-acquisition-drift")

            def check():
                if observe()["run"] != run:
                    raise BureauPickupError("active-scope-precondition-drift")

            resources.acquire_resources(
                successor["lease_owner_id"], keys,
                purpose=f"Bureau coordinated pickup {run_id} group other",
                ttl_seconds=group["ttl_seconds"], metadata=group["metadata"],
                _commit_precondition=check, _bureau_scope_generation=True,
                _active_scope_journal=record,
                _active_scope_parent=(parent["added_resource_key"], original["intent_sha256"], snapshots),
            )
            live = generation()
        acquisition = _orphan_recovery_receipt(
            journal_path(live), {**before, "amendment_sha256": digest},
        )["acquisition"]
        if live != [_lease_snapshot(lease) for lease in acquisition["leases"]]:
            raise BureauPickupError("active-scope-generation-drift")
        _validate_acquisition(acquisition)
        status = observe()
        if status["run"] == run:
            try:
                invoke("active-scope-apply", "--scope-amendment-apply", digest,
                       "--prior-snapshots-json", json.dumps(snapshots, separators=(",", ":")))
            except Exception:
                if observe()["run"] == run:
                    raise
            status = observe()
        envelope = status["run"]["envelope_sha256"]
        revised = {**identity, "envelope_sha256": envelope, "task_sha256": successor["task_sha256"]}
        _validate_resumed_run(status, successor, acquisition, revised)
        if (
            envelope == expected_envelope
            or status["stored_lease_binding"]["lease_snapshots"] != [
                _lease_snapshot(lease) for lease in acquisition["leases"]
            ]
        ):
            raise BureauPickupError("active-scope-confirmation-drift")
        return _orphan_recovery_write_receipt(_scope_confirmation_path(directory, original), {
            **before, "intent": successor, "acquisition": acquisition,
            "amendment_sha256": digest, "envelope_sha256": envelope,
        })


def _resume_orphaned_run(
    request: dict[str, Any],
    intent: dict[str, Any],
    run: dict[str, Any],
    envelope_sha256: str,
    *,
    revision_proof: dict[str, Any],
    scope_options: list[str] | None = None,
    operation: str = "orphan-resume",
) -> dict[str, Any]:
    arguments = _bureau_arguments(
        operation,
        registry_root=request["registry_root"],
        coordination_root=request["coordination_root"],
    )
    arguments.extend(
        [
            intent["run_id"],
            "--worker",
            intent["worker_id"],
            "--expected-updated-at",
            str(run["updated_at"]),
            "--expected-task-sha256",
            revision_proof["task_sha256"],
            "--expected-plan-sha256",
            revision_proof["plan_sha256"],
            "--expected-envelope-sha256",
            envelope_sha256,
        ]
    )
    if scope_options:
        arguments.extend(scope_options)
    return bureau._invoke_bureau(
        arguments,
        # Both scoped recovery phases recheck live PR eligibility like a claim.
        timeout_seconds=(
            CLAIM_PHASE_TIMEOUT_SECONDS
            if operation == "orphan-resume" and scope_options
            else bureau.COMMAND_TIMEOUT_SECONDS
        ),
        mutation=operation in {"orphan-resume", "active-scope-apply"} and "--scope-amendment-preview" not in arguments,
        required_readback=[
            f"bureau_run:{intent['run_id']}",
            f"grabowski_leases:{intent['lease_owner_id']}",
        ],
    )


def _validate_resumed_run(
    coordination: dict[str, Any],
    intent: dict[str, Any],
    acquisition: dict[str, Any],
    journal_identity: dict[str, Any],
    *,
    allow_lease_repair: bool = False,
) -> dict[str, Any]:
    try:
        run = _validate_claim_readback(coordination, intent, acquisition)
    except BureauPickupError as exc:
        lease = coordination.get("lease")
        if (
            not allow_lease_repair
            or exc.code != "claim-readback-blocking-or-incomplete"
            or not isinstance(lease, dict)
            or lease.get("status") != "active-binding-drift"
        ):
            raise
        run = coordination.get("run")
        if not isinstance(run, dict):
            raise BureauPickupError("claim-readback-run-missing") from exc
    expected = {
        key: journal_identity[key]
        for key in (
            "run_id",
            "task_id",
            "worker_id",
            "task_sha256",
            "plan_sha256",
            "envelope_sha256",
            "attempt",
            "workspace_path",
            "workspace_branch",
        )
    }
    mismatches = {
        key: {"expected": value, "observed": run.get(key)}
        for key, value in expected.items()
        if run.get(key) != value
    }
    if mismatches:
        raise BureauPickupError(
            "orphan-recovery-resumed-run-drift", details={"mismatches": mismatches}
        )
    if run.get("state") not in ACTIVE_EXECUTION_STATES or run.get("error") is not None:
        raise BureauPickupError(
            "orphan-recovery-resume-readback-not-active",
            details={"state": run.get("state"), "error": run.get("error")},
        )
    _require_active_execution_binding(
        coordination, action="orphan-recovery-resume-readback"
    )
    return run


def _recover_orphaned_journal_before_claim(
    request: dict[str, Any],
    current_binding: RegistryBinding,
    request_sha256: str,
) -> dict[str, Any] | None:
    candidate = _journaled_orphan_recovery_candidate(request, current_binding)
    if candidate is None:
        return None
    if "expected_claim" in request:
        raise BureauPickupError(
            "expected-claim-readback-required",
            details={"run_id": candidate["intent"]["run_id"], "task_id": request["task_id"]},
        )
    with _own_pr_convergence_attempt_lock(
        candidate["run_dir"], operation="orphan-recovery"
    ):
        return _recover_selected_orphan(
            request, current_binding, request_sha256, candidate
        )


def _needs_scope_preview(intent, acquisition):
    keys = intent["required_resource_keys"]
    if not _scope_recovery_keys_supported(intent):
        return False
    if len(keys) != 1 or not keys[0].startswith("repo:"):
        return True
    # Only the original binding can take ordinary singleton recovery.
    # A successor may have committed just before losing its journal write.
    # Its live generation still requires an exact receipt in _resume_same_scope.
    row = _persisted_resource_lease(keys[0])
    if row is None:
        return True
    original, = acquisition["leases"]
    if (row["owner_id"] != intent["lease_owner_id"]
            or row["purpose"] != original["purpose"]):
        raise BureauPickupError("orphan-recovery-lease-history-drift")
    # Even with identical metadata, expiry requires a new generation.
    return (row["expires_at_unix"] <= resources._now()
            or row["metadata_sha256"] != original["metadata_sha256"])


def resume_interactive_orphan(
    request: BureauPickupRequest, *, run_id: str, expected_coordination_sha256: str,
) -> dict[str, Any]:
    """Resume a verified pinned run in-process. No fallback to a new claim or dispatch."""
    normalized, binding = _prepare_request(request)
    if (binding["explicit"] or "expected_claim" not in normalized
            or normalized["kind"] != "interactive-agent" or not RUN_ID_RE.fullmatch(run_id)):
        raise BureauPickupError("pinned-orphan-request-required")
    for root in ("registry_root", "coordination_root"):
        operator._require_operator_mutation("bureau_mutation", path=normalized[root])
    operator._require_operator_mutation("resource_lease")
    _own_pr_convergence_pending_guard(normalized, binding)
    with _own_pr_convergence_attempt_lock(
        _absolute_path(STATE_ROOT) / "runs" / run_id, operation="orphan-recovery"
    ):
        candidate = _journaled_orphan_recovery_candidate(
            normalized, binding, resume_only=(run_id, expected_coordination_sha256),
        )
        if candidate is None or candidate["intent"]["run_id"] != run_id:
            raise BureauPickupError("pinned-orphan-journal-required")
        return _recover_selected_orphan(normalized, binding, _sha256(normalized), candidate)


def _recover_selected_orphan(
    request: dict[str, Any],
    current_binding: RegistryBinding,
    request_sha256: str,
    candidate: dict[str, Any],
) -> dict[str, Any]:
    closeout_latch = _bound_bureau_call(
        current_binding, lambda: _machine_completion_closeout_latch(request)
    )
    if closeout_latch is not None:
        return _closeout_latched_response(
            request, current_binding, request_sha256, closeout_latch
        )
    intent = candidate["intent"]
    acquisition = candidate["acquisition"]
    journal_identity = candidate["journal_identity"]
    ancestry = _registry_successor_proof(candidate["stored_binding"], current_binding)
    already_resumed = candidate.get("already_resumed") is True
    initial = candidate["coordination"]
    changed = already_resumed and initial["claim_intent_sha256"] != intent["intent_sha256"]
    expired = (
        not already_resumed and request["task_id"] == intent["task_id"]
        and request["approval_level"] == "operator" and request["create_workspace"]
        and initial.get("lease", {}).get("status") == "terminal-released-or-expired"
        and journal_identity["workspace_path"] and intent["required_resource_keys"]
        and _needs_scope_preview(intent, acquisition)
    )
    options = {}
    if (
        (expired or changed) and request["task_id"] == intent["task_id"]
        and request["approval_level"] == "operator" and request["create_workspace"]
    ):
        options["successor_dir"] = candidate["run_dir"]
    revision = _current_registry_revision_proof(
        current_binding, intent, coordination_root=request["coordination_root"], **options,
    )
    pin = request.get("expected_claim")
    if pin is not None and (
        revision["task_authority"]["revision"] != pin["expected_task_revision"]
        or revision["task_authority"]["spec_sha256"] != pin["expected_task_spec_sha256"]
        or revision["task_state"] != pin["expected_task_state"]
        or revision.get("file_successor")
    ):
        raise BureauPickupError("pinned-orphan-task-revision-drift")
    # Registry ancestry remains anchored to the immutable original journal.
    registry_candidate = candidate
    if _has_scope_link(intent):
        directory = candidate["run_dir"]
        root = _read_bound_json(directory / "intent.json", label="intent")
        registry_candidate = {**candidate, "intent": root,
                              "journal_identity": _journal_run_identity(directory, root)}
    # A legacy singleton predates amendments. Validate it before any lease effect.
    legacy_path = candidate["run_dir"] / "orphan-recovery.json"
    if os.path.lexists(legacy_path):
        initial_claim = registry_candidate["intent"]
        _orphan_recovery_receipt(legacy_path, {
            "schema_version": SCHEMA_VERSION,
            "kind": "grabowski_bureau_pickup_orphan_recovery",
            "status": "resumed-existing-assignment",
            "run_id": initial_claim["run_id"], "task_id": initial_claim["task_id"],
            "worker_id": initial_claim["worker_id"],
            "claim_intent_sha256": initial_claim["intent_sha256"],
        })
    binding_receipt = _ensure_registry_binding_recovery_receipt(
        registry_candidate, current_binding, ancestry, revision
    )
    _assert_registry_binding(current_binding)
    pre_resume: dict[str, Any] | None = None
    run: dict[str, Any] | None = None

    post_lease_readback: dict[str, Any] | None = None
    post_lease_run: dict[str, Any] | None = None
    post_lease_revision: dict[str, Any] | None = None
    def observe():
        return _bound_bureau_call(current_binding, lambda: _coordination_status(
            intent["run_id"], registry_root=request["registry_root"],
            coordination_root=request["coordination_root"],
        ))

    def _guard_recovery_authority(*, post_effect: bool) -> None:
        nonlocal pre_resume, run, post_lease_readback
        nonlocal post_lease_run, post_lease_revision
        _assert_registry_binding(current_binding)
        current_revision = _current_registry_revision_proof(
            current_binding, intent, coordination_root=request["coordination_root"], **options,
        )
        if (
            (pin is not None or "file_successor" in revision or "file_successor" in current_revision)
            and current_revision != revision
        ):
            raise BureauPickupError("orphan-recovery-task-drift")
        observed = observe()
        if _completed_orphan_reconciliation(
            candidate["run_dir"], observed, intent, acquisition,
            journal_identity, candidate["stored_binding"],
        ):
            raise BureauPickupError("orphan-recovery-already-reconciled")
        if already_resumed:
            validated = _validate_resumed_run(
                observed,
                intent,
                acquisition,
                journal_identity,
                allow_lease_repair=True,
            )
        else:
            validated = _validate_recoverable_orphan(
                observed, intent, acquisition, journal_identity
            )
        if post_effect:
            post_lease_readback = observed
            post_lease_run = validated
            post_lease_revision = current_revision
        else:
            pre_resume = observed
            run = validated

    if changed or expired:
        def guard():
            _guard_recovery_authority(post_effect=False)
            return run

        if changed:
            readback = observe()
            reply = {"status": "already-active", "run": readback["run"]}
        else:
            readback, reply = _resume_same_scope(
                request, current_binding, candidate, revision, guard, observe,
            )
        confirmed = _confirmed_scope(candidate["run_dir"], intent, journal_identity, readback)
        addition = revision.get("file_successor")
        if addition or confirmed["intent"]["task_sha256"] != intent["task_sha256"]:
            amendment = confirmed["intent"]["operator_approval"]["orphan_scope_amendment"]
            if (
                not addition or any(amendment.get(k) != v for k, v in addition.items())
                or amendment["task_spec_sha256"] != revision["task_authority"]["spec_sha256"]
            ):
                raise BureauPickupError("orphan-scope-generation-drift")
        confirmed.pop("receipt_sha256")
        receipt = _orphan_recovery_write_receipt(
            _scope_confirmation_path(candidate["run_dir"], intent), confirmed,
        )
        return _recovery_success(
            candidate, current_binding, request_sha256, confirmed["intent"],
            confirmed["acquisition"], binding_receipt, receipt, readback, reply,
            reply is None, already_resumed,
        )

    lease_request = dict(candidate["stored_request"])
    lease_request["_orphan_recovery_pre_effect_guard"] = lambda: (
        _guard_recovery_authority(post_effect=False)
    )
    lease_request["_orphan_recovery_post_effect_guard"] = lambda: (
        _guard_recovery_authority(post_effect=True)
    )
    lease_receipt = _reacquire_orphaned_assignment_leases(
        intent,
        lease_request,
        acquisition,
        candidate["run_dir"],
        allow_expired_rebind=already_resumed,
    )
    if (
        pre_resume is None
        or run is None
        or post_lease_readback is None
        or post_lease_run is None
        or post_lease_revision is None
    ):
        raise BureauPickupError("orphan-recovery-run-guard-missing")
    resume_result: dict[str, Any] | None = None
    resume_error: Exception | None = None
    if already_resumed:
        readback = post_lease_readback
        _validate_resumed_run(readback, intent, acquisition, journal_identity)
        resume_result = {"status": "already-active", "run": readback.get("run")}
    else:
        try:
            resume_result = _bound_bureau_call(
                current_binding,
                lambda: _resume_orphaned_run(
                    request,
                    intent,
                    post_lease_run,
                    journal_identity["envelope_sha256"],
                    revision_proof=post_lease_revision,
                ),
            )
        except Exception as exc:
            resume_error = exc
        try:
            readback = _bound_bureau_call(
                current_binding,
                lambda: _coordination_status(
                    intent["run_id"],
                    registry_root=request["registry_root"],
                    coordination_root=request["coordination_root"],
                ),
            )
        except Exception as exc:
            raise BureauPickupError(
                "orphan-recovery-resume-outcome-unknown",
                details={
                    "resume_error_type": type(resume_error).__name__ if resume_error else None,
                    "readback_error_type": type(exc).__name__,
                    "lease_retained": bool(intent["required_resource_keys"]),
                },
            ) from exc
    observed_run = readback.get("run") if isinstance(readback, dict) else None
    if (
        isinstance(observed_run, dict)
        and observed_run.get("state") in ACTIVE_EXECUTION_STATES
    ):
        _validate_resumed_run(readback, intent, acquisition, journal_identity)
    else:
        raise BureauPickupError(
            "orphan-recovery-resume-failed",
            details={
                "resume_error_type": type(resume_error).__name__ if resume_error else None,
                "resume_status": resume_result.get("status") if isinstance(resume_result, dict) else None,
                "readback_sha256": _sha256(readback),
                "observed_state": observed_run.get("state") if isinstance(observed_run, dict) else None,
                "lease_retained": bool(intent["required_resource_keys"]),
                "duplicate_run_created": False,
            },
        )
    return _recovery_success(
        candidate, current_binding, request_sha256, intent, acquisition, binding_receipt,
        lease_receipt, readback, resume_result, resume_error is not None, already_resumed,
    )


def _recovery_success(
    candidate, current_binding, request_sha256, intent, acquisition, binding_receipt,
    lease_receipt, readback, resume_result, response_loss, already_resumed,
):
    success = {
        "schema_version": SCHEMA_VERSION,
        "kind": "grabowski_bureau_pickup_orphan_recovery",
        "status": "resumed-existing-assignment",
        "run_id": intent["run_id"],
        "task_id": intent["task_id"],
        "worker_id": intent["worker_id"],
        "claim_intent_sha256": intent["intent_sha256"],
        "registry_binding_recovery_receipt_sha256": binding_receipt["receipt_sha256"],
        "lease_recovery_receipt_sha256": lease_receipt["receipt_sha256"],
        "run_readback_sha256": _sha256(readback),
        "response_loss_recovered": response_loss,
        "resume_effect_skipped_already_active": already_resumed,
    }
    stable_success = {
        key: value for key, value in success.items()
        if key not in {"response_loss_recovered", "resume_effect_skipped_already_active"}
    }
    success_path = candidate["run_dir"] / (
        f"orphan-recovery-{_sha256(stable_success)}.json"
    )
    if os.path.lexists(success_path):
        success = _orphan_recovery_receipt(success_path, stable_success)
    else:
        success = _orphan_recovery_write_receipt(success_path, success)
    result = {
        "schema_version": SCHEMA_VERSION,
        "kind": "grabowski_bureau_pickup",
        "status": "resumed-existing-assignment",
        "request_sha256": request_sha256,
        "registry_binding_sha256": current_binding["identity"]["binding_sha256"],
        "registry_binding_kind": current_binding["identity"]["kind"],
        "registry_binding_source": "journal-successor-recovery",
        "run_id": intent["run_id"],
        "task_id": intent["task_id"],
        "lease_owner_id": intent["lease_owner_id"],
        "resource_keys": intent["required_resource_keys"],
        "claim_intent_sha256": intent["intent_sha256"],
        "acquisition_sha256": acquisition["acquisition_sha256"],
        "commit": resume_result,
        "recovery": readback,
        "run_readback_sha256": _sha256(readback),
        "orphan_recovery_receipt_sha256": success["receipt_sha256"],
        "journal": str(candidate["run_dir"]),
        "does_not_establish": [
            "task completion",
            "automatic lease release",
            "ownership of an unjournaled assignment",
        ],
    }
    bureau._audit(
        "bureau-pickup-orphan-resume",
        result,
        run_id=intent["run_id"],
        task_id=intent["task_id"],
    )
    return result


def _optional_text(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped or None

def _parse_utc_timestamp(value: Any) -> tuple[datetime | None, str | None]:
    if not isinstance(value, str) or not value.strip():
        return None, "heartbeat_missing"
    raw = value.strip()
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None, "heartbeat_malformed"
    if parsed.tzinfo is None:
        return None, "heartbeat_timezone_missing"
    return parsed.astimezone(timezone.utc), None

def _external_binding_projection(run: dict[str, Any]) -> dict[str, Any]:
    values = {
        field: _optional_text(run.get(field)) for field in EXTERNAL_BINDING_FIELDS
    }
    present_fields = [field for field, item in values.items() if item is not None]
    missing_fields = [field for field, item in values.items() if item is None]
    present = bool(present_fields)
    complete = present and not missing_fields
    return {
        "present": present,
        "complete": complete,
        "external_system": values["external_system"],
        "external_id": values["external_id"],
        "external_state": values["external_state"],
        "present_fields": present_fields,
        "missing_fields": missing_fields if present else [],
    }

def _execution_binding_does_not_establish() -> list[str]:
    return [
        "process liveness beyond reported heartbeat evidence",
        "permission to release foreign leases",
        "workspace cleanup authority",
        "task verification",
        "automatic global reconcile authority",
    ]

def _classify_execution_binding(
    run: Any, *, now: datetime | None = None
) -> dict[str, Any]:
    """Classify whether a coordinated Bureau run has fresh execution evidence."""
    observed_at = now or datetime.now(timezone.utc)
    if observed_at.tzinfo is None:
        observed_at = observed_at.replace(tzinfo=timezone.utc)
    else:
        observed_at = observed_at.astimezone(timezone.utc)

    reason_codes: list[str] = []
    missing_bindings: list[str] = []
    # Demote from a candidate; only intact fresh evidence remains actively_bound.
    classification = "actively_bound"
    heartbeat_at: str | None = None
    heartbeat_age_seconds: int | None = None
    heartbeat_parse_error: str | None = None
    worker_id: str | None = None
    state: str | None = None
    run_id: str | None = None
    external = {
        "present": False,
        "complete": False,
        "external_system": None,
        "external_id": None,
        "external_state": None,
        "present_fields": [],
        "missing_fields": [],
    }

    def demote(next_classification: str) -> None:
        nonlocal classification
        rank = {
            "actively_bound": 0,
            "unbound": 1,
            "stale": 2,
            "attention_required": 3,
        }
        if rank[next_classification] > rank[classification]:
            classification = next_classification

    if not isinstance(run, dict):
        reason_codes.append("run_missing")
        missing_bindings.append("run")
        demote("attention_required")
    else:
        run_id = _optional_text(run.get("run_id"))
        state = _optional_text(run.get("state"))
        worker_id = _optional_text(run.get("worker_id"))
        external = _external_binding_projection(run)
        if run_id is None:
            reason_codes.append("run_id_missing")
            missing_bindings.append("run_id")
            demote("attention_required")
        if state is None:
            reason_codes.append("state_missing")
            missing_bindings.append("state")
            demote("attention_required")
        elif state == "verifying" and run.get("external_system") == "github-pr":
            reason_codes.append("writer_retired_for_pr_verification")
            demote("unbound")
        elif state in TERMINAL_EXECUTION_STATES:
            reason_codes.append("state_not_active")
            demote("unbound")
        elif state not in ACTIVE_EXECUTION_STATES:
            reason_codes.append("state_unknown")
            demote("attention_required")
        if worker_id is None:
            reason_codes.append("worker_id_missing")
            missing_bindings.append("worker_id")
            demote("unbound")
        raw_heartbeat = run.get("heartbeat_at")
        if raw_heartbeat is None or (
            isinstance(raw_heartbeat, str) and not raw_heartbeat.strip()
        ):
            heartbeat_parse_error = "heartbeat_missing"
            reason_codes.append("heartbeat_missing")
            missing_bindings.append("heartbeat_at")
            demote("unbound")
        elif not isinstance(raw_heartbeat, str):
            heartbeat_parse_error = "heartbeat_malformed"
            reason_codes.append("heartbeat_malformed")
            demote("attention_required")
        else:
            heartbeat_at = raw_heartbeat.strip()
            parsed, parse_error = _parse_utc_timestamp(heartbeat_at)
            if parse_error is not None:
                heartbeat_parse_error = parse_error
                reason_codes.append(parse_error)
                demote("attention_required")
            else:
                assert parsed is not None
                age = (observed_at - parsed).total_seconds()
                if age < 0:
                    heartbeat_age_seconds = int(age)
                    reason_codes.append("heartbeat_future")
                    demote("attention_required")
                else:
                    heartbeat_age_seconds = int(age)
                    if age > EXECUTION_HEARTBEAT_MAX_AGE_SECONDS:
                        reason_codes.append("heartbeat_stale")
                        demote("stale")
        if external["present"] and not external["complete"]:
            reason_codes.append("external_binding_incomplete")
            missing_bindings.extend(
                field
                for field in external["missing_fields"]
                if field not in missing_bindings
            )
            demote("attention_required")
        elif external["complete"]:
            external_state = external["external_state"]
            if external_state not in ACTIVE_EXTERNAL_STATES:
                reason_codes.append("external_state_invalid")
                demote("attention_required")
            elif state in ACTIVE_EXECUTION_STATES:
                if state == "verifying":
                    if external_state != "succeeded":
                        reason_codes.append("external_state_inconsistent")
                        demote("attention_required")
                elif external_state == "succeeded":
                    reason_codes.append("external_state_inconsistent")
                    demote("attention_required")

        if classification == "actively_bound":
            reason_codes.append("execution_actively_bound")
        elif not reason_codes:
            reason_codes.append("execution_unbound")

    # Prefer a single primary classification; keep reason codes stable/sorted unique.
    ordered_reasons: list[str] = []
    for code in reason_codes:
        if code not in ordered_reasons:
            ordered_reasons.append(code)

    actively_bound = classification == "actively_bound"
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "grabowski_bureau_pickup_execution_binding",
        "classification": classification,
        "actively_bound": actively_bound,
        "run_id": run_id,
        "state": state,
        "worker_id": worker_id,
        "heartbeat_at": heartbeat_at,
        "heartbeat_age_seconds": heartbeat_age_seconds,
        "heartbeat_parse_error": heartbeat_parse_error,
        "heartbeat_max_age_seconds": EXECUTION_HEARTBEAT_MAX_AGE_SECONDS,
        "observed_at": observed_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "external_binding": external,
        "missing_bindings": missing_bindings,
        "reason_codes": ordered_reasons,
        "does_not_establish": _execution_binding_does_not_establish(),
    }

def _require_active_execution_binding(
    coordination: dict[str, Any], *, action: str
) -> dict[str, Any]:
    run = coordination.get("run")
    binding = _classify_execution_binding(run)
    if binding["actively_bound"]:
        return binding
    run_dict = run if isinstance(run, dict) else {}
    raise BureauPickupError(
        "existing-assignment-execution-not-bound",
        details={
            "action": action,
            "run_id": binding.get("run_id") or run_dict.get("run_id"),
            "state": binding.get("state") or run_dict.get("state"),
            "heartbeat_age_seconds": binding.get("heartbeat_age_seconds"),
            "heartbeat_parse_error": binding.get("heartbeat_parse_error"),
            "missing_bindings": binding.get("missing_bindings"),
            "reason_codes": binding.get("reason_codes"),
            "execution_binding": binding,
            "does_not_establish": binding.get("does_not_establish"),
        },
    )

def _persisted_resource_lease(resource_key: str) -> dict[str, Any] | None:
    """Read one persisted lease row without treating expiry as authority.

    Public inspect_resource deliberately hides expired rows.  Existing-assignment
    recovery still needs the expired row as provenance before restoring the same
    owner.  This helper is read-only; the later rebind performs the authoritative
    CAS inside the resource store transaction.
    """
    key = resources.normalize_resource_key(resource_key)
    try:
        with resources._resource_readonly_sqlite(
            resources.RESOURCE_DB
        ) as connection:
            if (
                resources._resource_schema_version(connection)
                != resources.RESOURCE_CURRENT_SCHEMA_VERSION
            ):
                raise RuntimeError("Resource database schema is not current")
            resources._validate_resource_schema_current(connection)
            row = connection.execute(
                "SELECT resource_key, owner_id, purpose, acquired_at_unix, "
                "updated_at_unix, expires_at_unix, metadata_sha256 "
                "FROM leases WHERE resource_key=?",
                (key,),
            ).fetchone()
    except Exception as exc:
        raise BureauPickupError(
            "existing-assignment-lease-history-read-failed",
            details={
                "resource_key": key,
                "error_type": type(exc).__name__,
            },
        ) from exc
    if row is None:
        return None
    try:
        value = dict(row)
        snapshot = _lease_snapshot(value)
        purpose = value["purpose"]
    except (KeyError, TypeError, ValueError) as exc:
        raise BureauPickupError(
            "existing-assignment-lease-history-invalid",
            details={
                "resource_key": key,
                "error_type": type(exc).__name__,
            },
        ) from exc
    if snapshot.get("resource_key") != key:
        raise BureauPickupError(
            "existing-assignment-lease-history-invalid",
            details={"resource_key": key, "reason": "resource-key-drift"},
        )
    if (
        not isinstance(snapshot.get("owner_id"), str)
        or not isinstance(purpose, str)
        or not purpose
        or any(
            type(snapshot.get(field)) is not int
            for field in (
                "acquired_at_unix",
                "updated_at_unix",
                "expires_at_unix",
            )
        )
        or not (
            snapshot["acquired_at_unix"]
            <= snapshot["updated_at_unix"]
            < snapshot["expires_at_unix"]
        )
        or not isinstance(snapshot.get("metadata_sha256"), str)
        or SHA256_RE.fullmatch(snapshot["metadata_sha256"]) is None
    ):
        raise BureauPickupError(
            "existing-assignment-lease-history-invalid",
            details={"resource_key": key},
        )
    return {**snapshot, "purpose": purpose}


def _existing_assignment_repair_external_binding(
    run: dict[str, Any],
) -> dict[str, Any]:
    fields = (
        "external_system",
        "external_id",
        "external_state",
        "external_observed_at",
    )
    snapshot = {field: run.get(field) for field in fields}
    if snapshot["external_system"] == "github-pr":
        raise BureauPickupError("existing-assignment-writer-retired")
    if all(value is None for value in snapshot.values()):
        return {"external_unbound": True, **snapshot}
    if any(value is None for value in snapshot.values()):
        raise BureauPickupError(
            "existing-assignment-lease-repair-external-binding-incomplete",
            details={
                "present_fields": [
                    field for field, value in snapshot.items() if value is not None
                ],
                "missing_fields": [
                    field for field, value in snapshot.items() if value is None
                ],
            },
        )
    if any(
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or "\x00" in value
        for value in snapshot.values()
    ):
        raise BureauPickupError(
            "existing-assignment-lease-repair-external-binding-invalid"
        )
    external_state = snapshot["external_state"]
    run_state = run.get("state")
    if external_state not in ACTIVE_EXTERNAL_STATES:
        raise BureauPickupError(
            "existing-assignment-lease-repair-external-state-invalid",
            details={"external_state": external_state},
        )
    if (run_state == "verifying") != (external_state == "succeeded"):
        raise BureauPickupError(
            "existing-assignment-lease-repair-external-state-inconsistent",
            details={"run_state": run_state, "external_state": external_state},
        )
    observed_at, parse_error = _parse_utc_timestamp(snapshot["external_observed_at"])
    if parse_error is not None:
        raise BureauPickupError(
            "existing-assignment-lease-repair-external-observation-invalid",
            details={"parse_error": parse_error},
        )
    assert observed_at is not None
    age = (datetime.now(timezone.utc) - observed_at).total_seconds()
    if age < 0 or age > EXECUTION_HEARTBEAT_MAX_AGE_SECONDS:
        raise BureauPickupError(
            "existing-assignment-lease-repair-external-observation-not-current",
            details={"age_seconds": int(age)},
        )
    return {"external_unbound": False, **snapshot}


def _validated_existing_assignment_repair_acquisition(
    intent: dict[str, Any], acquisition: dict[str, Any]
) -> dict[str, dict[str, Any]]:
    _validate_acquisition(acquisition)
    expected_acquisition = {
        "run_id": intent["run_id"],
        "task_id": intent["task_id"],
        "owner_id": intent["lease_owner_id"],
        "claim_intent_sha256": intent["intent_sha256"],
        "resource_keys": intent["required_resource_keys"],
    }
    acquisition_mismatches = {
        key: {"expected": value, "observed": acquisition.get(key)}
        for key, value in expected_acquisition.items()
        if acquisition.get(key) != value
    }
    if acquisition_mismatches:
        raise BureauPickupError(
            "existing-assignment-lease-repair-acquisition-drift",
            details={"mismatches": acquisition_mismatches},
        )
    acquisition_leases = acquisition.get("leases")
    if not isinstance(acquisition_leases, list):
        raise BureauPickupError(
            "existing-assignment-lease-repair-acquisition-leases-invalid"
        )
    leases_by_key: dict[str, dict[str, Any]] = {}
    for lease in acquisition_leases:
        if (
            not isinstance(lease, dict)
            or not isinstance(lease.get("resource_key"), str)
            or lease.get("owner_id") != intent["lease_owner_id"]
        ):
            raise BureauPickupError(
                "existing-assignment-lease-repair-acquisition-lease-drift"
            )
        key = lease["resource_key"]
        if key in leases_by_key:
            raise BureauPickupError(
                "existing-assignment-lease-repair-acquisition-lease-set-drift"
            )
        leases_by_key[key] = lease
    if sorted(leases_by_key) != intent["required_resource_keys"]:
        raise BureauPickupError(
            "existing-assignment-lease-repair-acquisition-lease-set-drift"
        )
    return leases_by_key


def _legacy_control_registry_successor_proof(
    stored_binding: RegistryBinding,
    current_binding: RegistryBinding,
) -> dict[str, Any]:
    """Prove that a legacy explicit control-root journal belongs to current Bureau truth."""

    stored = _validate_registry_binding_identity(stored_binding["identity"])
    current = _validate_registry_binding_identity(current_binding["identity"])
    if stored.get("kind") != "explicit-registry-root":
        raise BureauPickupError(
            "existing-assignment-lease-repair-legacy-registry-kind-invalid"
        )
    if current.get("kind") != "canonical-registry-binding":
        raise BureauPickupError(
            "existing-assignment-lease-repair-current-registry-not-canonical"
        )
    if stored["registry_root"] != str(bureau_leases.BUREAU_CONTROL_ROOT):
        raise BureauPickupError(
            "existing-assignment-lease-repair-explicit-registry-not-control-root",
            details={"registry_root": stored["registry_root"]},
        )
    try:
        control = bureau_leases.inspect_bureau_control_checkout(require_current=True)
    except bureau_leases.BureauLeaseContractError as exc:
        raise BureauPickupError(
            "existing-assignment-lease-repair-control-registry-unavailable",
            details={"cause_code": exc.code},
        ) from exc
    if (
        control.get("status") != "current"
        or control.get("control_root") != stored["registry_root"]
        or control.get("branch") != bureau_leases.BUREAU_CONTROL_BRANCH
        or control.get("upstream") != bureau_leases.BUREAU_CONTROL_UPSTREAM
    ):
        raise BureauPickupError(
            "existing-assignment-lease-repair-control-registry-drift"
        )
    deployed_source = current["source_commit"]
    control_head = control.get("head")
    if not isinstance(control_head, str) or re.fullmatch(r"[0-9a-f]{40}", control_head) is None:
        raise BureauPickupError(
            "existing-assignment-lease-repair-control-head-invalid"
        )
    if deployed_source != control_head:
        lines = bureau._git_identity_lines(
            bureau_leases.BUREAU_REPOSITORY_ROOT,
            "merge-base",
            "--is-ancestor",
            deployed_source,
            control_head,
        )
        if lines is None:
            raise BureauPickupError(
                "existing-assignment-lease-repair-canonical-source-not-ancestor",
                details={
                    "canonical_source_commit": deployed_source,
                    "control_head": control_head,
                },
            )
    return {
        "legacy_registry_root": stored["registry_root"],
        "legacy_registry_binding_sha256": stored["binding_sha256"],
        "canonical_registry_root": current["registry_root"],
        "canonical_registry_binding_sha256": current["binding_sha256"],
        "canonical_registry_binding_identity": dict(current),
        "canonical_source_commit": deployed_source,
        "control_head": control_head,
        "control_branch": control["branch"],
        "control_upstream": control["upstream"],
        "ancestor_proven": True,
    }


def _recovered_successor_repair_authority(
    registry_binding: RegistryBinding,
    recovered_successor_proof: dict[str, Any],
) -> tuple[RegistryBinding, dict[str, Any]]:
    """Reuse historical repair authority only while current control continuity holds."""

    proof = _validated_legacy_control_registry_successor_proof(
        recovered_successor_proof
    )
    stored = _validate_registry_binding_identity(registry_binding["identity"])
    if (
        stored.get("kind") != "explicit-registry-root"
        or stored["registry_root"] != proof["legacy_registry_root"]
        or stored["binding_sha256"] != proof["legacy_registry_binding_sha256"]
    ):
        raise BureauPickupError(
            "existing-assignment-lease-repair-successor-proof-binding-mismatch"
        )
    repair_binding = _registry_binding_from_identity(
        proof["canonical_registry_binding_identity"]
    )
    continuity = _legacy_control_registry_successor_proof(
        registry_binding, repair_binding
    )
    stable_fields = (
        "legacy_registry_root",
        "legacy_registry_binding_sha256",
        "canonical_registry_root",
        "canonical_registry_binding_sha256",
        "canonical_registry_binding_identity",
        "canonical_source_commit",
        "control_branch",
        "control_upstream",
        "ancestor_proven",
    )
    if any(continuity[field] != proof[field] for field in stable_fields):
        raise BureauPickupError(
            "existing-assignment-lease-repair-successor-proof-continuity-drift"
        )
    return repair_binding, proof


def _existing_assignment_repair_revision_authority(
    registry_binding: RegistryBinding,
    *,
    recovered_successor_proof: dict[str, Any] | None = None,
) -> tuple[RegistryBinding, dict[str, Any] | None]:
    if recovered_successor_proof is not None:
        return _recovered_successor_repair_authority(
            registry_binding, recovered_successor_proof
        )
    identity = _validate_registry_binding_identity(registry_binding["identity"])
    if identity.get("kind") != "explicit-registry-root":
        return registry_binding, None
    if identity["registry_root"] != str(bureau_leases.BUREAU_CONTROL_ROOT):
        return registry_binding, None
    current_binding = _canonical_registry_binding()
    successor_proof = _legacy_control_registry_successor_proof(
        registry_binding, current_binding
    )
    return current_binding, successor_proof


def _existing_assignment_repair_revision_binding(
    registry_binding: RegistryBinding,
) -> RegistryBinding:
    binding, _successor_proof = _existing_assignment_repair_revision_authority(
        registry_binding
    )
    return binding


def _existing_assignment_repair_effective_request(
    request: dict[str, Any],
    registry_binding: RegistryBinding,
) -> dict[str, Any]:
    identity = _validate_registry_binding_identity(registry_binding["identity"])
    if request.get("registry_root") == identity["registry_root"]:
        return request
    return {**request, "registry_root": identity["registry_root"]}


def _existing_assignment_repair_authority(
    coordination: dict[str, Any],
    intent: dict[str, Any],
    acquisition: dict[str, Any],
    run_dir: Path,
    registry_binding: RegistryBinding,
    *,
    coordination_root: str,
    recovered_successor_proof: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], RegistryBinding, dict[str, Any] | None]:
    if coordination.get("status") != "coordinated":
        raise BureauPickupError(
            "existing-assignment-lease-repair-not-coordinated",
            details={"status": coordination.get("status")},
        )
    run = coordination.get("run")
    if not isinstance(run, dict):
        raise BureauPickupError("existing-assignment-lease-repair-run-missing")
    if run.get("state") not in ACTIVE_EXECUTION_STATES or run.get("error") is not None:
        raise BureauPickupError(
            "existing-assignment-lease-repair-run-not-active",
            details={"state": run.get("state"), "error": run.get("error")},
        )

    journal_identity = _journal_run_identity(run_dir, intent)
    expected_run = {
        key: journal_identity[key]
        for key in (
            "run_id",
            "task_id",
            "worker_id",
            "task_sha256",
            "plan_sha256",
            "envelope_sha256",
        )
    }
    mismatches = {
        key: {"expected": value, "observed": run.get(key)}
        for key, value in expected_run.items()
        if run.get(key) != value
    }
    if mismatches:
        raise BureauPickupError(
            "existing-assignment-lease-repair-run-identity-drift",
            details={"mismatches": mismatches},
        )

    _validated_existing_assignment_repair_acquisition(intent, acquisition)
    if coordination.get("claim_intent_sha256") != intent["intent_sha256"]:
        raise BureauPickupError("existing-assignment-lease-repair-intent-drift")
    release = coordination.get("release")
    expected_release = {
        "required": bool(intent["required_resource_keys"]),
        "owner_id": intent["lease_owner_id"],
        "resource_keys": intent["required_resource_keys"],
        "claim_intent_sha256": intent["intent_sha256"],
    }
    if not isinstance(release, dict):
        raise BureauPickupError(
            "existing-assignment-lease-repair-release-binding-missing"
        )
    release_mismatches = {
        key: {"expected": value, "observed": release.get(key)}
        for key, value in expected_release.items()
        if release.get(key) != value
    }
    if release_mismatches:
        raise BureauPickupError(
            "existing-assignment-lease-repair-release-binding-drift",
            details={"mismatches": release_mismatches},
        )

    binding = _classify_execution_binding(run)
    if binding["classification"] not in {"actively_bound", "stale"}:
        raise BureauPickupError(
            "existing-assignment-execution-not-bound",
            details={
                "action": "repair-existing-assignment-lease-binding",
                "run_id": run.get("run_id"),
                "state": run.get("state"),
                "heartbeat_age_seconds": binding.get("heartbeat_age_seconds"),
                "heartbeat_parse_error": binding.get("heartbeat_parse_error"),
                "missing_bindings": binding.get("missing_bindings"),
                "reason_codes": binding.get("reason_codes"),
                "execution_binding": binding,
                "does_not_establish": binding.get("does_not_establish"),
            },
        )
    external = _existing_assignment_repair_external_binding(run)
    if recovered_successor_proof is None:
        revision_binding, successor_proof = (
            _existing_assignment_repair_revision_authority(registry_binding)
        )
    else:
        revision_binding, successor_proof = (
            _existing_assignment_repair_revision_authority(
                registry_binding,
                recovered_successor_proof=recovered_successor_proof,
            )
        )
    _bound_bureau_call(
        revision_binding,
        lambda: _current_registry_revision_proof(
            revision_binding,
            intent,
            coordination_root=coordination_root,
        ),
    )
    return journal_identity, external, revision_binding, successor_proof


def _lease_repair_receipt_sha256(receipt: dict[str, Any]) -> str:
    claimed = receipt.get("receipt_sha256")
    payload = dict(receipt)
    payload.pop("receipt_sha256", None)
    if (
        not isinstance(claimed, str)
        or SHA256_RE.fullmatch(claimed) is None
        or _sha256(payload) != claimed
    ):
        raise BureauPickupError("existing-assignment-lease-repair-receipt-invalid")
    return claimed


_LEGACY_CONTROL_REGISTRY_SUCCESSOR_PROOF_FIELDS = frozenset(
    {
        "legacy_registry_root",
        "legacy_registry_binding_sha256",
        "canonical_registry_root",
        "canonical_registry_binding_sha256",
        "canonical_registry_binding_identity",
        "canonical_source_commit",
        "control_head",
        "control_branch",
        "control_upstream",
        "ancestor_proven",
    }
)


def _validated_legacy_control_registry_successor_proof(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != _LEGACY_CONTROL_REGISTRY_SUCCESSOR_PROOF_FIELDS:
        raise BureauPickupError(
            "existing-assignment-lease-repair-successor-proof-invalid"
        )
    for key in (
        "legacy_registry_root",
        "canonical_registry_root",
        "control_branch",
        "control_upstream",
    ):
        item = value.get(key)
        if not isinstance(item, str) or not item or item != item.strip() or "\x00" in item:
            raise BureauPickupError(
                "existing-assignment-lease-repair-successor-proof-invalid",
                details={"field": key},
            )
    for key in (
        "legacy_registry_binding_sha256",
        "canonical_registry_binding_sha256",
    ):
        item = value.get(key)
        if not isinstance(item, str) or SHA256_RE.fullmatch(item) is None:
            raise BureauPickupError(
                "existing-assignment-lease-repair-successor-proof-invalid",
                details={"field": key},
            )
    if (
        value["legacy_registry_root"] != str(bureau_leases.BUREAU_CONTROL_ROOT)
        or value["control_branch"] != bureau_leases.BUREAU_CONTROL_BRANCH
        or value["control_upstream"] != bureau_leases.BUREAU_CONTROL_UPSTREAM
    ):
        raise BureauPickupError(
            "existing-assignment-lease-repair-successor-proof-invalid",
            details={"reason": "control-binding-mismatch"},
        )
    for key in ("canonical_source_commit", "control_head"):
        item = value.get(key)
        if not isinstance(item, str) or re.fullmatch(r"[0-9a-f]{40}", item) is None:
            raise BureauPickupError(
                "existing-assignment-lease-repair-successor-proof-invalid",
                details={"field": key},
            )
    canonical_identity = value.get("canonical_registry_binding_identity")
    canonical_fields = {
        "schema_version",
        "kind",
        "registry_root",
        "source_commit",
        "registry_tree_sha256",
        "launcher_sha256",
        "manifest_sha256",
        "inventory_path",
        "inventory_sha256",
        "binding_sha256",
    }
    if not isinstance(canonical_identity, dict) or set(canonical_identity) != canonical_fields:
        raise BureauPickupError(
            "existing-assignment-lease-repair-successor-proof-invalid",
            details={"field": "canonical_registry_binding_identity"},
        )
    canonical_payload = dict(canonical_identity)
    canonical_claimed = canonical_payload.pop("binding_sha256", None)
    if (
        canonical_identity.get("schema_version") != SCHEMA_VERSION
        or canonical_identity.get("kind") != "canonical-registry-binding"
        or not isinstance(canonical_claimed, str)
        or SHA256_RE.fullmatch(canonical_claimed) is None
        or _sha256(canonical_payload) != canonical_claimed
        or canonical_claimed != value["canonical_registry_binding_sha256"]
        or canonical_identity.get("registry_root") != value["canonical_registry_root"]
        or canonical_identity.get("source_commit") != value["canonical_source_commit"]
    ):
        raise BureauPickupError(
            "existing-assignment-lease-repair-successor-proof-invalid",
            details={"field": "canonical_registry_binding_identity"},
        )
    for field in (
        "registry_tree_sha256",
        "launcher_sha256",
        "manifest_sha256",
        "inventory_sha256",
    ):
        item = canonical_identity.get(field)
        if not isinstance(item, str) or SHA256_RE.fullmatch(item) is None:
            raise BureauPickupError(
                "existing-assignment-lease-repair-successor-proof-invalid",
                details={"field": f"canonical_registry_binding_identity.{field}"},
            )
    inventory_path = canonical_identity.get("inventory_path")
    if (
        not isinstance(inventory_path, str)
        or inventory_path
        != str(Path(value["canonical_registry_root"]) / ".bureau-runtime-snapshot.json")
    ):
        raise BureauPickupError(
            "existing-assignment-lease-repair-successor-proof-invalid",
            details={"field": "canonical_registry_binding_identity.inventory_path"},
        )
    if value.get("ancestor_proven") is not True:
        raise BureauPickupError(
            "existing-assignment-lease-repair-successor-proof-invalid",
            details={"field": "ancestor_proven"},
        )
    return dict(value)


def _validated_lease_repair_successor_proof_obligation(
    run_dir: Path,
    intent: dict[str, Any],
    journal_identity: dict[str, Any],
    receipt: dict[str, Any],
) -> dict[str, Any]:
    _lease_repair_receipt_sha256(receipt)
    expected_fields = {
        "schema_version",
        "kind",
        "run_id",
        "task_id",
        "worker_id",
        "task_sha256",
        "plan_sha256",
        "envelope_sha256",
        "claim_intent_sha256",
        "successor_proof",
        "successor_proof_sha256",
        "receipt_sha256",
    }
    if set(receipt) != expected_fields:
        raise BureauPickupError(
            "existing-assignment-lease-repair-successor-proof-receipt-invalid",
            details={
                "expected_fields": sorted(expected_fields),
                "observed_fields": sorted(receipt),
            },
        )
    expected_binding = {
        "schema_version": SCHEMA_VERSION,
        "kind": "grabowski_bureau_pickup_registry_successor_proof",
        "run_id": intent["run_id"],
        "task_id": intent["task_id"],
        "worker_id": intent["worker_id"],
        "task_sha256": intent["task_sha256"],
        "plan_sha256": intent["plan_sha256"],
        "envelope_sha256": journal_identity["envelope_sha256"],
        "claim_intent_sha256": intent["intent_sha256"],
    }
    mismatches = {
        key: {"expected": expected, "observed": receipt.get(key)}
        for key, expected in expected_binding.items()
        if receipt.get(key) != expected
    }
    if mismatches:
        raise BureauPickupError(
            "existing-assignment-lease-repair-successor-proof-receipt-invalid",
            details={"mismatches": mismatches},
        )
    proof = _validated_legacy_control_registry_successor_proof(
        receipt["successor_proof"]
    )
    if receipt.get("successor_proof_sha256") != _sha256(proof):
        raise BureauPickupError(
            "existing-assignment-lease-repair-successor-proof-receipt-invalid",
            details={"reason": "proof-digest-mismatch"},
        )
    journal_registry_identity = _validate_registry_binding_identity(
        _read_bound_json(run_dir / "registry-binding.json", label="registry-binding")
    )
    if (
        proof["legacy_registry_binding_sha256"]
        != journal_registry_identity["binding_sha256"]
        or proof["legacy_registry_root"] != journal_registry_identity["registry_root"]
    ):
        raise BureauPickupError(
            "existing-assignment-lease-repair-successor-proof-receipt-invalid",
            details={"reason": "legacy-registry-binding-mismatch"},
        )
    return {**receipt, "successor_proof": proof}


def _lease_repair_successor_proof_intent_path(
    run_dir: Path, intent: dict[str, Any]
) -> Path:
    intent_sha256 = intent.get("intent_sha256")
    if not isinstance(intent_sha256, str) or SHA256_RE.fullmatch(intent_sha256) is None:
        raise BureauPickupError(
            "existing-assignment-lease-repair-successor-proof-receipt-invalid",
            details={"field": "intent_sha256"},
        )
    return run_dir / (
        "lease-repair-registry-successor-proof-intent-"
        f"{intent_sha256}.json"
    )


def _lease_repair_successor_proof_obligation_from_intent(
    run_dir: Path, intent: dict[str, Any]
) -> dict[str, Any] | None:
    path = _lease_repair_successor_proof_intent_path(run_dir, intent)
    label = "lease-repair-registry-successor-proof-intent"
    try:
        receipt = _read_bound_json(path, label=label)
    except BureauPickupError as exc:
        if exc.code == f"{label}-missing":
            return None
        raise BureauPickupError(
            "existing-assignment-lease-repair-successor-proof-receipt-invalid",
            details={"cause_code": exc.code},
        ) from exc
    journal_identity = _journal_run_identity(run_dir, intent)
    return _validated_lease_repair_successor_proof_obligation(
        run_dir, intent, journal_identity, receipt
    )


def _persist_lease_repair_successor_proof_obligation(
    run_dir: Path,
    intent: dict[str, Any],
    journal_identity: dict[str, Any],
    successor_proof: dict[str, Any] | None,
) -> dict[str, Any] | None:
    if successor_proof is None:
        return None
    proof = _validated_legacy_control_registry_successor_proof(successor_proof)
    receipt = {
        "schema_version": SCHEMA_VERSION,
        "kind": "grabowski_bureau_pickup_registry_successor_proof",
        "run_id": intent["run_id"],
        "task_id": intent["task_id"],
        "worker_id": intent["worker_id"],
        "task_sha256": intent["task_sha256"],
        "plan_sha256": intent["plan_sha256"],
        "envelope_sha256": journal_identity["envelope_sha256"],
        "claim_intent_sha256": intent["intent_sha256"],
        "successor_proof": proof,
        "successor_proof_sha256": _sha256(proof),
    }
    receipt["receipt_sha256"] = _sha256(receipt)
    filename = (
        "lease-repair-registry-successor-proof-"
        f"{receipt['receipt_sha256']}.json"
    )
    intent_path = _lease_repair_successor_proof_intent_path(run_dir, intent)
    _write_bound_json(intent_path, receipt)
    _write_bound_json(run_dir / filename, receipt)
    intent_persisted = _read_bound_json(
        intent_path, label="lease-repair-registry-successor-proof-intent"
    )
    persisted = _read_bound_json(
        run_dir / filename, label="lease-repair-registry-successor-proof"
    )
    if intent_persisted != receipt or persisted != receipt:
        raise BureauPickupError(
            "existing-assignment-lease-repair-successor-proof-receipt-drift"
        )
    validated = _validated_lease_repair_successor_proof_obligation(
        run_dir, intent, journal_identity, persisted
    )
    if (
        _validated_lease_repair_successor_proof_obligation(
            run_dir, intent, journal_identity, intent_persisted
        )
        != validated
    ):
        raise BureauPickupError(
            "existing-assignment-lease-repair-successor-proof-receipt-drift"
        )
    return validated


def _lease_repair_successor_proof_obligation_from_receipt(
    run_dir: Path,
    intent: dict[str, Any],
    receipt: dict[str, Any],
) -> dict[str, Any] | None:
    receipt_sha256 = receipt.get("registry_successor_proof_receipt_sha256")
    if receipt_sha256 is None:
        return None
    if not isinstance(receipt_sha256, str) or SHA256_RE.fullmatch(receipt_sha256) is None:
        raise BureauPickupError(
            "existing-assignment-lease-repair-successor-proof-receipt-invalid"
        )
    filename = f"lease-repair-registry-successor-proof-{receipt_sha256}.json"
    proof_receipt = _read_bound_json(
        run_dir / filename, label="lease-repair-registry-successor-proof"
    )
    if proof_receipt.get("receipt_sha256") != receipt_sha256:
        raise BureauPickupError(
            "existing-assignment-lease-repair-successor-proof-receipt-invalid",
            details={"reason": "receipt-digest-reference-mismatch"},
        )
    journal_identity = _journal_run_identity(run_dir, intent)
    return _validated_lease_repair_successor_proof_obligation(
        run_dir, intent, journal_identity, proof_receipt
    )


def _validated_lease_repair_receipt(
    run_dir: Path, filename: str, receipt: dict[str, Any]
) -> dict[str, Any]:
    _lease_repair_receipt_sha256(receipt)
    _write_bound_json(run_dir / filename, receipt)
    persisted = _read_bound_json(
        run_dir / filename, label=filename.removesuffix(".json")
    )
    if persisted != receipt:
        raise BureauPickupError("existing-assignment-lease-repair-receipt-drift")
    return persisted


def _validated_persisted_lease_repair_external_binding(
    value: Any,
) -> dict[str, Any]:
    expected_keys = {
        "external_unbound",
        "external_system",
        "external_id",
        "external_state",
        "external_observed_at",
    }
    if not isinstance(value, dict) or set(value) != expected_keys:
        raise BureauPickupError(
            "existing-assignment-lease-repair-receipt-invalid",
            details={"reason": "external-binding-fields"},
        )
    external_unbound = value["external_unbound"]
    fields = (
        "external_system",
        "external_id",
        "external_state",
        "external_observed_at",
    )
    if type(external_unbound) is not bool:
        raise BureauPickupError(
            "existing-assignment-lease-repair-receipt-invalid",
            details={"reason": "external-unbound-invalid"},
        )
    if external_unbound:
        if any(value[field] is not None for field in fields):
            raise BureauPickupError(
                "existing-assignment-lease-repair-receipt-invalid",
                details={"reason": "external-unbound-conflict"},
            )
        return dict(value)
    if any(
        not isinstance(value[field], str)
        or not value[field]
        or value[field] != value[field].strip()
        or "\x00" in value[field]
        for field in fields
    ):
        raise BureauPickupError(
            "existing-assignment-lease-repair-receipt-invalid",
            details={"reason": "external-binding-invalid"},
        )
    if value["external_state"] not in ACTIVE_EXTERNAL_STATES:
        raise BureauPickupError(
            "existing-assignment-lease-repair-receipt-invalid",
            details={"reason": "external-state-invalid"},
        )
    _, parse_error = _parse_utc_timestamp(value["external_observed_at"])
    if parse_error is not None:
        raise BureauPickupError(
            "existing-assignment-lease-repair-receipt-invalid",
            details={"reason": "external-observation-invalid"},
        )
    return dict(value)


def _valid_lease_repair_resource_keys(value: Any) -> bool:
    return (
        isinstance(value, list)
        and all(isinstance(item, str) for item in value)
        and value == sorted(set(value))
    )


def _validated_lease_repair_generation(
    value: Any,
    generation_sha256: Any,
    intent: dict[str, Any],
) -> list[dict[str, Any]]:
    if (
        not isinstance(value, list)
        or not value
        or len(value) != len(intent["required_resource_keys"])
        or not isinstance(generation_sha256, str)
        or SHA256_RE.fullmatch(generation_sha256) is None
    ):
        raise BureauPickupError(
            "existing-assignment-lease-repair-receipt-generation-invalid"
        )
    expected_fields = set(LEASE_IDENTITY_FIELDS)
    generation: list[dict[str, Any]] = []
    resource_keys: list[str] = []
    for item in value:
        if not isinstance(item, dict) or set(item) != expected_fields:
            raise BureauPickupError(
                "existing-assignment-lease-repair-receipt-generation-invalid"
            )
        resource_key = item.get("resource_key")
        owner_id = item.get("owner_id")
        metadata_sha256 = item.get("metadata_sha256")
        acquired_at = _lease_timestamp(item, "acquired_at_unix")
        updated_at = _lease_timestamp(item, "updated_at_unix")
        expires_at = _lease_timestamp(item, "expires_at_unix")
        if (
            not isinstance(resource_key, str)
            or not resource_key
            or owner_id != intent["lease_owner_id"]
            or not isinstance(metadata_sha256, str)
            or SHA256_RE.fullmatch(metadata_sha256) is None
            or acquired_at is None
            or updated_at is None
            or expires_at is None
            or acquired_at > updated_at
            or updated_at >= expires_at
        ):
            raise BureauPickupError(
                "existing-assignment-lease-repair-receipt-generation-invalid"
            )
        generation.append(dict(item))
        resource_keys.append(resource_key)
    if (
        resource_keys != intent["required_resource_keys"]
        or resource_keys != sorted(set(resource_keys))
        or _sha256(generation) != generation_sha256
    ):
        raise BureauPickupError(
            "existing-assignment-lease-repair-receipt-generation-invalid"
        )
    return generation


def _current_lease_repair_generation(
    intent: dict[str, Any], *, required: bool
) -> list[dict[str, Any]] | None:
    generation: list[dict[str, Any]] = []
    now = resources._now()
    for resource_key in intent["required_resource_keys"]:
        observed = resources.inspect_resource(resource_key)
        if not isinstance(observed, dict) or observed.get("owner_id") != intent[
            "lease_owner_id"
        ]:
            if required:
                raise BureauPickupError(
                    "existing-assignment-lease-repair-generation-unavailable",
                    details={"resource_key": resource_key},
                )
            return None
        try:
            snapshot = _lease_snapshot(observed)
        except (KeyError, TypeError) as exc:
            if required:
                raise BureauPickupError(
                    "existing-assignment-lease-repair-generation-unavailable",
                    details={"resource_key": resource_key},
                ) from exc
            return None
        expires_at = _lease_timestamp(snapshot, "expires_at_unix")
        if expires_at is None or expires_at <= now:
            if required:
                raise BureauPickupError(
                    "existing-assignment-lease-repair-generation-unavailable",
                    details={"resource_key": resource_key},
                )
            return None
        generation.append(snapshot)
    generation_sha256 = _sha256(generation)
    return _validated_lease_repair_generation(
        generation, generation_sha256, intent
    )


def _persist_lease_repair_receipt(
    run_dir: Path, legacy_filename: str, receipt: dict[str, Any]
) -> dict[str, Any]:
    receipt_sha256 = _lease_repair_receipt_sha256(receipt)
    immutable_filename = f"lease-repair-obligation-{receipt_sha256}.json"
    persisted = _validated_lease_repair_receipt(
        run_dir, immutable_filename, receipt
    )
    legacy_path = run_dir / legacy_filename
    legacy_label = legacy_filename.removesuffix(".json")
    try:
        legacy = _read_bound_json(legacy_path, label=legacy_label)
    except BureauPickupError as exc:
        if exc.code != f"{legacy_label}-missing":
            raise BureauPickupError(
                "existing-assignment-lease-repair-receipt-invalid",
                details={"filename": legacy_filename, "cause_code": exc.code},
            ) from exc
        _write_bound_json(legacy_path, persisted)
    else:
        _lease_repair_receipt_sha256(legacy)
    return persisted


def _validate_existing_assignment_lease_repair_receipt(
    filename: str,
    expected_kind: str | None,
    receipt: dict[str, Any],
    run_dir: Path,
    intent: dict[str, Any],
    request: dict[str, Any],
    acquisition: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    _lease_repair_receipt_sha256(receipt)
    observed_kind = receipt.get("kind")
    allowed_kinds = {
        "grabowski_bureau_pickup_lease_reacquire",
        "grabowski_bureau_pickup_lease_rebind",
    }
    if (
        observed_kind not in allowed_kinds
        or (expected_kind is not None and observed_kind != expected_kind)
    ):
        raise BureauPickupError(
            "existing-assignment-lease-repair-receipt-invalid",
            details={"filename": filename, "reason": "kind-mismatch"},
        )
    journal_identity = _journal_run_identity(run_dir, intent)
    leases_by_key = _validated_existing_assignment_repair_acquisition(
        intent, acquisition
    )
    common_fields = {
        "schema_version",
        "kind",
        "run_id",
        "task_id",
        "worker_id",
        "task_sha256",
        "plan_sha256",
        "envelope_sha256",
        "claim_intent_sha256",
        "external_binding",
        "resource_keys",
        "lease_generation",
        "lease_generation_sha256",
        "receipt_sha256",
    }
    if "registry_successor_proof_receipt_sha256" in receipt:
        common_fields.add("registry_successor_proof_receipt_sha256")
    expected_fields = common_fields | (
        {"groups"}
        if observed_kind == "grabowski_bureau_pickup_lease_reacquire"
        else {"group", "metadata_sha256"}
    )
    if set(receipt) != expected_fields:
        raise BureauPickupError(
            "existing-assignment-lease-repair-receipt-invalid",
            details={
                "filename": filename,
                "expected_fields": sorted(expected_fields),
                "observed_fields": sorted(receipt),
            },
        )
    expected_binding = {
        "schema_version": SCHEMA_VERSION,
        "kind": observed_kind,
        "run_id": intent["run_id"],
        "task_id": intent["task_id"],
        "worker_id": intent["worker_id"],
        "task_sha256": intent["task_sha256"],
        "plan_sha256": intent["plan_sha256"],
        "envelope_sha256": journal_identity["envelope_sha256"],
        "claim_intent_sha256": intent["intent_sha256"],
    }
    binding_mismatches = {
        key: {"expected": value, "observed": receipt.get(key)}
        for key, value in expected_binding.items()
        if receipt.get(key) != value
    }
    if binding_mismatches:
        raise BureauPickupError(
            "existing-assignment-lease-repair-receipt-binding-mismatch",
            details={"filename": filename, "mismatches": binding_mismatches},
        )
    external = _validated_persisted_lease_repair_external_binding(
        receipt["external_binding"]
    )
    _lease_repair_successor_proof_obligation_from_receipt(
        run_dir, intent, receipt
    )
    if not _valid_lease_repair_resource_keys(receipt["resource_keys"]):
        raise BureauPickupError(
            "existing-assignment-lease-repair-receipt-resource-mismatch"
        )
    _validated_lease_repair_generation(
        receipt["lease_generation"],
        receipt["lease_generation_sha256"],
        intent,
    )
    groups = _acquisition_groups(
        intent, request,
        derived_repository_scopes=acquisition.get("derived_repository_scopes"),
    )
    groups_by_name = {group["name"]: group for group in groups}
    if len(groups_by_name) != len(groups):
        raise BureauPickupError(
            "existing-assignment-lease-repair-receipt-resource-mismatch",
            details={"reason": "acquisition-groups-ambiguous"},
        )

    if observed_kind == "grabowski_bureau_pickup_lease_reacquire":
        receipt_groups = receipt["groups"]
        if not isinstance(receipt_groups, list) or not receipt_groups:
            raise BureauPickupError(
                "existing-assignment-lease-repair-receipt-resource-mismatch"
            )
        seen_groups: set[str] = set()
        rebound_keys: list[str] = []
        for receipt_group in receipt_groups:
            expected_group_fields = {
                "group",
                "resource_keys",
                "reacquired_resource_keys",
                "method",
            }
            if (
                not isinstance(receipt_group, dict)
                or set(receipt_group) != expected_group_fields
            ):
                raise BureauPickupError(
                    "existing-assignment-lease-repair-receipt-resource-mismatch"
                )
            group_name = receipt_group["group"]
            method = receipt_group["method"]
            if not isinstance(group_name, str) or not isinstance(method, str):
                raise BureauPickupError(
                    "existing-assignment-lease-repair-receipt-resource-mismatch"
                )
            group = groups_by_name.get(group_name)
            reacquired_keys = receipt_group["reacquired_resource_keys"]
            if (
                group is None
                or group_name in seen_groups
                or receipt_group["resource_keys"] != group["resource_keys"]
                or not _valid_lease_repair_resource_keys(reacquired_keys)
                or not reacquired_keys
                or not set(reacquired_keys).issubset(group["resource_keys"])
                or method not in {"acquire", "same-owner-rebind"}
            ):
                raise BureauPickupError(
                    "existing-assignment-lease-repair-receipt-resource-mismatch"
                )
            expected_purpose = (
                f"Bureau coordinated pickup {intent['run_id']} group {group_name}"
            )
            if any(
                leases_by_key[key].get("purpose") != expected_purpose
                for key in group["resource_keys"]
            ):
                raise BureauPickupError(
                    "existing-assignment-lease-repair-receipt-resource-mismatch"
                )
            seen_groups.add(group_name)
            rebound_keys.extend(reacquired_keys)
        if (
            receipt["resource_keys"] != sorted(rebound_keys)
            or len(rebound_keys) != len(set(rebound_keys))
        ):
            raise BureauPickupError(
                "existing-assignment-lease-repair-receipt-resource-mismatch"
            )
    else:
        metadata_sha256 = receipt["metadata_sha256"]
        if len(groups) != 1:
            raise BureauPickupError(
                "existing-assignment-lease-repair-receipt-resource-mismatch"
            )
        group = groups[0]
        expected_metadata_values = [
            lease.get("metadata_sha256") for lease in leases_by_key.values()
        ]
        if (
            receipt["group"] != group["name"]
            or receipt["resource_keys"] != group["resource_keys"]
            or any(
                not isinstance(value, str) or SHA256_RE.fullmatch(value) is None
                for value in expected_metadata_values
            )
            or len(set(expected_metadata_values)) != 1
            or not isinstance(metadata_sha256, str)
            or SHA256_RE.fullmatch(metadata_sha256) is None
            or metadata_sha256 != expected_metadata_values[0]
        ):
            raise BureauPickupError(
                "existing-assignment-lease-repair-receipt-resource-mismatch"
            )
    return receipt, journal_identity, external


def _read_existing_assignment_lease_repair_obligation(
    run_dir: Path,
    intent: dict[str, Any],
    request: dict[str, Any],
    acquisition: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]] | None:
    specs: list[tuple[Path, str | None]] = [
        (run_dir / "lease-reacquire.json", "grabowski_bureau_pickup_lease_reacquire"),
        (run_dir / "lease-rebind.json", "grabowski_bureau_pickup_lease_rebind"),
    ]
    specs.extend(
        (path, None)
        for path in sorted(run_dir.glob("lease-repair-obligation-*.json"))
    )
    by_sha256: dict[str, tuple[str, str | None, dict[str, Any]]] = {}
    for path, expected_kind in specs:
        filename = path.name
        label = filename.removesuffix(".json")
        try:
            receipt = _read_bound_json(path, label=label)
        except BureauPickupError as exc:
            if exc.code == f"{label}-missing":
                continue
            raise BureauPickupError(
                "existing-assignment-lease-repair-receipt-invalid",
                details={"filename": filename, "cause_code": exc.code},
            ) from exc
        receipt_sha256 = _lease_repair_receipt_sha256(receipt)
        if expected_kind is None:
            expected_filename = f"lease-repair-obligation-{receipt_sha256}.json"
            if filename != expected_filename:
                raise BureauPickupError(
                    "existing-assignment-lease-repair-receipt-invalid",
                    details={"filename": filename, "reason": "filename-binding"},
                )
        elif receipt.get("kind") != expected_kind:
            raise BureauPickupError(
                "existing-assignment-lease-repair-receipt-invalid",
                details={"filename": filename, "reason": "kind-mismatch"},
            )
        prior = by_sha256.get(receipt_sha256)
        if prior is not None:
            if prior[2] != receipt:
                raise BureauPickupError(
                    "existing-assignment-lease-repair-receipt-invalid",
                    details={"filename": filename, "reason": "digest-alias-conflict"},
                )
            continue
        by_sha256[receipt_sha256] = (filename, expected_kind, receipt)
    if not by_sha256:
        return None

    validated = [
        _validate_existing_assignment_lease_repair_receipt(
            filename, expected_kind, receipt, run_dir, intent, request, acquisition
        )
        for filename, expected_kind, receipt in by_sha256.values()
    ]
    current_generation = _current_lease_repair_generation(intent, required=False)
    if current_generation is None:
        return None
    current_generation_sha256 = _sha256(current_generation)
    matching = [
        item
        for item in validated
        if item[0]["lease_generation_sha256"] == current_generation_sha256
        and item[0]["lease_generation"] == current_generation
    ]
    if len(matching) > 1:
        raise BureauPickupError(
            "existing-assignment-lease-repair-receipt-ambiguous",
            details={
                "receipt_sha256": sorted(item[0]["receipt_sha256"] for item in matching)
            },
        )
    if not matching:
        return None
    return matching[0]

def _lease_repair_activity_id(receipt_sha256: str) -> str:
    if SHA256_RE.fullmatch(receipt_sha256) is None:
        raise BureauPickupError("existing-assignment-lease-repair-receipt-invalid")
    return f"lease-repair:{receipt_sha256}"


def _bound_activity_binding(
    intent: dict[str, Any],
    journal_identity: dict[str, Any],
    external: dict[str, Any],
    activity_id: str,
) -> dict[str, Any]:
    if external["external_unbound"]:
        external_binding = {"status": "explicitly-unbound"}
    else:
        external_binding = {
            "status": "bound",
            "external_system": external["external_system"],
            "external_id": external["external_id"],
            "external_state": external["external_state"],
            "external_observed_at": external["external_observed_at"],
        }
    return {
        "activity_id": activity_id,
        "run_id": intent["run_id"],
        "task_id": intent["task_id"],
        "worker_id": intent["worker_id"],
        "task_sha256": intent["task_sha256"],
        "plan_sha256": intent["plan_sha256"],
        "envelope_sha256": journal_identity["envelope_sha256"],
        "external_binding": external_binding,
    }


def _read_lease_repair_activity_status(
    intent: dict[str, Any],
    request: dict[str, Any],
    registry_binding: RegistryBinding,
    activity_id: str,
    *,
    heartbeat_error: Exception | None = None,
) -> dict[str, Any]:
    try:
        return _bound_bureau_call(
            registry_binding,
            lambda: _coordination_status(
                intent["run_id"],
                registry_root=request["registry_root"],
                coordination_root=request["coordination_root"],
                activity_id=activity_id,
            ),
        )
    except Exception as exc:
        raise BureauPickupError(
            "existing-assignment-lease-repair-heartbeat-outcome-unknown",
            details={
                "run_id": intent["run_id"],
                "activity_id": activity_id,
                "rebind_required": True,
                "lease_mutation_committed": True,
                "heartbeat_error_type": (
                    type(heartbeat_error).__name__ if heartbeat_error else None
                ),
                "readback_error_type": type(exc).__name__,
            },
        ) from exc


def _validate_lease_repair_activity_status(
    readback: Any,
    intent: dict[str, Any],
    acquisition: dict[str, Any],
    journal_identity: dict[str, Any],
    external: dict[str, Any],
    activity_id: str,
    *,
    action: str,
) -> dict[str, Any]:
    if not isinstance(readback, dict) or _adapter_outcome_unknown(
        readback, run_id=intent["run_id"]
    ):
        raise BureauPickupError(
            "existing-assignment-lease-repair-heartbeat-outcome-unknown",
            details={
                "run_id": intent["run_id"],
                "activity_id": activity_id,
                "rebind_required": True,
                "lease_mutation_committed": True,
                "coordination": readback,
            },
        )
    if "bound_activity" not in readback:
        raise BureauPickupError(
            "existing-assignment-lease-repair-heartbeat-outcome-unknown",
            details={
                "run_id": intent["run_id"],
                "activity_id": activity_id,
                "rebind_required": True,
                "lease_mutation_committed": True,
                "definitively_missing": False,
            },
        )
    bound_activity_status = readback["bound_activity"]
    expected_status_keys = {
        "schema_version",
        "kind",
        "status",
        "run_id",
        "activity_id",
        "bound_activity",
    }
    expected_status_binding = {
        "schema_version": SCHEMA_VERSION,
        "kind": "bureau_bound_activity_status",
        "run_id": intent["run_id"],
        "activity_id": activity_id,
    }
    if not isinstance(bound_activity_status, dict):
        raise BureauPickupError(
            "existing-assignment-lease-repair-heartbeat-readback-conflict",
            details={"run_id": intent["run_id"], "activity_id": activity_id},
        )
    status_mismatches = {
        key: {"expected": value, "observed": bound_activity_status.get(key)}
        for key, value in expected_status_binding.items()
        if bound_activity_status.get(key) != value
    }
    if set(bound_activity_status) != expected_status_keys or status_mismatches:
        raise BureauPickupError(
            "existing-assignment-lease-repair-heartbeat-readback-conflict",
            details={
                "run_id": intent["run_id"],
                "activity_id": activity_id,
                "expected_fields": sorted(expected_status_keys),
                "observed_fields": sorted(bound_activity_status),
                "mismatches": status_mismatches,
            },
        )
    status = bound_activity_status["status"]
    bound_activity = bound_activity_status["bound_activity"]
    if status == "missing":
        if bound_activity is not None:
            raise BureauPickupError(
                "existing-assignment-lease-repair-heartbeat-readback-conflict",
                details={"run_id": intent["run_id"], "activity_id": activity_id},
            )
        raise BureauPickupError(
            "existing-assignment-lease-repair-heartbeat-readback-missing",
            details={
                "run_id": intent["run_id"],
                "activity_id": activity_id,
                "rebind_required": True,
                "lease_mutation_committed": True,
                "definitively_missing": True,
            },
        )
    if status != "recorded" or not isinstance(bound_activity, dict):
        raise BureauPickupError(
            "existing-assignment-lease-repair-heartbeat-readback-conflict",
            details={"run_id": intent["run_id"], "activity_id": activity_id},
        )
    expected_event_keys = {
        "kind",
        "source",
        "outcome",
        "activity",
        "evidence",
        "heartbeat_at",
    }
    expected_event_binding = {
        "kind": "bureau.bound_activity_heartbeat",
        "source": "bound-activity",
        "outcome": "succeeded",
    }
    event_mismatches = {
        key: {"expected": value, "observed": bound_activity.get(key)}
        for key, value in expected_event_binding.items()
        if bound_activity.get(key) != value
    }
    if set(bound_activity) != expected_event_keys or event_mismatches:
        raise BureauPickupError(
            "existing-assignment-lease-repair-heartbeat-readback-conflict",
            details={
                "run_id": intent["run_id"],
                "activity_id": activity_id,
                "expected_fields": sorted(expected_event_keys),
                "observed_fields": sorted(bound_activity),
                "mismatches": event_mismatches,
            },
        )
    expected_activity = _bound_activity_binding(
        intent, journal_identity, external, activity_id
    )
    activity = bound_activity["activity"]
    if activity != expected_activity:
        observed_activity = activity if isinstance(activity, dict) else {}
        activity_mismatches = {
            key: {"expected": value, "observed": observed_activity.get(key)}
            for key, value in expected_activity.items()
            if observed_activity.get(key) != value
        }
        raise BureauPickupError(
            "existing-assignment-lease-repair-heartbeat-readback-conflict",
            details={
                "run_id": intent["run_id"],
                "activity_id": activity_id,
                "mismatches": activity_mismatches,
            },
        )
    evidence = bound_activity["evidence"]
    evidence_error: str | None = None
    evidence_mismatches: dict[str, Any] = {}
    if not isinstance(evidence, dict):
        evidence_error = "evidence-not-object"
    elif external["external_unbound"]:
        expected_evidence = {
            "source": "exact-run-binding",
            "binding_status": "explicitly-unbound",
        }
        if evidence != expected_evidence:
            evidence_error = "unbound-evidence-mismatch"
            evidence_mismatches = {
                key: {"expected": value, "observed": evidence.get(key)}
                for key, value in expected_evidence.items()
                if evidence.get(key) != value
            }
            if set(evidence) != set(expected_evidence):
                evidence_mismatches["fields"] = {
                    "expected": sorted(expected_evidence),
                    "observed": sorted(evidence),
                }
    else:
        expected_evidence_keys = {
            "source",
            "external_system",
            "external_id",
            "observed_state",
            "observed_at",
        }
        if set(evidence) != expected_evidence_keys:
            evidence_error = "bound-evidence-fields-mismatch"
            evidence_mismatches["fields"] = {
                "expected": sorted(expected_evidence_keys),
                "observed": sorted(evidence),
            }
        expected_evidence_binding = {
            "source": "adapter.observe",
            "external_system": external["external_system"],
            "external_id": external["external_id"],
        }
        binding_mismatches = {
            key: {"expected": value, "observed": evidence.get(key)}
            for key, value in expected_evidence_binding.items()
            if evidence.get(key) != value
        }
        if binding_mismatches:
            evidence_error = evidence_error or "bound-evidence-binding-mismatch"
            evidence_mismatches.update(binding_mismatches)
        observed_state = evidence.get("observed_state")
        if observed_state not in BOUND_ACTIVITY_SUCCESSFUL_EXTERNAL_STATES:
            evidence_error = evidence_error or "bound-evidence-state-invalid"
            evidence_mismatches["observed_state"] = {
                "expected": sorted(BOUND_ACTIVITY_SUCCESSFUL_EXTERNAL_STATES),
                "observed": observed_state,
            }
        observed_at = evidence.get("observed_at")
        _, observed_at_parse_error = _parse_utc_timestamp(observed_at)
        if (
            observed_at_parse_error is not None
            or not isinstance(observed_at, str)
            or observed_at != observed_at.strip()
        ):
            evidence_error = evidence_error or "bound-evidence-observed-at-invalid"
            evidence_mismatches["observed_at"] = {
                "expected": "valid trimmed UTC timestamp",
                "observed": observed_at,
            }
        elif observed_at == external["external_observed_at"]:
            evidence_error = evidence_error or "bound-evidence-observed-at-stale"
            evidence_mismatches["observed_at"] = {
                "expected": "fresh timestamp distinct from external_observed_at",
                "observed": observed_at,
            }
    if evidence_error is not None:
        raise BureauPickupError(
            "existing-assignment-lease-repair-heartbeat-readback-conflict",
            details={
                "run_id": intent["run_id"],
                "activity_id": activity_id,
                "evidence_error": evidence_error,
                "mismatches": evidence_mismatches,
            },
        )
    heartbeat_at = bound_activity["heartbeat_at"]
    _, heartbeat_parse_error = _parse_utc_timestamp(heartbeat_at)
    if (
        heartbeat_parse_error is not None
        or not isinstance(heartbeat_at, str)
        or heartbeat_at != heartbeat_at.strip()
    ):
        raise BureauPickupError(
            "existing-assignment-lease-repair-heartbeat-readback-conflict",
            details={
                "run_id": intent["run_id"],
                "activity_id": activity_id,
                "heartbeat_parse_error": heartbeat_parse_error,
            },
        )
    run = _validate_claim_readback(readback, intent, acquisition)
    expected_run_binding = {
        key: expected_activity[key]
        for key in (
            "run_id",
            "task_id",
            "worker_id",
            "task_sha256",
            "plan_sha256",
            "envelope_sha256",
        )
    }
    expected_run_binding.update(
        {
            field: external[field]
            for field in (
                "external_system",
                "external_id",
                "external_state",
                "external_observed_at",
            )
        }
    )
    identity_mismatches = {
        key: {"expected": value, "observed": run.get(key)}
        for key, value in expected_run_binding.items()
        if run.get(key) != value
    }
    if identity_mismatches:
        raise BureauPickupError(
            "existing-assignment-lease-repair-heartbeat-run-drift",
            details={"mismatches": identity_mismatches},
        )
    # A replay may tolerate stale freshness after exact repair identity is proven.
    # The heartbeat mutation itself must still read back a fresh canonical run.
    if (
        action != "resume-existing-assignment-after-lease-repair"
        or _classify_execution_binding(run)["classification"] != "stale"
    ):
        _require_active_execution_binding(readback, action=action)
    return readback


def _heartbeat_lease_repair(
    intent: dict[str, Any],
    request: dict[str, Any],
    acquisition: dict[str, Any],
    registry_binding: RegistryBinding,
    journal_identity: dict[str, Any],
    external: dict[str, Any],
    receipt: dict[str, Any],
) -> dict[str, Any]:
    activity_id = _lease_repair_activity_id(receipt["receipt_sha256"])
    arguments = _bureau_arguments(
        "heartbeat",
        registry_root=request["registry_root"],
        coordination_root=request["coordination_root"],
    )
    arguments.extend(
        [
            intent["run_id"],
            "--bound-activity",
            "--activity-id",
            activity_id,
            "--task-id",
            intent["task_id"],
            "--worker",
            intent["worker_id"],
            "--task-sha256",
            intent["task_sha256"],
            "--plan-sha256",
            intent["plan_sha256"],
            "--envelope-sha256",
            journal_identity["envelope_sha256"],
        ]
    )
    if external["external_unbound"]:
        arguments.append("--external-unbound")
    else:
        for field in (
            "external_system",
            "external_id",
            "external_state",
            "external_observed_at",
        ):
            arguments.extend([f"--{field.replace('_', '-')}", external[field]])

    heartbeat_error: Exception | None = None
    try:
        heartbeat = _bound_bureau_call(
            registry_binding,
            lambda: bureau._invoke_bureau(
                arguments,
                mutation=True,
                required_readback=[
                    f"bureau_run:{intent['run_id']}",
                    f"bureau_bound_activity:{activity_id}",
                ],
            ),
        )
    except Exception as exc:
        heartbeat = None
        heartbeat_error = exc

    mutation_ambiguous = heartbeat_error is not None or not isinstance(heartbeat, dict)
    if isinstance(heartbeat, dict) and _adapter_outcome_unknown(
        heartbeat, run_id=intent["run_id"]
    ):
        mutation_ambiguous = True
    if (
        isinstance(heartbeat, dict)
        and not mutation_ambiguous
        and bureau._is_bureau_failure_payload(heartbeat)
    ):
        raise BureauPickupError(
            "existing-assignment-lease-repair-heartbeat-rejected",
            details={
                "run_id": intent["run_id"],
                "activity_id": activity_id,
                "heartbeat": heartbeat,
                "lease_mutation_committed": True,
            },
        )
    readback = _read_lease_repair_activity_status(
        intent,
        request,
        registry_binding,
        activity_id,
        heartbeat_error=heartbeat_error,
    )
    return _validate_lease_repair_activity_status(
        readback,
        intent,
        acquisition,
        journal_identity,
        external,
        activity_id,
        action="repair-existing-assignment-lease-heartbeat-readback",
    )


def _repair_existing_assignment_lease_binding(
    coordination: dict[str, Any],
    intent: dict[str, Any],
    request: dict[str, Any],
    acquisition: dict[str, Any],
    run_dir: Path,
    registry_binding: RegistryBinding,
    *,
    return_binding: bool = False,
    recovered_successor_proof_obligation: dict[str, Any] | None = None,
) -> (
    dict[str, Any]
    | bool
    | tuple[dict[str, Any], RegistryBinding, dict[str, Any] | None]
):
    lease_state = coordination.get("lease")
    lease_error = lease_state.get("error") if isinstance(lease_state, dict) else None
    error_code = lease_error.get("code") if isinstance(lease_error, dict) else None
    if not (
        isinstance(lease_state, dict)
        and lease_state.get("status") == "active-binding-drift"
        and error_code
        in {
            "lease-expired",
            "lease-metadata-binding-mismatch",
            "lease-resources-missing",
        }
    ):
        return False
    recovered_successor_proof = None
    if recovered_successor_proof_obligation is not None:
        if not isinstance(recovered_successor_proof_obligation, dict):
            raise BureauPickupError(
                "existing-assignment-lease-repair-successor-proof-receipt-invalid"
            )
        recovered_successor_proof = recovered_successor_proof_obligation.get(
            "successor_proof"
        )
    (
        journal_identity,
        external,
        repair_binding,
        successor_proof,
    ) = _existing_assignment_repair_authority(
        coordination,
        intent,
        acquisition,
        run_dir,
        registry_binding,
        coordination_root=request["coordination_root"],
        recovered_successor_proof=recovered_successor_proof,
    )
    if recovered_successor_proof_obligation is not None:
        recovered_successor_proof_obligation = (
            _validated_lease_repair_successor_proof_obligation(
                run_dir,
                intent,
                journal_identity,
                recovered_successor_proof_obligation,
            )
        )
        if recovered_successor_proof_obligation["successor_proof"] != successor_proof:
            raise BureauPickupError(
                "existing-assignment-lease-repair-successor-proof-recovery-drift"
            )
    repair_request = _existing_assignment_repair_effective_request(
        request, repair_binding
    )
    authority_precondition = _pickup_lease_commit_precondition(
        intent,
        repair_request,
        allow_unknown_run=False,
        registry_binding=repair_binding,
    )

    def lease_commit_precondition() -> None:
        authority_precondition()
        _verify_derived_read_scope_identities(
            acquisition.get("derived_repository_scopes") or {}
        )

    operator._require_operator_mutation(
        "bureau_mutation", path=repair_request["registry_root"]
    )
    successor_proof_obligation = recovered_successor_proof_obligation

    def ensure_successor_proof_obligation() -> dict[str, Any] | None:
        nonlocal successor_proof_obligation
        if successor_proof_obligation is None and successor_proof is not None:
            successor_proof_obligation = (
                _persist_lease_repair_successor_proof_obligation(
                    run_dir, intent, journal_identity, successor_proof
                )
            )
        return successor_proof_obligation

    def bound_result(
        value: dict[str, Any],
    ) -> (
        dict[str, Any]
        | tuple[dict[str, Any], RegistryBinding, dict[str, Any] | None]
    ):
        return (
            (value, repair_binding, successor_proof_obligation)
            if return_binding
            else value
        )

    original_by_key = {
        item["resource_key"]: item
        for item in acquisition.get("leases", [])
        if isinstance(item, dict) and isinstance(item.get("resource_key"), str)
    }
    if sorted(original_by_key) != intent["required_resource_keys"]:
        raise BureauPickupError("existing-assignment-lease-journal-incomplete")
    groups = _acquisition_groups(
        intent, request,
        derived_repository_scopes=acquisition.get("derived_repository_scopes"),
    )
    if not groups:
        return False

    def original_group(
        group: dict[str, Any],
    ) -> tuple[list[str], str, list[dict[str, Any]]]:
        keys = group["resource_keys"]
        purpose = f"Bureau coordinated pickup {intent['run_id']} group {group['name']}"
        original = [original_by_key[key] for key in keys]
        if any(item.get("purpose") != purpose for item in original):
            raise BureauPickupError(
                "existing-assignment-lease-purpose-journal-mismatch",
                details={"group": group["name"]},
            )
        return keys, purpose, original

    if error_code == "lease-expired":
        reacquired: list[dict[str, Any]] = []
        compensation_entries: list[dict[str, Any]] = []
        try:
            for index, group in enumerate(groups, start=1):
                keys, purpose, _original = original_group(group)
                expired_keys: list[str] = []
                expired_snapshots: list[dict[str, Any]] = []
                for key in keys:
                    observed = resources.inspect_resource(key)
                    if observed is not None:
                        if observed.get("owner_id") != intent["lease_owner_id"]:
                            raise BureauPickupError(
                                "existing-assignment-lease-foreign-owner",
                                details={
                                    "resource_key": key,
                                    "owner_id": observed.get("owner_id"),
                                },
                            )
                        if observed.get("purpose") != purpose or observed.get(
                            "metadata_sha256"
                        ) != original_by_key[key].get("metadata_sha256"):
                            raise BureauPickupError(
                                "existing-assignment-lease-live-binding-mismatch",
                                details={
                                    "group": group["name"],
                                    "resource_key": key,
                                },
                            )
                        continue
                    persisted = _persisted_resource_lease(key)
                    if persisted is None:
                        raise BureauPickupError(
                            "existing-assignment-expired-lease-history-missing",
                            details={
                                "group": group["name"],
                                "resource_key": key,
                            },
                        )
                    if persisted["expires_at_unix"] > resources._now():
                        raise BureauPickupError(
                            "existing-assignment-lease-current-readback-drift",
                            details={
                                "group": group["name"],
                                "resource_key": key,
                            },
                        )
                    if persisted.get("owner_id") != intent["lease_owner_id"]:
                        raise BureauPickupError(
                            "existing-assignment-lease-foreign-owner",
                            details={
                                "resource_key": key,
                                "owner_id": persisted.get("owner_id"),
                            },
                        )
                    if persisted.get("purpose") != purpose or persisted.get(
                        "metadata_sha256"
                    ) != original_by_key[key].get("metadata_sha256"):
                        raise BureauPickupError(
                            "existing-assignment-lease-history-binding-mismatch",
                            details={
                                "group": group["name"],
                                "resource_key": key,
                            },
                        )
                    expired_keys.append(key)
                    expired_snapshots.append(_lease_snapshot(persisted))
                if not expired_keys:
                    continue
                rebound_group = {**group, "resource_keys": expired_keys}
                ensure_successor_proof_obligation()
                result = resources.rebind_same_owner_resources(
                    intent["lease_owner_id"],
                    expired_keys,
                    purpose=purpose,
                    ttl_seconds=group["ttl_seconds"],
                    metadata=group["metadata"],
                    expected_current_leases=expired_snapshots,
                    expected_original_leases=[
                        _lease_snapshot(original_by_key[key]) for key in expired_keys
                    ],
                    _commit_precondition=lease_commit_precondition,
                )
                _validate_acquired_group(
                    intent["lease_owner_id"], rebound_group, result
                )
                leases = result["leases"]
                expected_expired = {
                    item["resource_key"]: item for item in expired_snapshots
                }
                if any(
                    item.get("purpose") != purpose
                    or item.get("metadata_sha256")
                    != original_by_key[item["resource_key"]].get("metadata_sha256")
                    or _lease_snapshot(item)
                    == expected_expired.get(item["resource_key"])
                    for item in leases
                ):
                    raise BureauPickupError(
                        "existing-assignment-lease-reacquire-mismatch",
                        details={"group": group["name"]},
                    )
                entry = {
                    "group": group["name"],
                    "resource_keys": keys,
                    "reacquired_resource_keys": expired_keys,
                    "method": "same-owner-rebind",
                    "result": result,
                }
                reacquired.append(entry)
                compensation_entries.append(
                    {"group": group["name"], "resource_keys": expired_keys}
                )
                _write_bound_json(
                    run_dir / f"lease-reacquired-{index:02d}-{_sha256(entry)}.json", entry
                )
        except Exception as exc:
            compensation = _compensate_acquisitions(
                intent["lease_owner_id"], compensation_entries, run_dir
            )
            raise BureauPickupError(
                "existing-assignment-lease-reacquire-failed",
                details={
                    "error_type": type(exc).__name__,
                    "cause_code": getattr(exc, "code", None),
                    "reacquired_group_count": len(reacquired),
                    "compensation": compensation,
                },
            ) from exc
        if not reacquired:
            return False
        receipt = {
            "schema_version": SCHEMA_VERSION,
            "kind": "grabowski_bureau_pickup_lease_reacquire",
            "run_id": intent["run_id"],
            "task_id": intent["task_id"],
            "worker_id": intent["worker_id"],
            "task_sha256": intent["task_sha256"],
            "plan_sha256": intent["plan_sha256"],
            "envelope_sha256": journal_identity["envelope_sha256"],
            "claim_intent_sha256": intent["intent_sha256"],
            "external_binding": external,
            "groups": [
                {
                    "group": entry["group"],
                    "resource_keys": entry["resource_keys"],
                    "reacquired_resource_keys": entry["reacquired_resource_keys"],
                    "method": entry["method"],
                }
                for entry in reacquired
            ],
            "resource_keys": sorted(
                key for entry in reacquired for key in entry["reacquired_resource_keys"]
            ),
        }
        lease_generation = _current_lease_repair_generation(intent, required=True)
        receipt["lease_generation"] = lease_generation
        receipt["lease_generation_sha256"] = _sha256(lease_generation)
        if successor_proof_obligation is not None:
            receipt["registry_successor_proof_receipt_sha256"] = (
                successor_proof_obligation["receipt_sha256"]
            )
        receipt["receipt_sha256"] = _sha256(receipt)
        receipt = _persist_lease_repair_receipt(
            run_dir, "lease-reacquire.json", receipt
        )
        return bound_result(
            _heartbeat_lease_repair(
                intent,
                repair_request,
                acquisition,
                repair_binding,
                journal_identity,
                external,
                receipt,
            )
        )

    if error_code == "lease-resources-missing":
        reacquired: list[dict[str, Any]] = []
        compensation_entries: list[dict[str, Any]] = []
        try:
            for index, group in enumerate(groups, start=1):
                keys, purpose, _original = original_group(group)
                missing_before: list[str] = []
                for key in keys:
                    observed = resources.inspect_resource(key)
                    if observed is None:
                        missing_before.append(key)
                        continue
                    if observed.get("owner_id") != intent["lease_owner_id"]:
                        raise BureauPickupError(
                            "existing-assignment-lease-foreign-owner",
                            details={
                                "resource_key": key,
                                "owner_id": observed.get("owner_id"),
                            },
                        )
                    if observed.get("purpose") != purpose or observed.get(
                        "metadata_sha256"
                    ) != original_by_key[key].get("metadata_sha256"):
                        raise BureauPickupError(
                            "existing-assignment-lease-live-binding-mismatch",
                            details={"group": group["name"], "resource_key": key},
                        )
                if not missing_before:
                    continue
                ensure_successor_proof_obligation()
                result = resources.acquire_resources(
                    intent["lease_owner_id"],
                    keys,
                    purpose=purpose,
                    ttl_seconds=group["ttl_seconds"],
                    metadata=group["metadata"],
                    nonconflict_proof=group["nonconflict_proof"],
                    _commit_precondition=lease_commit_precondition,
                )
                preserved = {
                    item.get("resource_key") if isinstance(item, dict) else item
                    for item in result.get("preserved", [])
                }
                mutated_keys = [
                    key for key in missing_before if key not in preserved
                ]
                _validate_acquired_group(intent["lease_owner_id"], group, result)
                leases = result["leases"]
                if any(
                    item.get("purpose") != purpose
                    or item.get("metadata_sha256")
                    != original_by_key[item["resource_key"]].get("metadata_sha256")
                    for item in leases
                ):
                    raise BureauPickupError(
                        "existing-assignment-lease-reacquire-mismatch",
                        details={"group": group["name"]},
                    )
                if not mutated_keys:
                    continue
                entry = {
                    "group": group["name"],
                    "resource_keys": keys,
                    "reacquired_resource_keys": mutated_keys,
                    "method": "acquire",
                    "result": result,
                }
                reacquired.append(entry)
                if mutated_keys:
                    compensation_entries.append(
                        {"group": group["name"], "resource_keys": mutated_keys}
                    )
                _write_bound_json(run_dir / f"lease-reacquired-{index:02d}-{_sha256(entry)}.json", entry)
        except Exception as exc:
            compensation = _compensate_acquisitions(
                intent["lease_owner_id"], compensation_entries, run_dir
            )
            raise BureauPickupError(
                "existing-assignment-lease-reacquire-failed",
                details={
                    "error_type": type(exc).__name__,
                    "cause_code": getattr(exc, "code", None),
                    "reacquired_group_count": len(reacquired),
                    "compensation": compensation,
                },
            ) from exc
        if not reacquired:
            return False
        receipt = {
            "schema_version": SCHEMA_VERSION,
            "kind": "grabowski_bureau_pickup_lease_reacquire",
            "run_id": intent["run_id"],
            "task_id": intent["task_id"],
            "worker_id": intent["worker_id"],
            "task_sha256": intent["task_sha256"],
            "plan_sha256": intent["plan_sha256"],
            "envelope_sha256": journal_identity["envelope_sha256"],
            "claim_intent_sha256": intent["intent_sha256"],
            "external_binding": external,
            "groups": [
                {
                    "group": entry["group"],
                    "resource_keys": entry["resource_keys"],
                    "reacquired_resource_keys": entry["reacquired_resource_keys"],
                    "method": entry["method"],
                }
                for entry in reacquired
            ],
            "resource_keys": sorted(
                key for entry in reacquired for key in entry["reacquired_resource_keys"]
            ),
        }
        lease_generation = _current_lease_repair_generation(intent, required=True)
        receipt["lease_generation"] = lease_generation
        receipt["lease_generation_sha256"] = _sha256(lease_generation)
        if successor_proof_obligation is not None:
            receipt["registry_successor_proof_receipt_sha256"] = (
                successor_proof_obligation["receipt_sha256"]
            )
        receipt["receipt_sha256"] = _sha256(receipt)
        receipt = _persist_lease_repair_receipt(
            run_dir, "lease-reacquire.json", receipt
        )
        return bound_result(
            _heartbeat_lease_repair(
                intent,
                repair_request,
                acquisition,
                repair_binding,
                journal_identity,
                external,
                receipt,
            )
        )

    if len(groups) != 1:
        return False
    group = groups[0]
    keys, purpose, _original = original_group(group)
    current_by_key: dict[str, dict[str, Any]] = {}
    for key in keys:
        observed = resources.inspect_resource(key)
        if observed is None:
            raise BureauPickupError(
                "existing-assignment-lease-missing",
                details={"resource_key": key},
            )
        if observed.get("owner_id") != intent["lease_owner_id"]:
            raise BureauPickupError(
                "existing-assignment-lease-foreign-owner",
                details={"resource_key": key, "owner_id": observed.get("owner_id")},
            )
        current_by_key[key] = observed
    if any(
        current_by_key[key]["acquired_at_unix"]
        <= original_by_key[key]["expires_at_unix"]
        for key in keys
    ):
        return False
    ensure_successor_proof_obligation()
    result = resources.rebind_same_owner_resources(
        intent["lease_owner_id"],
        keys,
        purpose=purpose,
        ttl_seconds=group["ttl_seconds"],
        metadata=group["metadata"],
        expected_current_leases=[_lease_snapshot(current_by_key[key]) for key in keys],
        expected_original_leases=[
            _lease_snapshot(original_by_key[key]) for key in keys
        ],
        _commit_precondition=lease_commit_precondition,
    )
    _validate_acquired_group(intent["lease_owner_id"], group, result)
    if any(
        item.get("purpose") != purpose
        or item.get("metadata_sha256")
        != original_by_key[item["resource_key"]].get("metadata_sha256")
        or _lease_snapshot(item)
        == _lease_snapshot(current_by_key[item["resource_key"]])
        for item in result["leases"]
    ):
        raise BureauPickupError("existing-assignment-lease-rebind-mismatch")
    receipt = {
        "schema_version": SCHEMA_VERSION,
        "kind": "grabowski_bureau_pickup_lease_rebind",
        "run_id": intent["run_id"],
        "task_id": intent["task_id"],
        "worker_id": intent["worker_id"],
        "task_sha256": intent["task_sha256"],
        "plan_sha256": intent["plan_sha256"],
        "envelope_sha256": journal_identity["envelope_sha256"],
        "claim_intent_sha256": intent["intent_sha256"],
        "external_binding": external,
        "group": group["name"],
        "resource_keys": keys,
        "metadata_sha256": result["metadata_sha256"],
    }
    lease_generation = _current_lease_repair_generation(intent, required=True)
    receipt["lease_generation"] = lease_generation
    receipt["lease_generation_sha256"] = _sha256(lease_generation)
    if successor_proof_obligation is not None:
        receipt["registry_successor_proof_receipt_sha256"] = (
            successor_proof_obligation["receipt_sha256"]
        )
    receipt["receipt_sha256"] = _sha256(receipt)
    receipt = _persist_lease_repair_receipt(run_dir, "lease-rebind.json", receipt)
    return bound_result(
        _heartbeat_lease_repair(
            intent,
            repair_request,
            acquisition,
            repair_binding,
            journal_identity,
            external,
            receipt,
        )
    )


def _closeout_latched_response(
    request: dict[str, Any],
    registry_binding: RegistryBinding,
    request_sha256: str,
    closeout_latch: dict[str, Any],
) -> dict[str, Any]:
    task_id = request["task_id"]
    result = {
        "schema_version": SCHEMA_VERSION,
        "kind": "grabowski_bureau_pickup_closeout_latched",
        "status": "closeout-only",
        "effect_started": False,
        "retryable": False,
        "ambiguity": False,
        "request_sha256": request_sha256,
        "registry_binding_sha256": registry_binding["identity"]["binding_sha256"],
        "registry_binding_kind": registry_binding["identity"]["kind"],
        "task_id": task_id,
        "latch": closeout_latch,
        "required_readback": [f"bureau_task:{task_id}"],
    }
    bureau._audit(
        "bureau-pickup-closeout-latched",
        result,
        task_id=task_id,
    )
    return result


@mcp.tool(name="grabowski_bureau_pickup_execute", annotations=MUTATING)
def grabowski_bureau_pickup_execute(
    request: BureauPickupRequest,
) -> dict[str, Any]:
    """Coordinate one Bureau claim with owner-bound Grabowski leases and recovery."""
    normalized, registry_binding = _prepare_request(request)
    operator._require_operator_mutation(
        "bureau_mutation", path=normalized["registry_root"]
    )
    operator._require_operator_mutation(
        "bureau_mutation", path=normalized["coordination_root"]
    )
    operator._require_operator_mutation("resource_lease")
    request_sha256 = _sha256(normalized)
    _own_pr_convergence_pending_guard(normalized, registry_binding)
    orphan_recovery = _recover_orphaned_journal_before_claim(
        normalized, registry_binding, request_sha256
    )
    if orphan_recovery is not None:
        return orphan_recovery
    intent_payload, closeout_latch = _bound_bureau_call(
        registry_binding,
        lambda: _claim_intent_or_closeout(normalized),
    )
    if closeout_latch is not None:
        return _closeout_latched_response(
            normalized, registry_binding, request_sha256, closeout_latch
        )
    cached_coordination: dict[str, Any] | None = None
    try:
        intent, existing = _validate_intent_result(intent_payload, normalized)
    except BureauPickupError as exc:
        if "expected_claim" in normalized or not _claim_rejection_allows_journal_replay(exc, normalized):
            raise
        replay = _journaled_existing_assignment_after_claim_rejection(
            normalized, registry_binding
        )
        if replay is None:
            raise
        intent_payload, registry_binding, normalized, cached_coordination = replay
        request_sha256 = _sha256(normalized)
        intent, existing = _validate_intent_result(intent_payload, normalized)
    if normalized["task_id"] is None and not existing:
        selected_request = {**normalized, "task_id": intent["task_id"]}
        selected_closeout_latch = _bound_bureau_call(
            registry_binding,
            lambda: _machine_completion_closeout_latch(selected_request),
        )
        if selected_closeout_latch is not None:
            return _closeout_latched_response(
                selected_request,
                registry_binding,
                request_sha256,
                selected_closeout_latch,
            )
    if not existing:
        _own_pr_convergence_plan(intent)  # Reject unknown contracts before lease effects.
        _own_pr_convergence_pending_guard(
            normalized, registry_binding, selected_task_id=intent["task_id"],
            selected_resource_keys=intent["required_resource_keys"],
        )
    if existing:
        acquisition_groups = None
    elif _missing_read_scope_keys(intent, normalized):
        acquisition_groups = _bound_bureau_call(
            registry_binding,
            lambda: _preflight_acquisition_groups(intent, normalized),
        )
    else:
        acquisition_groups = _preflight_acquisition_groups(intent, normalized)
    run_dir = _run_directory(intent["run_id"])
    if existing:
        stored_request_payload = _read_bound_json(
            run_dir / "request.json", label="request"
        )
        stored_request_payload = dict(stored_request_payload)
        stored_binding_sha256 = _normalize_registry_binding_marker(
            stored_request_payload.pop("registry_binding_sha256", None)
        )
        if "coordination_root" not in stored_request_payload:
            if Path(normalized["coordination_root"]) != _legacy_coordination_root():
                raise BureauPickupError(
                    "legacy-assignment-retry-requires-status",
                    details={"run_id": intent["run_id"]},
                )
            stored_request_payload = {
                **stored_request_payload,
                "coordination_root": normalized["coordination_root"],
            }
        stored_request = _normalize_request(
            stored_request_payload, allow_internal_bindings=True
        )
        stored_registry_binding = _read_journal_registry_binding(
            run_dir,
            stored_request["registry_root"],
            expected_sha256=stored_binding_sha256,
        )
        if registry_binding["explicit"]:
            if stored_registry_binding["identity"] != registry_binding["identity"]:
                raise BureauPickupError(
                    "existing-assignment-registry-binding-mismatch"
                )
        else:
            registry_binding = stored_registry_binding
            normalized = {
                **normalized,
                "registry_root": stored_request["registry_root"],
            }
            request_sha256 = _sha256(normalized)
        if stored_request != normalized:
            raise BureauPickupError("existing-assignment-request-mismatch")
        stored_intent = _scope_document(run_dir, "intent")
        if stored_intent.get("intent_sha256") != intent["intent_sha256"]:
            raise BureauPickupError("existing-assignment-intent-mismatch")
        acquisition = _scope_document(run_dir, "acquisition")
        _validate_acquisition(acquisition)
        if acquisition.get("claim_intent_sha256") != intent["intent_sha256"]:
            raise BureauPickupError("existing-assignment-acquisition-mismatch")
        repair_obligation = _read_existing_assignment_lease_repair_obligation(
            run_dir, intent, normalized, acquisition
        )
        result_registry_binding = registry_binding
        result_successor_proof_obligation = (
            _lease_repair_successor_proof_obligation_from_intent(run_dir, intent)
        )
        if repair_obligation is not None:
            receipt, journal_identity, external = repair_obligation
            activity_id = _lease_repair_activity_id(receipt["receipt_sha256"])
            receipt_successor_proof_obligation = (
                _lease_repair_successor_proof_obligation_from_receipt(
                    run_dir, intent, receipt
                )
            )
            if receipt_successor_proof_obligation is not None:
                if (
                    result_successor_proof_obligation is not None
                    and result_successor_proof_obligation
                    != receipt_successor_proof_obligation
                ):
                    raise BureauPickupError(
                        "existing-assignment-lease-repair-successor-proof-receipt-invalid",
                        details={"reason": "intent-reference-conflict"},
                    )
                result_successor_proof_obligation = (
                    receipt_successor_proof_obligation
                )
            if result_successor_proof_obligation is not None:
                repair_binding = _canonical_registry_binding()
                repair_identity = _validate_registry_binding_identity(
                    repair_binding["identity"]
                )
                if repair_identity.get("kind") != "canonical-registry-binding":
                    raise BureauPickupError(
                        "existing-assignment-lease-repair-current-registry-not-canonical"
                    )
            else:
                repair_binding = _existing_assignment_repair_revision_binding(
                    registry_binding
                )
            result_registry_binding = repair_binding
            repair_request = _existing_assignment_repair_effective_request(
                normalized, repair_binding
            )
            _bound_bureau_call(
                repair_binding,
                lambda: _current_registry_revision_proof(
                    repair_binding,
                    intent,
                    coordination_root=repair_request["coordination_root"],
                ),
            )
            coordination = _read_lease_repair_activity_status(
                intent, repair_request, repair_binding, activity_id
            )
            coordination = _validate_lease_repair_activity_status(
                coordination,
                intent,
                acquisition,
                journal_identity,
                external,
                activity_id,
                action="resume-existing-assignment-after-lease-repair",
            )
        else:
            coordination = cached_coordination
            if coordination is None:
                coordination = _bound_bureau_call(
                    registry_binding,
                    lambda: _coordination_status(
                        intent["run_id"],
                        registry_root=normalized["registry_root"],
                        coordination_root=normalized["coordination_root"],
                    ),
                )
            try:
                _validate_claim_readback(coordination, intent, acquisition)
            except BureauPickupError as exc:
                if exc.code != "claim-readback-blocking-or-incomplete":
                    raise
                repaired = _repair_existing_assignment_lease_binding(
                    coordination,
                    intent,
                    normalized,
                    acquisition,
                    run_dir,
                    registry_binding,
                    return_binding=True,
                    recovered_successor_proof_obligation=(
                        result_successor_proof_obligation
                    ),
                )
                if not repaired:
                    raise
                (
                    coordination,
                    result_registry_binding,
                    repaired_successor_proof_obligation,
                ) = repaired
                if repaired_successor_proof_obligation is not None:
                    if (
                        result_successor_proof_obligation is not None
                        and result_successor_proof_obligation
                        != repaired_successor_proof_obligation
                    ):
                        raise BureauPickupError(
                            "existing-assignment-lease-repair-successor-proof-receipt-invalid",
                            details={"reason": "recovered-proof-conflict"},
                        )
                    result_successor_proof_obligation = (
                        repaired_successor_proof_obligation
                    )
                _validate_claim_readback(coordination, intent, acquisition)
        result_registry_binding_sha256 = result_registry_binding["identity"][
            "binding_sha256"
        ]
        result_registry_binding_kind = result_registry_binding["identity"]["kind"]
        if result_successor_proof_obligation is not None:
            historical_successor_proof = result_successor_proof_obligation[
                "successor_proof"
            ]
            result_registry_binding_sha256 = historical_successor_proof[
                "canonical_registry_binding_sha256"
            ]
            result_registry_binding_kind = "canonical-registry-binding"
        result = {
            "schema_version": SCHEMA_VERSION,
            "kind": "grabowski_bureau_pickup",
            "status": intent_payload["status"],
            "request_sha256": request_sha256,
            "registry_binding_sha256": result_registry_binding_sha256,
            "registry_binding_kind": result_registry_binding_kind,
            "registry_binding_source": (
                "existing-assignment-repair-canonical-successor"
                if (
                    result_successor_proof_obligation is not None
                    or result_registry_binding["identity"] != registry_binding["identity"]
                )
                else (
                    "legacy-journal-explicit-registry-root"
                    if registry_binding["legacy"]
                    else "journal-bound"
                )
            ),
            "run_id": intent["run_id"],
            "task_id": intent["task_id"],
            "lease_owner_id": intent["lease_owner_id"],
            "resource_keys": intent["required_resource_keys"],
            "claim_intent_sha256": intent["intent_sha256"],
            "acquisition_sha256": acquisition["acquisition_sha256"],
            "commit": intent_payload,
            "recovery": coordination,
            "run_readback_sha256": _sha256(coordination),
            "journal": str(run_dir),
            "does_not_establish": [
                "ownership of an unjournaled assignment",
                "task completion",
                "automatic lease release",
            ],
        }
        if result_successor_proof_obligation is not None:
            result["registry_successor_proof"] = result_successor_proof_obligation[
                "successor_proof"
            ]
            result["registry_successor_proof_sha256"] = (
                result_successor_proof_obligation["successor_proof_sha256"]
            )
            result["registry_successor_proof_receipt_sha256"] = (
                result_successor_proof_obligation["receipt_sha256"]
            )
        bureau._audit(
            "bureau-pickup-retry",
            result,
            run_id=intent["run_id"],
            task_id=intent["task_id"],
        )
        return result
    # Hold the attempt lock through journal publication, native effect, claim
    # commit, readback and compensation. Ordinary claims need no such lock.
    lock = (_own_pr_convergence_attempt_lock(run_dir)
            if _own_pr_convergence_plan(intent) is not None else nullcontext(None))
    with lock as attempt_fd:
        _write_bound_json(
            run_dir / "registry-binding.json", registry_binding["identity"]
        )
        _write_bound_json(
            run_dir / "request.json",
            {
                **normalized,
                "registry_binding_sha256": registry_binding["identity"][
                    "binding_sha256"
                ],
            },
        )
        _write_claim_intent_result(run_dir / "intent-result.json", intent_payload)
        _write_bound_json(run_dir / "intent.json", intent)
        acquisition = _acquire_groups(
            intent,
            normalized,
            run_dir,
            groups=acquisition_groups,
            registry_binding=registry_binding,
        )
        _own_pr_convergence_effect(
            intent, acquisition, run_dir, request=normalized, registry_binding=registry_binding,
            attempt_lock_fd=attempt_fd,
        )
        try:
            commit = _bound_bureau_call(
                registry_binding, lambda: _commit_claim(intent, normalized, run_dir)
            )
        except Exception as exc:
            commit = {
                "schema_version": SCHEMA_VERSION,
                "kind": "grabowski_bureau_pickup_commit_exception",
                "status": "unknown",
                "effect_started": True,
                "ambiguity": True,
                "error_type": type(exc).__name__,
                "required_readback": [
                    f"bureau_run:{intent['run_id']}",
                    f"grabowski_leases:{intent['lease_owner_id']}",
                ],
            }
        _write_bound_json(run_dir / "commit-result.json", commit)
        successful_commit = commit.get("status") in {
            "claimed",
            "existing-assignment",
            "existing-terminal",
        }
        if successful_commit:
            recovered = _recover_after_commit(
                intent,
                acquisition,
                run_dir,
                registry_root=normalized["registry_root"],
                coordination_root=normalized["coordination_root"],
                registry_binding=registry_binding,
            )
        elif (
            commit.get("effect_started") is False
            and commit.get("ambiguity") is not True
        ) or commit.get("status") == "explicit-registry-root-required":
            recovered = {
                "status": "commit-not-applied",
                "commit": commit,
                "compensation": _compensate_acquisitions(
                    intent["lease_owner_id"], acquisition["groups"], run_dir
                ),
            }
        else:
            recovered = _recover_after_commit(
                intent,
                acquisition,
                run_dir,
                registry_root=normalized["registry_root"],
                coordination_root=normalized["coordination_root"],
                registry_binding=registry_binding,
            )
        result_status = (
            commit["status"]
            if successful_commit and recovered["status"] == "recovered"
            else recovered["status"]
        )
        result = {
            "schema_version": SCHEMA_VERSION,
            "kind": "grabowski_bureau_pickup",
            "status": result_status,
            "request_sha256": request_sha256,
            "registry_binding_sha256": registry_binding["identity"]["binding_sha256"],
            "registry_binding_kind": registry_binding["identity"]["kind"],
            "registry_binding_source": "request-bound",
            "run_id": intent["run_id"],
            "task_id": intent["task_id"],
            "commit": commit,
            "recovery": recovered,
            "journal": str(run_dir),
        }
        if recovered["status"] == "recovered":
            result.update(
                {
                    "lease_owner_id": intent["lease_owner_id"],
                    "resource_keys": intent["required_resource_keys"],
                    "claim_intent_sha256": intent["intent_sha256"],
                    "acquisition_sha256": acquisition["acquisition_sha256"],
                    "run_readback_sha256": recovered["coordination_sha256"],
                    "does_not_establish": [
                        "task completion",
                        "merge readiness",
                        "deployment authority",
                        "automatic lease release",
                    ],
                }
            )
        bureau._audit(
            "bureau-pickup-execute",
            result,
            run_id=intent["run_id"],
            task_id=intent["task_id"],
        )
        if recovered["status"] == "recovered":
            return result
        code = (
            "claim-commit-not-applied"
            if recovered["status"] == "commit-not-applied"
            else "claim-commit-recovery-required"
        )
        raise BureauPickupError(code, details={"result": result})


def _install_bureau_pickup_mcp_error_boundary() -> None:
    manager = getattr(mcp, "_tool_manager", None)
    get_tool = getattr(manager, "get_tool", None)
    if not callable(get_tool):
        return
    tool = get_tool("grabowski_bureau_pickup_execute")
    original = getattr(tool, "fn", None)
    if not callable(original):
        raise RuntimeError("Bureau pickup MCP tool function is unavailable")
    if getattr(original, "_grabowski_pickup_error_boundary", False):
        return

    def bounded(request: BureauPickupRequest) -> dict[str, Any]:
        try:
            return original(request)
        except BureauPickupError as exc:
            raise RuntimeError(
                _bureau_pickup_error_message(exc.code, exc.details, str(exc))
            ) from exc

    bounded._grabowski_pickup_error_boundary = True  # type: ignore[attr-defined]
    tool.fn = bounded


_install_bureau_pickup_mcp_error_boundary()


def _journal_available(run_id: str) -> bool:
    try:
        _path, descriptor = _open_run_directory(run_id, create=False)
    except BureauPickupError as exc:
        if exc.code in {
            "pickup-root-directory-missing",
            "pickup-runs-directory-missing",
            "pickup-run-directory-missing",
        }:
            return False
        raise
    os.close(descriptor)
    return True


def _current_root_binding(
    registry_binding: dict[str, Any], *, source: str
) -> dict[str, Any]:
    default_registry = registry_binding["identity"]["registry_root"]
    default_coordination = _normalize_coordination_root(
        str(_default_coordination_root()), registry_root=default_registry
    )
    legacy_fallback_allowed = Path(default_coordination) != _legacy_coordination_root()
    return {
        "registry_root": default_registry,
        "registry_binding": registry_binding,
        "coordination_root": default_coordination,
        "source": (
            source
            if legacy_fallback_allowed
            else source.removesuffix("-with-legacy-fallback")
        ),
        "legacy_fallback_allowed": legacy_fallback_allowed,
    }


def _root_binding_for_run(run_id: str) -> dict[str, Any]:
    if not _journal_available(run_id):
        return _current_root_binding(
            _canonical_registry_binding(),
            source="current-canonical-with-legacy-fallback",
        )
    run_dir = STATE_ROOT / "runs" / run_id
    try:
        stored = _read_bound_json(run_dir / "request.json", label="request")
    except BureauPickupError as exc:
        if exc.code != "request-missing":
            raise
        legacy_registry = _normalize_registry_root(str(bureau.BUREAU_ROOT))
        return _current_root_binding(
            _explicit_registry_binding(legacy_registry),
            source="legacy-missing-request-with-legacy-fallback",
        )
    stored_binding_sha256 = _normalize_registry_binding_marker(
        stored.get("registry_binding_sha256")
    )
    legacy_registry = _normalize_registry_root(str(bureau.BUREAU_ROOT))
    registry_root = _normalize_registry_root(
        stored.get("registry_root", legacy_registry)
    )
    registry_binding = _read_journal_registry_binding(
        run_dir, registry_root, expected_sha256=stored_binding_sha256
    )
    if "coordination_root" not in stored:
        return {
            "registry_root": registry_root,
            "registry_binding": registry_binding,
            "coordination_root": None,
            "source": "legacy-journal-implicit-state",
            "legacy_fallback_allowed": False,
        }
    coordination_root = _normalize_coordination_root(
        stored["coordination_root"],
        registry_root=registry_root,
        require_current_binding=False,
    )
    return {
        "registry_root": registry_root,
        "registry_binding": registry_binding,
        "coordination_root": coordination_root,
        "source": (
            "legacy-journal-explicit-registry-root"
            if registry_binding["legacy"]
            else "journal-bound"
        ),
        "legacy_fallback_allowed": False,
    }


def _coordination_status_for_binding(
    run_id: str, binding: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    payload = _bound_bureau_call(
        binding["registry_binding"],
        lambda: _coordination_status(
            run_id,
            registry_root=binding["registry_root"],
            coordination_root=binding["coordination_root"],
        ),
    )
    if not binding["legacy_fallback_allowed"] or not _definitive_missing_run(
        payload, expected_run_id=run_id
    ):
        return payload, binding
    legacy_payload = _bound_bureau_call(
        binding["registry_binding"],
        lambda: _coordination_status(
            run_id,
            registry_root=binding["registry_root"],
            coordination_root=None,
        ),
    )
    if _definitive_missing_run(legacy_payload, expected_run_id=run_id):
        return payload, binding
    return legacy_payload, {
        **binding,
        "coordination_root": None,
        "source": "legacy-implicit-fallback",
        "legacy_fallback_allowed": False,
    }


@mcp.tool(name="grabowski_bureau_pickup_status", annotations=READ_ONLY)
def grabowski_bureau_pickup_status(run_id: str) -> dict[str, Any]:
    """Read one coordinated Bureau run and its owner-bound lease state."""
    normalized_run_id = _text(run_id, label="run_id", maximum=128)
    if RUN_ID_RE.fullmatch(normalized_run_id) is None:
        raise ValueError("run_id is invalid")
    binding = _root_binding_for_run(normalized_run_id)
    payload, effective_binding = _coordination_status_for_binding(
        normalized_run_id, binding
    )
    run = payload.get("run") if isinstance(payload, dict) else None
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "grabowski_bureau_pickup_status",
        "run_id": normalized_run_id,
        "registry_root": effective_binding["registry_root"],
        "coordination_root": effective_binding["coordination_root"],
        "root_binding_source": effective_binding["source"],
        "registry_binding_sha256": effective_binding["registry_binding"]["identity"][
            "binding_sha256"
        ],
        "coordination": payload,
        "coordination_sha256": _coordination_cas_sha256(payload),
        "execution_binding": _classify_execution_binding(run),
        "journal_available": _journal_available(normalized_run_id),
    }


def prepared_task_leases(run_id: str, identity: dict, execution: dict) -> list[dict]:
    """Resolve the one prepared, still unacknowledged dispatch from native sources."""
    root = _root_binding_for_run(run_id)
    registry = root["registry_binding"]
    if (root["source"] != "journal-bound" or registry["explicit"]
            or registry["identity"].get("source_commit") != identity["repository_head"]):
        raise BureauPickupError("executor-registry-drift")
    handoff = _bound_bureau_call(registry, lambda: bureau._invoke_bureau([
        *_bureau_arguments("handoff", registry_root=root["registry_root"],
                           coordination_root=root["coordination_root"]), run_id,
    ]))
    status, _ = _coordination_status_for_binding(run_id, root)
    run = status["run"]
    request_id = run_id + ":dispatch-1"
    if (status.get("status") != "coordinated" or status.get("blocking") is not False
            or run["run_id"] != run_id or run["state"] not in {"assigned", "running"}
            or run["external_system"] != "grabowski-task"
            or run["external_state"] != "dispatching" or run["external_id"] is not None
            or run["dispatch_request_id"] != request_id or not run["reservations"]
            or run.get("error") is not None or identity["purpose"] != "bureau-dispatch:" + request_id):
        raise BureauPickupError("executor-dispatch-not-prepared")
    # At first send only the external ID is necessarily absent. Check all
    # non-external requirements independently, including worker and heartbeat.
    local = {k: v for k, v in run.items() if k not in EXTERNAL_BINDING_FIELDS}
    if not _classify_execution_binding(local)["actively_bound"]:
        raise BureauPickupError("executor-inactive-run")
    source = {k: run[k] for k in ("task_sha256", "plan_sha256", "envelope_sha256")}
    source["origin_ref"] = "bureau:" + run_id
    expected = {**source, **execution, "task_id": run["task_id"], "run_id": run_id,
                "mode": "grabowski-task", "request_id": request_id, "policy": "autonomous"}
    scope = handoff.get("coordination_scope_sha256")
    if scope is None:
        # Match Bureau's native identity for a task with no explicit scope.
        scope = hashlib.sha256(json.dumps(
            {k: execution[k] for k in ("cwd", "resource_keys")},
            sort_keys=True, separators=(",", ":"),
        ).encode()).hexdigest()
    if (any(handoff[k] != v for k, v in expected.items())
            or identity["source_fingerprint_sha256"] != _sha256(source)
            or identity["scope_sha256"] != scope):
        raise BureauPickupError("executor-handoff-drift")
    lease = status["lease"]
    stored = status["stored_lease_binding"]
    if (lease["status"] != "active-bound" or stored["owner_id"] != "bureau-run:" + run_id
            or stored["task_id"] != run["task_id"]
            or stored["resource_keys"] != execution["resource_keys"]
            or stored["lease_snapshots"] != lease["binding"]["lease_snapshots"]):
        raise BureauPickupError("executor-lease-drift")
    return stored["lease_snapshots"]



@contextmanager
def _interactive_owner_window(
    run_id: str, snapshots: list[dict[str, Any]], targets: list[str],
    *, repository: Path, run: dict[str, Any], edits: list,
):
    """Reuse the existing Bureau owner. Never acquire a second file lease."""
    from contextlib import closing

    if RUN_ID_RE.fullmatch(run_id) is None:
        raise ValueError("invalid interactive run")
    owner = "bureau-run:" + run_id
    with closing(resources._database()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        now = resources._now()
        resources._require_unretired_bureau_owner(db, owner)
        resources._require_no_bureau_executor(db, owner)
        work = Path.home() / "repos" / ".bureau-worktrees" / run_id
        prefix = f"repo:{work}:operation:agent-competition:"
        if db.execute(
            "SELECT 1 FROM leases WHERE substr(resource_key,1,?)=? AND expires_at_unix>?",
            (len(prefix), prefix, now),
        ).fetchone():
            raise ValueError("interactive competition still active")

        rows = db.execute(
            "SELECT * FROM leases WHERE owner_id=? AND expires_at_unix>? ORDER BY resource_key",
            (owner, now),
        ).fetchall()
        keys = [row["resource_key"] for row in rows]
        expected = resources._normalize_mutation_lease_snapshots(
            snapshots, expected_owner_id=owner, resource_keys=keys,
        )
        if (not rows or min(row["expires_at_unix"] for row in rows) <= now + 60
                or [resources._release_lease_snapshot(row) for row in rows] != expected):
            raise ValueError("interactive lease generation changed")
        # _acquisition_groups always attaches a complete manifest to
        # broad repository keys. Validate the actual locked row, not a
        # second connection or the key name alone. Explicit path leases
        # still require the exact canonical file in _interactive_file_targets.
        for row in rows:
            if not edits or row["resource_key"] != f"repo:{repository}":
                continue
            metadata = resources._row_metadata(row)
            if resources._metadata(metadata)[1] != row["metadata_sha256"]:
                raise ValueError("interactive scope metadata changed")
            scope = resources._scope_manifest_from_metadata(metadata, required=True)
            if (scope["repository"] != str(repository)
                    or scope["worktree"] != str(work)
                    or scope["task_id"] != run["task_id"]
                    or scope["branch"] != run["workspace_branch"]
                    or "write" not in scope["effects"]
                    or any(not any(path.is_relative_to(base) for base in scope["paths"])
                           for path, *_ in edits)):
                raise ValueError("outside interactive repository write scope")
        resources._check_work_lane_path_scope_conflicts(
            db, keys=targets, owner=owner, metadata={}, now=now,
        )
        for key in targets:
            if db.execute(
                "SELECT 1 FROM leases WHERE resource_key=? AND owner_id<>? AND expires_at_unix>?",
                (key, owner, now),
            ).fetchone():
                raise ValueError("foreign interactive path lease")
        yield


def _interactive_file_targets(worktree, repository, keys, changes):
    """Project only the explicitly leased canonical paths into this checkout."""
    import grabowski_mcp as editor

    if not isinstance(changes, list) or not 1 <= len(changes) <= 32:
        raise ValueError("bounded text changes required")
    result = []
    paths = set()
    for change in changes:
        if not isinstance(change, dict) or set(change) != {"path", "expected_sha256", "content"}:
            raise ValueError("expected exact text edit")
        name, digest, text = change["path"], change["expected_sha256"], change["content"]
        if (not isinstance(name, str) or not name or Path(name).is_absolute()
                or str(Path(name)) != name or ".." in Path(name).parts or name in (".", "..")
                or any(part.lower() == ".git" for part in Path(name).parts)
                or name in paths or not isinstance(text, str) or "\0" in text):
            raise ValueError("invalid interactive path or text")
        paths.add(name)
        canonical = repository / name
        target = worktree / name
        if ("repo:" + str(repository) not in keys and "path:" + str(canonical) not in keys):
            raise ValueError("file is outside the original Bureau scope")
        if (canonical.resolve() != canonical or target.resolve() != target
                or not target.parent.is_dir()):
            raise ValueError("interactive path changed")
        resolved, exists = editor._resolve_write_target(str(target))
        if (resolved != target or exists != (digest is not None)
                or (exists and (not target.is_file() or target.stat().st_nlink != 1
                                 or editor._sha256(target) != digest))):
            raise ValueError("interactive file precondition failed")
        editor._require_mutations_enabled("file_write", path=str(target))
        result.append((canonical, target, digest, text))
    return result


def apply_interactive_assignment(
    native: Any, *, run_id: str, worker_id: str, attempt: int, envelope_sha256: str,
    expected_coordination_sha256: str, expected_leases: list[dict[str, Any]],
    changes: list[dict[str, Any]] | None = None, return_without_effects: bool = False,
) -> dict[str, Any]:
    """Trusted in-process operator only. A return explicitly attests no effects.

    Validate the existing journal and worktree before locking. File edits have
    individual native rollback receipts. On an exception inspect the original
    worktree, never replay the batch or treat partial edits as a clean return.
    """
    import grabowski_mcp as editor

    if type(return_without_effects) is not bool or return_without_effects != (changes is None):
        raise ValueError("select either a bounded edit or an explicit no-effect return")
    status = grabowski_bureau_pickup_status(run_id)
    coord = status["coordination"]
    run = dict(coord["run"])
    run.pop("heartbeat_projection", None)
    if (type(attempt) is not int or attempt < 1 or not worker_id
            or status["coordination_sha256"] != expected_coordination_sha256
            or status["root_binding_source"] != "journal-bound" or not status["journal_available"]
            or status["registry_binding_sha256"] != native.binding["identity"]["binding_sha256"]
            or status["coordination_root"] != str(native.root)
            or status["execution_binding"]["actively_bound"] is not True
            or status["execution_binding"]["external_binding"]["present"] is not False
            or (run["run_id"], run["worker_id"], run["attempt"], run["envelope_sha256"])
            != (run_id, worker_id, attempt, envelope_sha256)
            or run["state"] != "assigned" or run["error"] is not None or not run["reservations"]
            or coord["status"] != "coordinated" or coord["blocking"] is not False
            or coord["lease"]["status"] != "active-bound"
            or coord["lease"]["binding"]["lease_snapshots"] != expected_leases):
        raise ValueError("interactive authority changed")
    native.verify()
    envelope = native.v2._claim_bound_envelope(native.reader, run_id, envelope_sha256)
    intent = envelope["claim_intent"]
    plan = intent["workspace"]
    root = Path(plan["repository"])
    checkout = Path.home() / "repos" / ".bureau-worktrees" / run_id
    keys = [s["resource_key"] for s in expected_leases]
    if (envelope["task"]["execution"]["mode"] != "interactive-agent"
            or intent["intent_sha256"] != coord["claim_intent_sha256"]
            or intent["lease_owner_id"] != "bureau-run:" + run_id
            or sorted(intent["required_resource_keys"]) != sorted(keys)
            or root.parent != Path.home() / "repos" or root.resolve(strict=True) != root
            or str(checkout) != run["workspace_path"] or checkout.resolve(strict=True) != checkout):
        raise ValueError("unbound interactive checkout")
    native.workspace(run)
    store = native.store
    edits = [] if return_without_effects else _interactive_file_targets(checkout, root, keys, changes)
    targets = ["path:" + str(path) for item in edits for path in item[:2]]
    if return_without_effects:
        _require_terminal_release_authority(status)
    with _interactive_owner_window(
        run_id, expected_leases, targets, repository=root, run=run, edits=edits,
    ):
        native.workspace(run)
        if return_without_effects:
            native.v2.fail_run(
                store, run_id, "owner returned unstarted interactive assignment",
                "cancelled", expected_assignment=run,
            )
        else:
            receipts = []
            with store.immediate() as db:
                if store._run_on(db, run_id) != run:
                    raise ValueError("interactive assignment changed before write")
                if _interactive_file_targets(checkout, root, keys, changes) != edits:
                    raise ValueError("file scope changed before write")
                for _, target, digest, text in edits:
                    if digest is None:
                        receipt = editor._leased_create_text(target, False, text)
                    else:
                        receipt = editor._leased_replace_text(target, True, text, digest)
                    receipts.append(receipt)
            return {"status": "edited", "run_id": run_id, "receipts": receipts}
    # Release only after the terminal CAS. An interrupted release is reconciled
    # by the existing terminal pickup path and cannot authorize a second claim.
    return grabowski_bureau_pickup_release(run_id)


def server_bureau_run_lease_delegation_evidence(run_id: str) -> dict[str, Any]:
    """Return exact live lease evidence for one actively bound Bureau run."""
    status = grabowski_bureau_pickup_status(run_id)
    normalized_run_id = status["run_id"]
    coordination = status.get("coordination")
    execution_binding = status.get("execution_binding")
    if (
        not isinstance(coordination, dict)
        or coordination.get("status") != "coordinated"
    ):
        raise ValueError("Bureau run coordination is not live")
    if (
        not isinstance(execution_binding, dict)
        or execution_binding.get("actively_bound") is not True
    ):
        raise ValueError("Bureau run is not actively bound")
    run = coordination.get("run")
    if not isinstance(run, dict) or run.get("run_id") != normalized_run_id:
        raise ValueError("Bureau run binding is invalid")
    lease = coordination.get("lease")
    if not isinstance(lease, dict) or lease.get("status") != "active-bound":
        raise ValueError("Bureau run lease binding is not active")
    owner_id = f"bureau-run:{normalized_run_id}"
    resource_evidence = resources.bureau_run_lease_delegation_evidence(owner_id)
    if resource_evidence.get("run_id") != normalized_run_id:
        raise ValueError("Bureau run lease evidence is not run-bound")
    return {
        **resource_evidence,
        "task_id": run.get("task_id"),
        "worker_id": run.get("worker_id"),
        "coordination_sha256": status["coordination_sha256"],
    }


def _validate_acquisition(acquisition: dict[str, Any]) -> None:
    claimed = acquisition.get("acquisition_sha256")
    if not isinstance(claimed, str) or SHA256_RE.fullmatch(claimed) is None:
        raise BureauPickupError("acquisition-digest-invalid")
    payload = dict(acquisition)
    payload.pop("acquisition_sha256", None)
    if _sha256(payload) != claimed:
        raise BureauPickupError("acquisition-digest-mismatch")
    contract_version = acquisition.get("resource_lease_contract_version")
    if (
        contract_version is not None
        and contract_version != resources.RESOURCE_LEASE_CONTRACT_CURRENT_VERSION
    ):
        raise BureauPickupError("acquisition-resource-lease-contract-unsupported")
    keys = acquisition.get("resource_keys")
    if not isinstance(keys, list) or keys != sorted(set(keys)):
        raise BureauPickupError("acquisition-resource-set-invalid")
    if acquisition.get("owner_id") != f"bureau-run:{acquisition.get('run_id')}":
        raise BureauPickupError("acquisition-owner-invalid")


def _verify_release_binding(
    run_id: str, status: dict[str, Any], acquisition: dict[str, Any]
) -> tuple[str, list[str], list[str], list[dict[str, Any]]]:
    if status.get("status") != "coordinated":
        raise BureauPickupError("terminal-readback-unavailable")
    run = status.get("run")
    if not isinstance(run, dict) or run.get("run_id") != run_id:
        raise BureauPickupError("terminal-run-binding-invalid")
    run_state = run.get("state")
    if run_state in ACTIVE_EXECUTION_STATES:
        raise BureauPickupError("run-still-active", details={"state": run_state})
    if not _run_is_terminal(run):
        raise BureauPickupError("run-not-terminal", details={"state": run_state})
    release = status.get("release")
    if not isinstance(release, dict) or release.get("required") is not True:
        raise BureauPickupError("lease-release-not-required")
    owner_id = release.get("owner_id")
    keys = release.get("resource_keys")
    if owner_id != acquisition.get("owner_id"):
        raise BureauPickupError("lease-release-owner-mismatch")
    if keys != acquisition.get("resource_keys"):
        raise BureauPickupError("lease-release-resource-mismatch")
    if release.get("claim_intent_sha256") != acquisition.get("claim_intent_sha256"):
        raise BureauPickupError("lease-release-intent-mismatch")
    if not isinstance(keys, list):
        raise BureauPickupError("lease-release-resource-set-invalid")
    expected_by_key = {
        lease["resource_key"]: lease
        for lease in acquisition.get("leases", [])
        if isinstance(lease, dict) and isinstance(lease.get("resource_key"), str)
    }
    release_keys: list[str] = []
    preserved_keys: list[str] = []
    release_snapshots: list[dict[str, Any]] = []
    for key in keys:
        expected = expected_by_key.get(key)
        if expected is None:
            raise BureauPickupError("lease-release-snapshot-missing")
        observed = resources.inspect_resource(key, include_expired=True)
        if observed is None:
            preserved_keys.append(key)
            continue
        if observed.get("owner_id") != owner_id:
            if _foreign_lease_is_strict_successor(expected, observed):
                preserved_keys.append(key)
                continue
            raise BureauPickupError(
                "lease-release-foreign-owner", details={"resource_key": key}
            )
        if not _owner_lease_matches_terminal_lineage(expected, observed):
            raise BureauPickupError(
                "lease-release-metadata-drift", details={"resource_key": key}
            )
        release_keys.append(key)
        release_snapshots.append(_lease_snapshot(observed))
    return owner_id, release_keys, preserved_keys, release_snapshots


def _terminal_release_lease_projection(value: Any, resource_keys: Any) -> Any:
    if not isinstance(value, dict):
        return value
    status = value.get("status")
    error = value.get("error")
    expected_keys = (
        {key for key in resource_keys if isinstance(key, str)}
        if isinstance(resource_keys, list)
        else set()
    )
    if status == "terminal-released-or-expired" and isinstance(error, dict):
        code = error.get("code")
        details = error.get("details")
        if code == "lease-expired" and isinstance(details, dict):
            resource_key = details.get("resource_key")
            expires_at = details.get("expires_at_unix")
            if (
                resource_key in expected_keys
                and isinstance(expires_at, int)
                and not isinstance(expires_at, bool)
            ):
                return {
                    "status": status,
                    "terminal_owner_lease_state": "unavailable",
                }
        if code == "lease-resources-missing" and isinstance(details, dict):
            missing = details.get("missing")
            if (
                isinstance(missing, list)
                and missing
                and all(isinstance(key, str) for key in missing)
                and len(missing) == len(set(missing))
                and set(missing).issubset(expected_keys)
            ):
                return {
                    "status": status,
                    "terminal_owner_lease_state": "unavailable",
                }
    if not isinstance(error, dict):
        stable_error = error
    else:
        details = error.get("details")
        stable_details = (
            {key: item for key, item in details.items() if key != "required_after_unix"}
            if isinstance(details, dict)
            else details
        )
        stable_error = {
            "code": error.get("code"),
            "message": error.get("message"),
            "details": stable_details,
        }
    return {"status": status, "error": stable_error}


def _terminal_release_readback_projection(status: dict[str, Any]) -> dict[str, Any]:
    release = status.get("release")
    resource_keys = release.get("resource_keys") if isinstance(release, dict) else None
    return {
        "status": status.get("status"),
        "blocking": status.get("blocking"),
        "claim_intent_sha256": status.get("claim_intent_sha256"),
        "run": status.get("run"),
        "release": release,
        "stored_lease_binding": status.get("stored_lease_binding"),
        "lease": _terminal_release_lease_projection(status.get("lease"), resource_keys),
    }


def _coordination_cas_sha256(status: dict[str, Any]) -> str:
    """Hash coordination semantics while excluding observation-only lease fields."""
    return _sha256(_terminal_release_readback_projection(status))


def _write_or_reuse_terminal_readback(
    path: Path, current: dict[str, Any]
) -> dict[str, Any]:
    try:
        existing = _read_bound_json(path, label="terminal-readback")
    except BureauPickupError as exc:
        if exc.code != "terminal-readback-missing":
            raise
        _write_bound_json(path, current)
        return current
    if _terminal_release_readback_projection(
        existing
    ) != _terminal_release_readback_projection(current):
        raise BureauPickupError(
            "terminal-readback-drift", details={"path": str(path)}
        )
    return existing


def _require_terminal_release_authority(binding: dict[str, Any]) -> None:
    registry_root = binding["registry_root"]
    operator._require_operator_mutation(
        "bureau_mutation", path=registry_root
    )
    coordination_effect_root = (
        Path(binding["coordination_root"])
        if binding["coordination_root"] is not None
        else _legacy_coordination_root()
    )
    operator._require_operator_mutation(
        "bureau_mutation", path=str(coordination_effect_root)
    )
    operator._require_operator_mutation("resource_lease")


@mcp.tool(name="grabowski_bureau_pickup_release", annotations=MUTATING)
def grabowski_bureau_pickup_release(
    run_id: str, published_pr: int | None = None,
) -> dict[str, Any]:
    """Release a terminal run or retire one exact published direct-controller PR."""
    if published_pr is not None and (type(published_pr) is not int or published_pr <= 0):
        raise ValueError("published_pr must be a positive pull request number")
    normalized_run_id = _text(run_id, label="run_id", maximum=128)
    binding = _root_binding_for_run(normalized_run_id)
    registry_root = binding["registry_root"]
    operator._require_operator_mutation(
        "bureau_mutation", path=registry_root
    )
    coordination_effect_root = (
        Path(binding["coordination_root"])
        if binding["coordination_root"] is not None
        else _legacy_coordination_root()
    )
    operator._require_operator_mutation(
        "bureau_mutation", path=str(coordination_effect_root)
    )
    operator._require_operator_mutation("resource_lease")
    run_dir = _run_directory(normalized_run_id)
    with _own_pr_convergence_attempt_lock(run_dir, operation="terminal-release"):
        if published_pr is not None:
            return _release_published_pr_locked(
                normalized_run_id, binding, run_dir, published_pr,
            )
        return _release_terminal_run_locked(normalized_run_id, binding, run_dir)


def _release_published_pr_locked(
    run_id: str, binding: dict[str, Any], run_dir: Path, pull_request: int,
) -> dict[str, Any]:
    """The direct controller's native, resumable publication-to-verification handoff."""
    import grabowski_checkouts as checkouts

    _require_terminal_release_authority(binding)
    intent = _scope_document(run_dir, "intent")
    acquisition = _scope_document(run_dir, "acquisition")
    _validate_acquisition(acquisition)
    identity = _journal_run_identity(run_dir, intent)
    commit = _read_bound_json(run_dir / "commit-result.json", label="commit-result")
    execution = commit["envelope"]["task"]["execution"]
    owner = acquisition["owner_id"]
    keys = acquisition["resource_keys"]
    claim = intent.get("intent_sha256")
    if (
        identity["run_id"] != run_id
        or owner != f"bureau-run:{run_id}"
        or owner != intent.get("lease_owner_id")
        or keys != intent.get("required_resource_keys")
        or acquisition.get("claim_intent_sha256") != claim
        or not keys
        or execution.get("mode") != "interactive-agent"
        or not identity.get("workspace_path")
        or not identity.get("workspace_branch")
        or not isinstance(execution.get("working_repository"), str)
    ):
        raise BureauPickupError("pr-retirement-original-claim-invalid")

    def current_status():
        status, _ = _coordination_status_for_binding(run_id, binding)
        run = status.get("run")
        release = status.get("release")
        if (
            status.get("status") != "coordinated"
            or not isinstance(run, dict)
            or any(run.get(key) != value for key, value in identity.items())
            or status.get("claim_intent_sha256") != claim
            or not isinstance(release, dict)
            or release.get("owner_id") != owner
            or release.get("resource_keys") != keys
            or release.get("claim_intent_sha256") != claim
        ):
            raise BureauPickupError("pr-retirement-run-binding-drift")
        return status, run, release

    def observe_liveness(expected_head=None):
        target = Path(identity["workspace_path"])
        top, common, checkout = checkouts._worktree_for_path(
            Path(execution["working_repository"]), target,
        )
        head = _text(checkout.get("head"), label="PR retirement HEAD", maximum=40)
        if re.fullmatch(r"[0-9a-f]{40}", head) is None:
            raise BureauPickupError("pr-retirement-head-invalid")
        checkouts._require_expected(
            checkout, expected_head or head, identity["workspace_branch"],
        )
        checkouts._require_clean_linked(checkout)
        observation = checkouts._linked_checkout_coordination(
            target, top, common, branch=identity["workspace_branch"],
            include_processes=True, include_tasks=True, include_resources=True,
            ignored_lease_owner_ids=[owner],
        )
        checkouts._require_no_blockers(observation)
        if observation.get("blocking_counts") != {
            "resource_leases": 0, "tasks": 0, "processes": 0,
        }:
            raise BureauPickupError("pr-retirement-liveness-unproven")
        return head, observation

    def bureau_handoff(arguments):
        return _bound_bureau_call(
            binding["registry_binding"],
            lambda: bureau._invoke_bureau(
                [
                    *_bureau_arguments(
                        "handoff",
                        registry_root=binding["registry_root"],
                        coordination_root=binding["coordination_root"],
                    ),
                    run_id, *arguments,
                ],
                mutation=True, required_readback=[f"bureau_run:{run_id}"],
                timeout_seconds=CLAIM_PHASE_TIMEOUT_SECONDS,
            ),
        )

    status, run, release = current_status()
    receipt = resources.read_bureau_pr_owner_release(run_id)
    if run.get("external_system") != "github-pr":
        if receipt is not None:
            raise BureauPickupError("pr-retirement-resource-proof-without-run-binding")
        if (
            run.get("state") not in {"assigned", "running"}
            or any(run.get(key) is not None for key in (
                "external_system", "external_id", "external_state", "external_observed_at",
            ))
            or status.get("lease", {}).get("status") != "active-bound"
        ):
            raise BureauPickupError("pr-retirement-requires-direct-active-controller")
        head, observation = observe_liveness()
        proof = {
            "schema_version": 1,
            "kind": "grabowski.bureau_pr_writer_retirement",
            "identity": identity,
            "owner_id": owner,
            "claim_intent_sha256": claim,
            "resource_keys": keys,
            "pull_request": pull_request,
            "head_sha": head,
            "writer_kind": "direct-controller",
            "checkout_blocking": observation["blocking"],
            "blocking_counts": observation["blocking_counts"],
            "observed_at_unix": int(time.time()),
        }
        digest = _sha256(proof)
        _write_bound_json(run_dir / f"pr-retirement-{digest}.json", proof)
        bureau_handoff([
            "--retire-published-pr", str(pull_request),
            "--expected-head", head, "--retirement-sha256", digest,
        ])
        # A lost reply is not release permission. Reconstruct the committed
        # exact Bureau binding before touching any resource row.
        status, run, release = current_status()
        if (
            run.get("external_system") != "github-pr"
            or release.get("writer_retired") is not True
        ):
            raise BureauPickupError("pr-retirement-not-recorded")

    external_id = run.get("external_id")
    match = re.fullmatch(
        r"github-pr:([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)#([1-9][0-9]*)@([0-9a-f]{40})",
        external_id if isinstance(external_id, str) else "",
    )
    if match is None or int(match.group(2)) != pull_request:
        raise BureauPickupError("pr-retirement-publication-binding-drift")
    head = match.group(3)
    if run.get("state") == "succeeded":
        if (
            receipt is None or receipt.get("claim_intent_sha256") != claim
            or receipt.get("resource_keys") != keys
        ):
            raise BureauPickupError("pr-retirement-completed-without-native-release")
        return {
            "status": "already-released", "run_id": run_id, "owner_id": owner,
            "resource_keys": keys, "release": receipt, "verification_pending": False,
        }
    publication = release.get("publication")
    if (
        run.get("state") != "verifying"
        or release.get("writer_retired") is not True
        or not isinstance(publication, dict)
        or publication.get("run_id") != run_id
        or publication.get("task_id") != run.get("task_id")
        or publication.get("envelope_sha256") != run.get("envelope_sha256")
        or publication.get("pull_request") != pull_request
        or publication.get("head_sha") != head
        or publication.get("repository") != match.group(1)
    ):
        raise BureauPickupError("pr-retirement-publication-binding-drift")
    publication_digest = _sha256(publication)
    original = {
        row["resource_key"]: row for row in acquisition.get("leases", [])
    }
    if sorted(original) != keys:
        raise BureauPickupError("pr-retirement-acquisition-snapshots-incomplete")
    if receipt is None:
        # The authoritative retirement state now excludes fresh delegation.
        # Check actual checkout liveness again before the native owner CAS.
        observe_liveness(head)
        snapshots = []
        for key in keys:
            observed = resources.inspect_resource(key, include_expired=True)
            if (
                observed is None or observed.get("owner_id") != owner
                # Generation continuity is checked inside the Resource CAS.
            ):
                raise BureauPickupError("pr-retirement-original-owner-drift")
            snapshots.append(_lease_snapshot(observed))
        receipt = resources.release_bureau_pr_owner(
            run_id, keys, claim_intent_sha256=claim,
            publication_sha256=publication_digest, expected_leases=snapshots,
            original_leases=[original[key] for key in keys],
        )
    else:
        # Native DB receipt survives lost reply before journal materialization.
        # Foreign successors must not be touched or require a new liveness check.
        receipt = resources.release_bureau_pr_owner(
            run_id, keys, claim_intent_sha256=claim,
            publication_sha256=publication_digest,
            expected_leases=[original[key] for key in keys],
        )
    _write_bound_json(run_dir / "pr-owner-release-result.json", receipt)
    if release.get("confirmed") is not True:
        bureau_handoff(["--confirm-pr-release"])
    _, after, after_release = current_status()
    if not (
        after.get("state") == "succeeded"
        or (after.get("state") == "verifying" and after_release.get("confirmed") is True)
    ):
        raise BureauPickupError(
            "pr-retirement-release-confirmation-pending",
            details={"run_id": run_id, "receipt_sha256": receipt["receipt_sha256"]},
        )
    return {
        "status": "released", "run_id": run_id, "owner_id": owner,
        "resource_keys": keys, "release": receipt,
        "verification_pending": after.get("state") == "verifying",
    }


def _release_terminal_run_locked(
    normalized_run_id: str, binding: dict[str, Any], run_dir: Path,
) -> dict[str, Any]:
    _require_terminal_release_authority(binding)
    registry_root = binding["registry_root"]
    acquisition = _scope_document(run_dir, "acquisition")
    _validate_acquisition(acquisition)
    existing_release_path = run_dir / "release-result.json"
    if existing_release_path.is_file() and not existing_release_path.is_symlink():
        remaining_existing: dict[str, dict[str, Any]] = {}
        for key in acquisition["resource_keys"]:
            observed = resources.inspect_resource(key, include_expired=True)
            if (
                observed is not None
                and observed.get("owner_id") == acquisition["owner_id"]
            ):
                remaining_existing[key] = observed
        if not remaining_existing:
            saved_release = _read_bound_json(
                existing_release_path, label="release-result"
            )
            preserved_keys = saved_release.get("preserved_resource_keys", [])
            released_keys = saved_release.get("released_resource_keys", [])
            if not isinstance(preserved_keys, list) or not all(
                isinstance(key, str) for key in preserved_keys
            ):
                raise BureauPickupError("lease-release-result-invalid")
            if not isinstance(released_keys, list) or not all(
                isinstance(key, str) for key in released_keys
            ):
                raise BureauPickupError("lease-release-result-invalid")
            return {
                "schema_version": SCHEMA_VERSION,
                "kind": "grabowski_bureau_pickup_release",
                "status": "already-released",
                "run_id": normalized_run_id,
                "registry_root": binding["registry_root"],
                "coordination_root": binding["coordination_root"],
                "root_binding_source": binding["source"],
                "registry_binding_sha256": binding["registry_binding"]["identity"][
                    "binding_sha256"
                ],
                "owner_id": acquisition["owner_id"],
                "resource_keys": acquisition["resource_keys"],
                "released_resource_keys": released_keys,
                "preserved_resource_keys": preserved_keys,
                "release": saved_release,
                "journal": str(run_dir),
            }
        raise BureauPickupError("terminal-release-existing-result-owner-rows",
                                details={"resource_keys": sorted(remaining_existing)})
    status, effective_binding = _coordination_status_for_binding(
        normalized_run_id, binding
    )
    owner_id, keys, preserved_keys, release_snapshots = _verify_release_binding(
        normalized_run_id, status, acquisition
    )
    terminal_readback = _write_or_reuse_terminal_readback(
        run_dir / "terminal-readback.json", status
    )
    if keys:
        try:
            released = resources.release_resources(
                owner_id,
                keys,
                expected_leases=release_snapshots,
            )
        except RuntimeError as exc:
            prefix = "Resource lease changed before release: "
            message = str(exc)
            if not message.startswith(prefix):
                raise
            raise BureauPickupError(
                "lease-release-generation-changed",
                details={
                    "resource_key": message.removeprefix(prefix),
                    "recommended_next_action": (
                        "read back the current lease generation and retry "
                        "bureau-pickup-release"
                    ),
                },
            ) from exc
        result = {
            **released,
            "released_resource_keys": keys,
            "preserved_resource_keys": preserved_keys,
        }
    else:
        result = {
            "schema_version": SCHEMA_VERSION,
            "status": "no-op",
            "owner_id": owner_id,
            "released": [],
            "released_resource_keys": [],
            "preserved_resource_keys": preserved_keys,
        }
    _write_bound_json(run_dir / "release-result.json", result)
    remaining: dict[str, dict[str, Any]] = {}
    for key in keys:
        observed = resources.inspect_resource(key, include_expired=True)
        if observed is not None and observed.get("owner_id") == owner_id:
            remaining[key] = observed
    if remaining:
        raise BureauPickupError(
            "lease-release-incomplete", details={"resource_keys": sorted(remaining)}
        )
    payload = {
        "schema_version": SCHEMA_VERSION,
        "kind": "grabowski_bureau_pickup_release",
        "status": "released",
        "run_id": normalized_run_id,
        "registry_root": effective_binding["registry_root"],
        "coordination_root": effective_binding["coordination_root"],
        "root_binding_source": effective_binding["source"],
        "registry_binding_sha256": effective_binding["registry_binding"][
            "identity"
        ]["binding_sha256"],
        "owner_id": owner_id,
        "resource_keys": acquisition["resource_keys"],
        "released_resource_keys": keys,
        "preserved_resource_keys": preserved_keys,
        "release": result,
        "terminal_readback_sha256": _sha256(terminal_readback),
        "journal": str(run_dir),
        "does_not_establish": [
            "workspace cleanup authority",
            "foreign lease release authority",
            "task verification",
        ],
    }
    bureau._audit(
        "bureau-pickup-release", payload, run_id=normalized_run_id
    )
    return payload

def _normalize_sha256_digest(value: Any, *, label: str) -> str:
    digest = _text(value, label=label, maximum=64)
    if SHA256_RE.fullmatch(digest) is None:
        raise ValueError(f"{label} is invalid")
    return digest

def _normalize_orphan_reconcile_request(
    request: dict[str, Any],
) -> dict[str, str]:
    if not isinstance(request, dict):
        raise ValueError("request must be an object")
    allowed = {
        "run_id",
        "expected_registry_binding_sha256",
        "expected_coordination_sha256",
        "expected_lease_sha256",
    }
    extra = sorted(set(request) - allowed)
    if extra:
        raise ValueError(f"unsupported request fields: {extra}")
    run_id = _text(request.get("run_id"), label="run_id", maximum=128)
    if RUN_ID_RE.fullmatch(run_id) is None:
        raise ValueError("run_id is invalid")
    return {
        "run_id": run_id,
        "expected_registry_binding_sha256": _normalize_sha256_digest(
            request.get("expected_registry_binding_sha256"),
            label="expected_registry_binding_sha256",
        ),
        "expected_coordination_sha256": _normalize_sha256_digest(
            request.get("expected_coordination_sha256"),
            label="expected_coordination_sha256",
        ),
        "expected_lease_sha256": _normalize_sha256_digest(
            request.get("expected_lease_sha256"),
            label="expected_lease_sha256",
        ),
    }

def _fail_bureau_run(
    run_id: str,
    *,
    registry_root: str,
    coordination_root: str | None,
    error: str,
) -> dict[str, Any]:
    arguments = _bureau_arguments(
        "fail",
        registry_root=registry_root,
        coordination_root=coordination_root,
    )
    arguments.extend([run_id, "--error", error])
    return bureau._invoke_bureau(
        arguments,
        mutation=True,
        required_readback=[f"bureau_run:{run_id}"],
    )

def _adapter_outcome_unknown(payload: dict[str, Any], *, run_id: str) -> bool:
    if payload.get("kind") != "grabowski_bureau_intake_adapter_failure":
        return False
    if payload.get("ambiguity") is True or payload.get("effect_started") is True:
        return True
    return payload.get("code") in {
        "bureau-runtime-timeout",
        "bureau-output-invalid",
        "bureau-output-too-large",
        "bureau-runtime-unavailable",
    }

def _run_is_terminal(run: Any) -> bool:
    if not isinstance(run, dict):
        return False
    state = run.get("state")
    return isinstance(state, str) and state in TERMINAL_EXECUTION_STATES

def _orphan_pre_effect_entries(
    run_dir: Path,
) -> list[tuple[int, Path, dict[str, Any]]]:
    primary = run_dir / "orphan-pre-effect.json"
    paths = [
        primary,
        *sorted(run_dir.glob("orphan-pre-effect-retry-*.json")),
    ]
    entries: list[tuple[int, Path, dict[str, Any]]] = []
    for path in paths:
        if not path.is_file() or path.is_symlink():
            continue
        payload = _read_bound_json(path, label="orphan-pre-effect")
        if (
            payload.get("schema_version") != SCHEMA_VERSION
            or payload.get("kind") != "grabowski_bureau_pickup_orphan_pre_effect"
        ):
            raise BureauPickupError("orphan-reconcile-pre-effect-contract-invalid")
        generation = payload.get("generation", 1 if path == primary else None)
        if (
            not isinstance(generation, int)
            or isinstance(generation, bool)
            or generation < 1
        ):
            raise BureauPickupError("orphan-reconcile-pre-effect-generation-invalid")
        digest = payload.get("observed_coordination_sha256")
        if not isinstance(digest, str) or SHA256_RE.fullmatch(digest) is None:
            raise BureauPickupError("orphan-reconcile-pre-effect-digest-invalid")
        if payload.get("expected_coordination_sha256") != digest:
            raise BureauPickupError("orphan-reconcile-pre-effect-digest-binding-invalid")
        if path == primary:
            if generation != 1:
                raise BureauPickupError("orphan-reconcile-pre-effect-generation-invalid")
        elif (
            generation < 2
            or path.name != f"orphan-pre-effect-retry-{digest}.json"
        ):
            raise BureauPickupError("orphan-reconcile-pre-effect-path-binding-invalid")
        entries.append((generation, path, payload))
    entries.sort(key=lambda item: item[0])
    generations = [generation for generation, _path, _payload in entries]
    if generations != list(range(1, len(entries) + 1)):
        raise BureauPickupError("orphan-reconcile-pre-effect-generation-conflict")
    for index in range(1, len(entries)):
        generation, _path, payload = entries[index]
        prior_generation, prior_path, prior = entries[index - 1]
        prior_digest = str(prior["observed_coordination_sha256"])
        no_effect = _orphan_prior_failure_proves_no_effect(
            run_dir,
            observed_coordination_sha256=prior_digest,
            generation=prior_generation,
        )
        if (
            payload.get("supersedes_pre_effect_path") != prior_path.name
            or payload.get("supersedes_pre_effect_sha256") != _sha256(prior)
            or payload.get("prior_no_effect_status") != "stale-runtime-blocked"
            or no_effect is None
            or payload.get("prior_no_effect_evidence_sha256") != _sha256(no_effect)
        ):
            raise BureauPickupError(
                "orphan-reconcile-pre-effect-supersession-invalid",
                details={"generation": generation},
            )
    return entries

def _read_orphan_pre_effect_coordination_digests(run_dir: Path) -> set[str]:
    return {
        str(payload["observed_coordination_sha256"])
        for _generation, _path, payload in _orphan_pre_effect_entries(run_dir)
    }

def _orphan_fail_unknown_path(
    run_dir: Path, *, observed_coordination_sha256: str, generation: int
) -> Path:
    if generation == 1:
        return run_dir / "orphan-fail-unknown.json"
    return run_dir / f"orphan-fail-unknown-retry-{observed_coordination_sha256}.json"

def _orphan_prior_failure_proves_no_effect(
    run_dir: Path, *, observed_coordination_sha256: str, generation: int
) -> dict[str, Any] | None:
    path = _orphan_fail_unknown_path(
        run_dir,
        observed_coordination_sha256=observed_coordination_sha256,
        generation=generation,
    )
    if not path.is_file() or path.is_symlink():
        return None
    payload = _read_bound_json(path, label="orphan-fail-unknown")
    if payload.get("effect_started") not in {None, False}:
        return None
    if payload.get("ambiguity") not in {None, False}:
        return None
    if payload.get("status") != "stale-runtime-blocked":
        return None
    if payload.get("reason_codes") != ["release-registry-identity-mismatch"]:
        return None
    runtime_identity = payload.get("runtime_identity")
    if not isinstance(runtime_identity, dict):
        return None
    if (
        "status" in runtime_identity
        and runtime_identity.get("status") != "stale-runtime-blocked"
    ):
        return None
    compatibility = runtime_identity.get("compatibility")
    claim_root = runtime_identity.get("claim_root")
    if (
        not isinstance(compatibility, dict)
        or compatibility.get("status") != "stale"
        or compatibility.get("mutation_allowed") is not False
    ):
        return None
    if (
        not isinstance(claim_root, dict)
        or claim_root.get("status") != "blocked"
        or claim_root.get("mutation_conclusion_allowed") is not False
        or claim_root.get("claim_authority_established") is not False
    ):
        return None
    return payload

def _write_orphan_pre_effect(
    run_dir: Path,
    *,
    run_id: str,
    observed_coordination_sha256: str,
    normalized: dict[str, str],
) -> Path:
    entries = _orphan_pre_effect_entries(run_dir)
    for _generation, path, payload in entries:
        if payload.get("observed_coordination_sha256") == observed_coordination_sha256:
            if (
                payload.get("run_id") != run_id
                or payload.get("expected_registry_binding_sha256")
                != normalized["expected_registry_binding_sha256"]
                or payload.get("expected_lease_sha256")
                != normalized["expected_lease_sha256"]
            ):
                raise BureauPickupError("orphan-reconcile-pre-effect-lineage-mismatch")
            return path

    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "kind": "grabowski_bureau_pickup_orphan_pre_effect",
        "run_id": run_id,
        "observed_coordination_sha256": observed_coordination_sha256,
        "expected_coordination_sha256": normalized["expected_coordination_sha256"],
        "expected_registry_binding_sha256": normalized[
            "expected_registry_binding_sha256"
        ],
        "expected_lease_sha256": normalized["expected_lease_sha256"],
    }
    if not entries:
        path = run_dir / "orphan-pre-effect.json"
        _write_bound_json(path, payload)
        return path

    generation, prior_path, prior = entries[-1]
    if (
        prior.get("run_id") != run_id
        or prior.get("expected_registry_binding_sha256")
        != normalized["expected_registry_binding_sha256"]
        or prior.get("expected_lease_sha256") != normalized["expected_lease_sha256"]
    ):
        raise BureauPickupError("orphan-reconcile-pre-effect-lineage-mismatch")
    prior_digest = str(prior["observed_coordination_sha256"])
    no_effect = _orphan_prior_failure_proves_no_effect(
        run_dir,
        observed_coordination_sha256=prior_digest,
        generation=generation,
    )
    if no_effect is None:
        raise BureauPickupError(
            "orphan-reconcile-pre-effect-retry-unproven",
            details={
                "prior_generation": generation,
                "prior_coordination_sha256": prior_digest,
                "effect_started": False,
            },
        )
    next_generation = generation + 1
    payload.update(
        {
            "generation": next_generation,
            "supersedes_pre_effect_sha256": _sha256(prior),
            "supersedes_pre_effect_path": prior_path.name,
            "prior_no_effect_evidence_sha256": _sha256(no_effect),
            "prior_no_effect_status": "stale-runtime-blocked",
        }
    )
    path = run_dir / f"orphan-pre-effect-retry-{observed_coordination_sha256}.json"
    _write_bound_json(path, payload)
    return path

def _write_orphan_fail_unknown(
    run_dir: Path,
    *,
    fail_result: dict[str, Any],
    pre_effect_path: Path,
    observed_coordination_sha256: str,
) -> None:
    generation = next(
        (
            entry_generation
            for entry_generation, entry_path, _payload in _orphan_pre_effect_entries(run_dir)
            if entry_path == pre_effect_path
        ),
        None,
    )
    if generation is None:
        raise BureauPickupError("orphan-reconcile-pre-effect-path-unbound")
    _write_bound_json(
        _orphan_fail_unknown_path(
            run_dir,
            observed_coordination_sha256=observed_coordination_sha256,
            generation=generation,
        ),
        fail_result,
    )

def _assert_owner_leases_same_lineage_or_absent(
    acquisition: dict[str, Any],
) -> None:
    owner_id = acquisition["owner_id"]
    expected_by_key = {
        lease["resource_key"]: lease
        for lease in acquisition.get("leases", [])
        if isinstance(lease, dict) and isinstance(lease.get("resource_key"), str)
    }
    for key in acquisition["resource_keys"]:
        expected = expected_by_key.get(key)
        if expected is None:
            raise BureauPickupError(
                "orphan-reconcile-lease-snapshot-missing",
                details={"resource_key": key},
            )
        observed = resources.inspect_resource(key)
        if observed is None:
            continue
        if observed.get("owner_id") != owner_id:
            if _foreign_lease_is_strict_successor(expected, observed):
                continue
            raise BureauPickupError(
                "orphan-reconcile-foreign-lease",
                details={
                    "resource_key": key,
                    "owner_id": observed.get("owner_id"),
                    "expected_owner_id": owner_id,
                    "lineage_proof": "not-strictly-after-historical-expiry",
                    "does_not_establish": _execution_binding_does_not_establish(),
                },
            )
        if not _owner_lease_matches_terminal_lineage(expected, observed):
            raise BureauPickupError(
                "orphan-reconcile-lease-metadata-drift",
                details={"resource_key": key},
            )

def grabowski_bureau_pickup_orphan_reconcile(
    request: BureauPickupOrphanReconcileRequest,
) -> dict[str, Any]:
    """Terminalize exactly one unbound coordinated run and release its owner leases."""
    normalized = _normalize_orphan_reconcile_request(request)
    run_id = normalized["run_id"]
    binding = _root_binding_for_run(run_id)
    registry_root = binding["registry_root"]
    operator._require_operator_mutation(
        "bureau_mutation", path=registry_root
    )
    coordination_effect_root = (
        Path(binding["coordination_root"])
        if binding["coordination_root"] is not None
        else _legacy_coordination_root()
    )
    operator._require_operator_mutation(
        "bureau_mutation", path=str(coordination_effect_root)
    )
    operator._require_operator_mutation("resource_lease")
    mutation_registry_root = bureau._prepare_registry_root(
        str(bureau.BUREAU_ROOT), refresh=True, mutation=True
    )

    observed_registry_sha256 = binding["registry_binding"]["identity"]["binding_sha256"]
    if observed_registry_sha256 != normalized["expected_registry_binding_sha256"]:
        raise BureauPickupError(
            "orphan-reconcile-registry-digest-mismatch",
            details={
                "run_id": run_id,
                "expected": normalized["expected_registry_binding_sha256"],
                "observed": observed_registry_sha256,
                "effect_started": False,
                "does_not_establish": _execution_binding_does_not_establish(),
            },
        )

    run_dir = _run_directory(run_id)
    with _own_pr_convergence_attempt_lock(run_dir, operation="orphan-reconcile"):
        return _reconcile_orphan_locked(
            normalized, binding, mutation_registry_root, run_dir
        )


def _reconcile_orphan_locked(
    normalized: dict[str, str], binding: dict[str, Any],
    mutation_registry_root: str, run_dir: Path,
) -> dict[str, Any]:
    run_id = normalized["run_id"]
    registry_root = binding["registry_root"]
    observed_registry_sha256 = binding["registry_binding"]["identity"]["binding_sha256"]
    acquisition = _scope_document(run_dir, "acquisition")
    _validate_acquisition(acquisition)
    if acquisition.get("acquisition_sha256") != normalized["expected_lease_sha256"]:
        raise BureauPickupError(
            "orphan-reconcile-lease-digest-mismatch",
            details={
                "run_id": run_id,
                "expected": normalized["expected_lease_sha256"],
                "observed": acquisition.get("acquisition_sha256"),
                "effect_started": False,
                "does_not_establish": _execution_binding_does_not_establish(),
            },
        )

    receipt_path = run_dir / "orphan-reconcile.json"
    if receipt_path.is_file() and not receipt_path.is_symlink():
        existing_receipt = _read_bound_json(receipt_path, label="orphan-reconcile")
        if (
            existing_receipt.get("expected_registry_binding_sha256")
            == normalized["expected_registry_binding_sha256"]
            and existing_receipt.get("expected_coordination_sha256")
            == normalized["expected_coordination_sha256"]
            and existing_receipt.get("expected_lease_sha256")
            == normalized["expected_lease_sha256"]
            and existing_receipt.get("run_id") == run_id
            and existing_receipt.get("status") in {"reconciled", "already-reconciled"}
        ):
            payload = {
                "schema_version": SCHEMA_VERSION,
                "kind": "grabowski_bureau_pickup_orphan_reconcile",
                "status": "already-reconciled",
                "run_id": run_id,
                "registry_root": registry_root,
                "coordination_root": binding["coordination_root"],
                "root_binding_source": binding["source"],
                "registry_binding_sha256": observed_registry_sha256,
                "expected_registry_binding_sha256": normalized[
                    "expected_registry_binding_sha256"
                ],
                "expected_coordination_sha256": normalized[
                    "expected_coordination_sha256"
                ],
                "expected_lease_sha256": normalized["expected_lease_sha256"],
                "receipt": existing_receipt,
                "journal": str(run_dir),
                "effect_started": False,
                "does_not_establish": _execution_binding_does_not_establish(),
            }
            return payload

    status, effective_binding = _coordination_status_for_binding(run_id, binding)
    if not isinstance(status, dict):
        raise BureauPickupError(
            "orphan-reconcile-status-invalid",
            details={"run_id": run_id, "effect_started": False},
        )
    if status.get("kind") == "grabowski_bureau_intake_adapter_failure":
        if _adapter_outcome_unknown(status, run_id=run_id):
            return {
                "schema_version": SCHEMA_VERSION,
                "kind": "grabowski_bureau_pickup_orphan_reconcile",
                "status": "outcome_unknown",
                "run_id": run_id,
                "required_readback": [f"bureau_run:{run_id}"],
                "readback_required": True,
                "coordination": status,
                "effect_started": bool(status.get("effect_started")),
                "does_not_establish": _execution_binding_does_not_establish(),
            }
        raise BureauPickupError(
            "orphan-reconcile-status-unavailable",
            details={
                "run_id": run_id,
                "coordination": status,
                "effect_started": False,
            },
        )

    observed_coordination_sha256 = _coordination_cas_sha256(status)
    run = status.get("run")
    execution_binding = _classify_execution_binding(run)
    already_terminal = _run_is_terminal(run)

    if not already_terminal:
        if observed_coordination_sha256 != normalized["expected_coordination_sha256"]:
            raise BureauPickupError(
                "orphan-reconcile-coordination-digest-mismatch",
                details={
                    "run_id": run_id,
                    "expected": normalized["expected_coordination_sha256"],
                    "observed": observed_coordination_sha256,
                    "effect_started": False,
                    "execution_binding": execution_binding,
                    "does_not_establish": _execution_binding_does_not_establish(),
                },
            )
        if execution_binding["classification"] == "attention_required":
            raise BureauPickupError(
                "orphan-reconcile-execution-attention-required",
                details={
                    "run_id": run_id,
                    "execution_binding": execution_binding,
                    "effect_started": False,
                    "does_not_establish": _execution_binding_does_not_establish(),
                },
            )
        if execution_binding["actively_bound"]:
            raise BureauPickupError(
                "orphan-reconcile-execution-actively-bound",
                details={
                    "run_id": run_id,
                    "execution_binding": execution_binding,
                    "effect_started": False,
                    "does_not_establish": _execution_binding_does_not_establish(),
                },
            )
        if status.get("status") != "coordinated":
            raise BureauPickupError(
                "orphan-reconcile-not-coordinated",
                details={
                    "run_id": run_id,
                    "status": status.get("status"),
                    "effect_started": False,
                },
            )
        _assert_owner_leases_same_lineage_or_absent(acquisition)
        # Persist pre-effect digest before any fail mutation for later terminal CAS.
        pre_effect_path = _write_orphan_pre_effect(
            run_dir,
            run_id=run_id,
            observed_coordination_sha256=observed_coordination_sha256,
            normalized=normalized,
        )
        fail_result = _bound_bureau_call(
            effective_binding["registry_binding"],
            lambda: _fail_bureau_run(
                run_id,
                registry_root=mutation_registry_root,
                coordination_root=effective_binding["coordination_root"],
                error=ORPHAN_RECONCILE_ERROR,
            ),
        )
        if not isinstance(fail_result, dict):
            return {
                "schema_version": SCHEMA_VERSION,
                "kind": "grabowski_bureau_pickup_orphan_reconcile",
                "status": "outcome_unknown",
                "run_id": run_id,
                "required_readback": [f"bureau_run:{run_id}"],
                "readback_required": True,
                "effect_started": True,
                "does_not_establish": _execution_binding_does_not_establish(),
            }
        if _adapter_outcome_unknown(fail_result, run_id=run_id):
            _write_orphan_fail_unknown(
                run_dir,
                fail_result=fail_result,
                pre_effect_path=pre_effect_path,
                observed_coordination_sha256=observed_coordination_sha256,
            )
            return {
                "schema_version": SCHEMA_VERSION,
                "kind": "grabowski_bureau_pickup_orphan_reconcile",
                "status": "outcome_unknown",
                "run_id": run_id,
                "required_readback": sorted(
                    set(fail_result.get("required_readback") or [])
                    | {f"bureau_run:{run_id}"}
                ),
                "readback_required": True,
                "fail": fail_result,
                "effect_started": True,
                "does_not_establish": _execution_binding_does_not_establish(),
            }
        if not (fail_result.get("run_id") == run_id and _run_is_terminal(fail_result)):
            # Authoritative fail must yield an explicit terminal state.
            _write_orphan_fail_unknown(
                run_dir,
                fail_result=fail_result,
                pre_effect_path=pre_effect_path,
                observed_coordination_sha256=observed_coordination_sha256,
            )
            return {
                "schema_version": SCHEMA_VERSION,
                "kind": "grabowski_bureau_pickup_orphan_reconcile",
                "status": "outcome_unknown",
                "run_id": run_id,
                "required_readback": [f"bureau_run:{run_id}"],
                "readback_required": True,
                "fail": fail_result,
                "effect_started": True,
                "does_not_establish": _execution_binding_does_not_establish(),
            }
        _write_bound_json(run_dir / "orphan-fail-result.json", fail_result)
        status, effective_binding = _coordination_status_for_binding(
            run_id, effective_binding
        )
        run = status.get("run") if isinstance(status, dict) else None
        execution_binding = _classify_execution_binding(run)
        if not _run_is_terminal(run):
            return {
                "schema_version": SCHEMA_VERSION,
                "kind": "grabowski_bureau_pickup_orphan_reconcile",
                "status": "outcome_unknown",
                "run_id": run_id,
                "required_readback": [f"bureau_run:{run_id}"],
                "readback_required": True,
                "coordination": status,
                "execution_binding": execution_binding,
                "effect_started": True,
                "does_not_establish": _execution_binding_does_not_establish(),
            }
    else:
        # Already terminal: bind expected digest to current terminal or journaled pre-effect.
        if status.get("status") != "coordinated":
            raise BureauPickupError(
                "orphan-reconcile-not-coordinated",
                details={
                    "run_id": run_id,
                    "status": status.get("status"),
                    "effect_started": False,
                },
            )
        allowed_coordination_digests = {observed_coordination_sha256}
        allowed_coordination_digests.update(
            _read_orphan_pre_effect_coordination_digests(run_dir)
        )
        if (
            normalized["expected_coordination_sha256"]
            not in allowed_coordination_digests
        ):
            raise BureauPickupError(
                "orphan-reconcile-coordination-digest-mismatch",
                details={
                    "run_id": run_id,
                    "expected": normalized["expected_coordination_sha256"],
                    "observed": observed_coordination_sha256,
                    "allowed": sorted(allowed_coordination_digests),
                    "effect_started": False,
                    "execution_binding": execution_binding,
                    "does_not_establish": _execution_binding_does_not_establish(),
                },
            )
        _assert_owner_leases_same_lineage_or_absent(acquisition)

    if not isinstance(status, dict) or status.get("status") != "coordinated":
        return {
            "schema_version": SCHEMA_VERSION,
            "kind": "grabowski_bureau_pickup_orphan_reconcile",
            "status": "outcome_unknown",
            "run_id": run_id,
            "required_readback": [f"bureau_run:{run_id}"],
            "readback_required": True,
            "coordination": status,
            "effect_started": True,
            "does_not_establish": _execution_binding_does_not_establish(),
        }

    terminal_readback = _write_or_reuse_terminal_readback(
        run_dir / "terminal-readback.json", status
    )
    release_result = _release_terminal_run_locked(run_id, binding, run_dir)
    receipt = {
        "schema_version": SCHEMA_VERSION,
        "kind": "grabowski_bureau_pickup_orphan_reconcile_receipt",
        "status": "reconciled",
        "run_id": run_id,
        "expected_registry_binding_sha256": normalized[
            "expected_registry_binding_sha256"
        ],
        "expected_coordination_sha256": normalized["expected_coordination_sha256"],
        "expected_lease_sha256": normalized["expected_lease_sha256"],
        "observed_coordination_sha256": observed_coordination_sha256,
        "terminal_readback_sha256": _sha256(terminal_readback),
        "release_status": release_result.get("status"),
        "preserved_resource_keys": release_result.get(
            "preserved_resource_keys", []
        ),
        "execution_binding": execution_binding,
        "preserves": [
            "dirty worktree content",
            "branch identity",
            "unrelated leases",
        ],
        "does_not_establish": _execution_binding_does_not_establish(),
    }
    receipt["receipt_sha256"] = _sha256(receipt)
    _write_bound_json(receipt_path, receipt)
    payload = {
        "schema_version": SCHEMA_VERSION,
        "kind": "grabowski_bureau_pickup_orphan_reconcile",
        "status": "reconciled",
        "run_id": run_id,
        "registry_root": effective_binding["registry_root"],
        "coordination_root": effective_binding["coordination_root"],
        "root_binding_source": effective_binding["source"],
        "registry_binding_sha256": effective_binding["registry_binding"]["identity"][
            "binding_sha256"
        ],
        "expected_registry_binding_sha256": normalized[
            "expected_registry_binding_sha256"
        ],
        "expected_coordination_sha256": normalized["expected_coordination_sha256"],
        "expected_lease_sha256": normalized["expected_lease_sha256"],
        "execution_binding": execution_binding,
        "terminal_readback_sha256": receipt["terminal_readback_sha256"],
        "release": release_result,
        "receipt": receipt,
        "journal": str(run_dir),
        "effect_started": True,
        "does_not_establish": _execution_binding_does_not_establish(),
    }
    bureau._audit("bureau-pickup-orphan-reconcile", payload, run_id=run_id)
    return payload
