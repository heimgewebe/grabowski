from __future__ import annotations

from contextlib import closing, contextmanager
from dataclasses import replace
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import sqlite3
import stat
import subprocess
import time
import uuid
from typing import Any, Callable, Iterator

import grabowski_checkouts as checkouts
import grabowski_execution_plan as execution_plan_contract
import grabowski_git_preimage as git_preimage
import grabowski_lane_closeout as lane_closeout
import grabowski_operator_obligation as operator_obligation
import grabowski_operator_core as operator
import grabowski_physical_checkout as physical_checkout
import grabowski_resources as resources
import grabowski_work_admission as work_admission
import grabowski_worktree_ensure as worktree_ensure

mcp = operator.mcp
MUTATING = operator.MUTATING
SCHEMA_VERSION = 1
LANE_KIND = "grabowski.work_lane"
TERMINAL_PENDING_KIND = "grabowski.work_lane_terminal_closeout_pending"
TERMINAL_RESOURCE_CLOSEOUT_KIND = "grabowski.work_lane_terminal_resource_closeout"
ACTOR_RE = re.compile(r"[A-Za-z0-9._:@/-]{1,256}\Z")
SHA40_RE = re.compile(r"[0-9a-f]{40}\Z")
IDEMPOTENCY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
SUCCESS_STATES = frozenset({"CREATED", "ALREADY_CORRECT"})
DIRECT_TASK_ACTOR = "grabowski:task-start"
DIRECT_SOURCE_KINDS = frozenset({"direct", "direct-user"})
WORK_SOURCE_KINDS = frozenset(
    DIRECT_SOURCE_KINDS | checkouts.TERMINAL_EVIDENCE_SOURCE_KINDS
)
MAX_WRITE_PATHS = 256
MAX_WRITER_ARGV = 256
MAX_WRITER_ARGUMENT_BYTES = 8192
MAX_TERMINAL_OWNER_LEASES = 512  # normalized acquisition manifest bound
MAX_TERMINAL_OWNER_OBSERVED_LEASES = 4096  # terminal owner-wide inventory
MAX_OWNER_LEASE_LIST_PAGE = 1000  # native resources.list_resources bound
MAX_RESOURCE_RELEASE_BATCH = 64
SUCCESSOR_HANDOFF_MIN_LEASE_REMAINING_SECONDS = 30
DEFERRED_RESOURCE_RELEASE_CLOSEOUT_STATES = frozenset({"candidate_adopted"})
SYSTEMD_PROVEN_TERMINAL_SCOPED_WRITER_STATUSES = frozenset(
    {"succeeded", "failed"}
)


class ScopedWriterStartPreflight(ValueError):
    """Writer launch validation failed before any launch effect."""


class LeaseAcquisitionOutcomeUnknown(RuntimeError):
    """A resource acquisition returned without trustworthy lease evidence."""


class LeaseCompensationOutcomeUnknown(RuntimeError):
    """A guarded resource release returned without trustworthy evidence."""


class TerminalLeaseConvergenceError(RuntimeError):
    """Terminal lane resource leases did not converge to zero live owner leases."""


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _state_root() -> Path:
    configured = os.environ.get("GRABOWSKI_WORK_LANE_ROOT")
    if configured:
        return Path(configured).expanduser()
    state_home = Path(os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local/state"))).expanduser()
    return state_home / "grabowski" / "work-lanes"


def _private_directory(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        raise RuntimeError("work-lane state root is not owner controlled")
    os.chmod(path, 0o700)
    return path


@contextmanager
def _lane_lock(lane_id: str) -> Iterator[Path]:
    root = _private_directory(_state_root())
    lock_path = root / f"{lane_id}.lock"
    flags = os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(lock_path, flags, 0o600)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
            raise RuntimeError("work-lane lock is unsafe")
        os.fchmod(descriptor, 0o600)
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield root / f"{lane_id}.json"
    finally:
        os.close(descriptor)


def _write_all(descriptor: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise OSError("short work-lane receipt write")
        view = view[written:]


def _write_state(path: Path, value: dict[str, Any]) -> dict[str, Any]:
    material = {key: item for key, item in value.items() if key != "receipt_sha256"}
    material["receipt_sha256"] = _sha(material)
    raw = json.dumps(material, ensure_ascii=False, sort_keys=True, indent=2).encode("utf-8") + b"\n"
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        _write_all(descriptor, raw)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.replace(temporary, path)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return material


def _read_state(path: Path) -> dict[str, Any] | None:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_size > 1_048_576:
            raise RuntimeError("work-lane receipt is unsafe")
        chunks: list[bytes] = []
        remaining = info.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, 64 * 1024))
            if not chunk:
                raise RuntimeError("work-lane receipt ended before its recorded size")
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(descriptor)
    value = json.loads(raw.decode("utf-8"))
    if not isinstance(value, dict) or value.get("kind") != LANE_KIND or value.get("schema_version") != SCHEMA_VERSION:
        raise RuntimeError("work-lane receipt shape is invalid")
    supplied = value.get("receipt_sha256")
    material = {key: item for key, item in value.items() if key != "receipt_sha256"}
    if not isinstance(supplied, str) or supplied != _sha(material):
        raise RuntimeError("work-lane receipt integrity mismatch")
    return value


def _stored_lane_inputs(lane_id: str) -> dict[str, Any]:
    _text(lane_id, "lane_id", pattern=re.compile(r"[0-9a-f]{32}\Z"))
    with _lane_lock(lane_id) as receipt_path:
        record = _read_state(receipt_path)
    if record is None or record.get("lane_id") != lane_id:
        raise RuntimeError("work-lane receipt is missing or bound to another lane")
    inputs = record.get("inputs")
    if not isinstance(inputs, dict) or record.get("inputs_sha256") != _sha(inputs):
        raise RuntimeError("work-lane stored inputs are invalid")
    if inputs.get("lane_id") != lane_id or inputs.get("lease_owner_id") != f"lane:{lane_id}":
        raise RuntimeError("work-lane stored input identity is invalid")
    identity = {
        key: value
        for key, value in inputs.items()
        if key not in {"lane_id", "lease_owner_id", "ttl_seconds"}
    }
    if _sha(identity)[:32] != lane_id:
        raise RuntimeError("work-lane stored identity digest is invalid")
    return dict(inputs)


def _closeout_inputs(parameters: dict[str, Any], lane_id: str) -> dict[str, Any]:
    """Bind closeout to durable lane identity without re-resolving mutable paths."""
    if not isinstance(parameters, dict):
        raise ValueError("parameters must be an object")
    inputs = _stored_lane_inputs(lane_id)

    controller_actor = _text(
        parameters.get("controller_actor"), "controller_actor", pattern=ACTOR_RE
    )
    if parameters.get("controller_role", "controller") != "controller":
        raise ValueError("controller_role must be controller")
    writer = parameters.get("scoped_writer_actor")
    if writer is not None:
        writer = _text(writer, "scoped_writer_actor", pattern=ACTOR_RE)
        if writer == controller_actor:
            raise ValueError("scoped_writer_actor must differ from controller_actor")
    source_kind, source_id = checkouts._source_binding(
        _text(parameters.get("source_kind"), "source_kind"),
        _text(parameters.get("source_id"), "source_id"),
    )
    repo = Path(_text(parameters.get("repo"), "repo")).expanduser().resolve(strict=False)
    target = Path(_text(parameters.get("target_path"), "target_path")).expanduser()
    if not target.is_absolute():
        raise ValueError("target_path must be absolute")
    target = target.resolve(strict=False)
    branch = _text(parameters.get("branch"), "branch")
    base_head = _text(parameters.get("base_head"), "base_head").lower()
    if SHA40_RE.fullmatch(base_head) is None:
        raise ValueError("base_head must be an exact lowercase 40-character commit")
    purpose = checkouts._purpose(_text(parameters.get("purpose"), "purpose"))
    artifact_class = checkouts._artifact_class(
        parameters.get("artifact_class", "implementation-worktree")
    )
    retention = parameters.get("retention_until_unix")
    if isinstance(retention, bool) or not isinstance(retention, int) or retention < 0:
        raise ValueError("retention_until_unix must be a non-negative integer timestamp")
    ttl = parameters.get("ttl_seconds", 7200)
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not 120 <= ttl <= 86400:
        raise ValueError("ttl_seconds must be between 120 and 86400")
    idempotency_key = _text(
        parameters.get("idempotency_key"), "idempotency_key", pattern=IDEMPOTENCY_RE
    )
    system_convergence = parameters.get("system_convergence")
    if system_convergence is not None and not isinstance(system_convergence, dict):
        raise ValueError("system_convergence must be an object or null")
    requested = parameters.get("resource_keys") or []
    if not isinstance(requested, list) or not all(isinstance(item, str) for item in requested):
        raise ValueError("resource_keys must be a list of strings")
    write_paths = parameters.get("write_paths")
    if write_paths is not None:
        if not isinstance(write_paths, list) or len(write_paths) > MAX_WRITE_PATHS:
            raise ValueError(
                f"write_paths must be a list with at most {MAX_WRITE_PATHS} entries"
            )
        for index, item in enumerate(write_paths):
            _text(item, f"write_paths[{index}]")
    writer_argv = _scoped_writer_argv(parameters.get("scoped_writer_argv"), writer)
    writer_runtime = parameters.get("scoped_writer_runtime_seconds", 7200)
    if (
        isinstance(writer_runtime, bool)
        or not isinstance(writer_runtime, int)
        or not 120 <= writer_runtime <= 86400
    ):
        raise ValueError(
            "scoped_writer_runtime_seconds must be between 120 and 86400"
        )
    writer_command = None
    if writer_argv is not None:
        writer_command = {
            "argv_sha256": _sha(writer_argv),
            "argc": len(writer_argv),
            "runtime_seconds": writer_runtime,
        }

    expected = {
        "source": {"kind": source_kind, "id": source_id},
        "controller": {"actor": controller_actor, "role": "controller"},
        "scoped_writer": ({"actor": writer, "role": "scoped_writer"} if writer else None),
        "repo": str(repo),
        "base_head": base_head,
        "branch": branch,
        "target_path": str(target),
        "purpose": purpose,
        "artifact_class": artifact_class,
        "retention_until_unix": retention,
        "idempotency_key": idempotency_key,
        "system_convergence": (
            dict(system_convergence) if system_convergence is not None else None
        ),
        "ttl_seconds": ttl,
        "scoped_writer_command": writer_command,
    }
    stored = {key: inputs.get(key) for key in expected}
    if stored != expected:
        raise RuntimeError("terminal closeout parameters do not match stored work lane inputs")
    return inputs


def _terminal_assessment_replay_projection(
    assessment: dict[str, Any],
) -> dict[str, Any]:
    validated = lane_closeout.validate_terminal_assessment(assessment)
    return {
        key: item
        for key, item in validated.items()
        if key
        not in {
            "observed_at_unix",
            "terminal_head_sha",
            "legacy_observation_sha256",
            "assessment_sha256",
            "audit_record_sha256",
            "does_not_establish",
        }
    }


def _terminal_assessment_replay_sha256(assessment: dict[str, Any]) -> str:
    return _sha(_terminal_assessment_replay_projection(assessment))


def _legacy_blocked_followup_id_transition(
    stored: dict[str, Any],
    current: dict[str, Any],
) -> bool:
    return (
        stored.get("closeout_state") == "blocked_with_durable_followup"
        and current.get("closeout_state") == "blocked_with_durable_followup"
        and "durable_followup_id" not in stored
        and isinstance(current.get("durable_followup_id"), str)
        and bool(current.get("durable_followup_id"))
        and isinstance(current.get("legacy_observation_sha256"), str)
    )


def _terminal_assessment_replay_equivalent(
    stored: dict[str, Any],
    current: dict[str, Any],
) -> bool:
    stored_projection = _terminal_assessment_replay_projection(stored)
    current_projection = _terminal_assessment_replay_projection(current)
    if stored_projection == current_projection:
        return True
    stored_validated = lane_closeout.validate_terminal_assessment(stored)
    current_validated = lane_closeout.validate_terminal_assessment(current)
    if not _legacy_blocked_followup_id_transition(
        stored_validated,
        current_validated,
    ):
        return False
    if (
        stored_validated.get("observation_sha256")
        != current_validated.get("legacy_observation_sha256")
    ):
        return False
    for field in (
        "durable_followup_id",
        "observation_sha256",
        "legacy_observation_sha256",
    ):
        stored_projection.pop(field, None)
        current_projection.pop(field, None)
    return stored_projection == current_projection


def _terminal_pending_retry_projection(
    assessment: dict[str, Any],
) -> dict[str, Any]:
    """Return stable terminal semantics while keeping the terminal head bound."""
    validated = lane_closeout.validate_terminal_assessment(assessment)
    return {
        key: item
        for key, item in validated.items()
        if key
        not in {
            "observed_at_unix",
            "observation_sha256",
            "legacy_observation_sha256",
            "assessment_sha256",
            "audit_record_sha256",
            "does_not_establish",
        }
    }


def _terminal_pending_retry_equivalent(
    pending: dict[str, Any],
    current: dict[str, Any],
    *,
    record: dict[str, Any],
) -> bool:
    """Allow only the expected post-release observation transition on retry."""
    pending_validated = lane_closeout.validate_terminal_assessment(pending)
    current_validated = lane_closeout.validate_terminal_assessment(current)
    pending_projection = _terminal_pending_retry_projection(pending_validated)
    current_projection = _terminal_pending_retry_projection(current_validated)
    legacy_followup_transition = _legacy_blocked_followup_id_transition(
        pending_validated,
        current_validated,
    )
    if pending_projection != current_projection:
        if not legacy_followup_transition:
            return False
        pending_projection.pop("durable_followup_id", None)
        current_projection.pop("durable_followup_id", None)
        if pending_projection != current_projection:
            return False
    if legacy_followup_transition:
        return (
            pending_validated.get("observation_sha256")
            == current_validated.get("legacy_observation_sha256")
        )
    if (
        pending_validated.get("observation_sha256")
        == current_validated.get("observation_sha256")
    ):
        return True
    if (
        pending_validated.get("lease_release_ready") is not True
        or current_validated.get("lease_release_ready") is not True
        or pending_validated.get("closeout_state")
        in DEFERRED_RESOURCE_RELEASE_CLOSEOUT_STATES
        or current_validated.get("closeout_state")
        in DEFERRED_RESOURCE_RELEASE_CLOSEOUT_STATES
    ):
        return False
    _, _, live_owner_leases = _terminal_lane_resource_observation(record)
    return not live_owner_leases


def _published_pr_controller_record(record: dict[str, Any]) -> bool:
    """Issue-bound controller lanes have the same native publication proof.

    Same-checkout handoff separately validates the exact predecessor source.
    """
    if _direct_controller_record(record):
        return True
    inputs = record.get("inputs") or {}
    source = inputs.get("source") or {}
    lifecycle = (record.get("worktree_receipt") or {}).get("lifecycle") or {}
    return (
        inputs.get("scoped_writer") is None
        and source.get("kind") == "github_issue"
        and record.get("lifecycle_source") == source
        and lifecycle.get("source") == source
    )


def controller_publication_lane(checkout: Path) -> str | None:
    """Resolve the current native direct-controller owner, not a caller hint."""
    checkout = checkout.resolve(strict=True)
    if not os.path.lexists(checkout / ".git"):
        return None
    common = checkouts._git_common_dir(checkout)
    binding = checkouts._strict_lifecycle_binding(checkouts._checkout_key(common, checkout))
    if binding is None:
        return None
    owner = binding.get("owner_id")
    if not isinstance(owner, str) or not owner.startswith("lane:"):
        return None
    lane_id = owner.removeprefix("lane:")
    if re.fullmatch(r"[0-9a-f]{32}", lane_id) is None:
        raise RuntimeError("source publication checkout owner is invalid")
    record = _read_state(_state_root() / f"{lane_id}.json")
    if record is None or record.get("lane_id") != lane_id:
        raise RuntimeError("source publication checkout owner receipt missing")
    # Scoped-writer Candidate adoption has its existing distinct, deferred
    # controller publication contract. Never reclassify it as a direct lane.
    return lane_id if _published_pr_controller_record(record) else None


def _pending_source_publication(record: dict[str, Any]) -> dict[str, Any] | None:
    value = record.get("source_publication")
    if value is None:
        return None
    if (
        not isinstance(value, dict)
        or value.get("kind") != "grabowski.work_lane_source_publication"
        or value.get("schema_version") != 1
        or value.get("lane_id") != record.get("lane_id")
        or value.get("inputs_sha256") != record.get("inputs_sha256")
        or value.get("state") not in {"pending", "verified", "verified_by_closeout", "original_ref_observed"}
    ):
        raise RuntimeError("source publication journal binding is invalid")
    return value if value["state"] == "pending" else None


def _source_publication_remote_head(repo: Path, branch: str, remote: str) -> str | None:
    # The readback is a remote operation, just like the native push.
    # Reuse its trusted Git and hardened SSH transport, including recovery.
    from grabowski_grips import _default_command_runner

    ref = f"refs/heads/{branch}"
    result = _default_command_runner(repo, ["ls-remote", "--refs", remote, ref])
    fields = str(result.get("stdout") or "").split()
    if (result.get("returncode") != 0 or result.get("timed_out") is True
            or result.get("stdout_truncated") is True):
        raise RuntimeError("source publication remote readback unavailable")
    if not fields:
        return None
    if len(fields) != 2 or fields[1] != ref or SHA40_RE.fullmatch(fields[0]) is None:
        raise RuntimeError("source publication remote readback ambiguous")
    return fields[0]


def _source_publication_checkout(
    record: dict[str, Any], checkout: Path, branch: str, head: str,
) -> dict[str, Any]:
    inputs = record["inputs"]
    if (
        record.get("state") != "ready"
        or record.get("inputs_sha256") != _sha(inputs)
        or inputs.get("target_path") != str(checkout)
        or inputs.get("branch") != branch
        or _terminal_closeout_assessment(record) is not None
        or _terminal_closeout_pending_assessment(record) is not None
        or not _published_pr_controller_record(record)
        or controller_publication_lane(checkout) != record["lane_id"]
    ):
        raise RuntimeError("source publication requires the current nonterminal controller lane")
    top, common, observed = checkouts._worktree_for_path(Path(inputs["repo"]), checkout)
    checkouts._require_expected(observed, head, branch)
    checkouts._require_clean_linked(observed)
    checkouts._require_no_blockers(checkouts._linked_checkout_coordination(
        checkout, top, common, branch=branch, include_processes=True,
        include_tasks=True, include_resources=True,
        ignored_lease_owner_ids=[inputs["lease_owner_id"]],
    ))
    physical = _terminal_checkout_physical_identity(record)
    if physical is None:
        raise RuntimeError("source publication lacks managed physical checkout identity")
    return physical


def _source_publication_leases(record: dict[str, Any], *, minimum_remaining: int) -> list[dict[str, Any]]:
    inputs = record["inputs"]
    owner = inputs["lease_owner_id"]
    original = (record.get("lease_receipt") or {}).get("leases") or []
    keys = inputs["resource_keys"]
    if sorted(row["resource_key"] for row in original) != keys:
        raise RuntimeError("source publication original lease scope is incomplete")
    current = resources.inspect_resources(keys)
    now = int(time.time())
    snapshots = []
    for row in sorted(original, key=lambda item: item["resource_key"]):
        observed = current.get(row["resource_key"])
        if (
            observed is None or observed.get("owner_id") != owner
            or not _same_handoff_lease_generation(
                _lease_snapshot(row, owner_id=owner), _lease_snapshot(observed, owner_id=owner),
            )
            or observed["expires_at_unix"] <= now + minimum_remaining
        ):
            raise RuntimeError("source publication lease generation is absent, expired or changed")
        snapshots.append(_lease_snapshot(observed, owner_id=owner))
    return snapshots


def serialize_controller_branch_publication(
    checkout: Path, branch: str, head: str, remote: str,
    publish: Callable[..., dict[str, Any]],
) -> dict[str, Any]:
    """Serialize direct source publication against the existing native lane closeout.

    The existing lane receipt is the write-ahead record. A lost response
    preserves the exact attempted ref and owner. No separate authority or
    publication queue is created. Native Candidate publication is unchanged.
    """
    checkout = checkout.resolve(strict=True)
    lane_id = controller_publication_lane(checkout)
    if lane_id is None:
        return publish()
    if remote != "origin":
        raise RuntimeError("managed controller publication requires its native origin")
    with _lane_lock(lane_id) as receipt_path:
        record = _read_state(receipt_path)
        if record is None:
            raise RuntimeError("source publication lane receipt missing")
        physical = _source_publication_checkout(record, checkout, branch, head)
        # Native Git publication commands are bounded to 30s each. Retain
        # enough of the original lease generation for the bounded effect.
        minimum_remaining = 240
        leases = _source_publication_leases(record, minimum_remaining=0)
        now = int(time.time())
        if any(row["expires_at_unix"] <= now + minimum_remaining for row in leases):
            # Short but live lanes are legitimate. Renew only their existing
            # owner-bound generation before journaling or dispatching a push.
            by_key = {row["resource_key"]: row for row in leases}
            inputs = record["inputs"]
            for group in _resource_acquisition_plan(inputs["resource_keys"]):
                keys = [key for key in group["resource_keys"]
                        if by_key[key]["expires_at_unix"] <= now + minimum_remaining]
                if not keys:
                    continue
                if group["contract_group"] == "bureau":
                    keys = group["resource_keys"]
                resources.renew_resources(
                    inputs["lease_owner_id"], keys,
                    ttl_seconds=max(inputs["ttl_seconds"], minimum_remaining + 60),
                    expected_leases=[by_key[key] for key in keys],
                )
            leases = _source_publication_leases(record, minimum_remaining=minimum_remaining)
        previous = _pending_source_publication(record)
        remote_head = _source_publication_remote_head(checkout, branch, remote)
        identity = {
            "branch": branch, "head": head, "remote": remote,
            "physical_identity_sha256": physical["physical_identity_sha256"],
        }
        skip_push = remote_head == head
        if previous is not None:
            if any(previous.get(k) != v for k, v in identity.items()):
                raise RuntimeError("pending source publication requires its exact original target")
            if remote_head == head:
                skip_push = True
            elif remote_head != previous.get("before_remote_head"):
                raise RuntimeError("pending source publication remote outcome drifted")
            # A matching original ref plus a quiet, exact checkout permits
            # another journaled non-forced push, not a guessed absent effect.
        intent = {
            "schema_version": 1, "kind": "grabowski.work_lane_source_publication",
            "state": "pending", "lane_id": lane_id,
            "inputs_sha256": record["inputs_sha256"], **identity,
            "before_remote_head": previous["before_remote_head"] if previous else remote_head,
            "previous_receipt_sha256": record["receipt_sha256"],
            "lease_snapshot_sha256": _sha(leases),
            "attempt_count": (previous["attempt_count"] + (not skip_push)) if previous else 1,
            "started_at_unix": int(time.time()),
        }
        record = _write_state(receipt_path, {**record, "source_publication": intent})
        result = publish(managed=True, skip_push=skip_push)
        # No exception can clear the durable pending intent before exact
        # publication, local identity and owner readback.
        if (result.get("head") != head or result.get("remote_head") != head
                or result.get("branch") != branch or result.get("remote") != remote):
            raise RuntimeError("source publication result differs from the durable intent")
        after = _source_publication_checkout(record, checkout, branch, head)
        if (after["physical_identity_sha256"] != physical["physical_identity_sha256"]
                or _source_publication_leases(record, minimum_remaining=0) != leases):
            raise RuntimeError("source publication checkout or lease readback drifted")
        _write_state(receipt_path, {
            **record, "source_publication": {
                **intent, "state": "verified", "observed_remote_head": head,
                "readback_at_unix": int(time.time()),
            },
        })
        return result


def _scoped_pr_job(record: dict[str, Any]) -> dict[str, Any] | None:
    """Bind the historical job without turning its writer into a controller."""
    inputs = record.get("inputs") or {}
    writer = inputs.get("scoped_writer")
    command = inputs.get("scoped_writer_command")
    job = record.get("writer_job")
    source = {"kind": "work_lane", "id": record.get("lane_id")}
    lifecycle = (record.get("worktree_receipt") or {}).get("lifecycle") or {}
    if (
        not isinstance(writer, dict) or writer.get("role") != "scoped_writer"
        or (inputs.get("source") or {}).get("kind") not in DIRECT_SOURCE_KINDS
        or record.get("lifecycle_source") != source or lifecycle.get("source") != source
        or not isinstance(command, dict) or not isinstance(job, dict)
        or job.get("cwd") != inputs["target_path"]
        or job.get("argv_sha256") != command.get("argv_sha256")
        or job.get("runtime_seconds") != command.get("runtime_seconds")
        or job != _writer_job_receipt(job)
        or record.get("writer_start") != {
            "state": "started", "job_receipt_sha256": job["receipt_sha256"],
        }
    ):
        return None
    return job


def _require_published_writer_quiescence(record: dict[str, Any]) -> None:
    if (record["inputs"].get("scoped_writer") is None
            and record.get("writer_job") is None and record.get("writer_start") is None):
        return
    job = _scoped_pr_job(record)
    if job is None:
        raise RuntimeError("published PR lacks a bound scoped writer job")
    status = _read_scoped_writer_status(job["unit"])
    metadata = status.get("metadata")
    if not isinstance(metadata, dict) or any(
        metadata.get(key) != job[key]
        for key in ("unit", "job_id", "owner", "cwd", "argv_sha256", "runtime_seconds")
    ):
        raise RuntimeError("published PR scoped writer job identity drifted")
    live = _scoped_writer_liveness(job, lambda _: status)
    if not live["terminal"] or live["final_status"] != "succeeded":
        raise RuntimeError("published PR scoped writer success is unproven")


def _published_pr_closeout_controller(record: dict[str, Any]) -> bool:
    """A separate successor may close only its own newly managed checkout.

    This does not confer source publication or same-checkout handoff rights.
    The predecessor ID is provenance, never an owner or a lease grant.
    """
    if _published_pr_controller_record(record) or _scoped_pr_job(record) is not None:
        return True
    inputs = record.get("inputs") or {}
    source = inputs.get("source") or {}
    lifecycle = (record.get("worktree_receipt") or {}).get("lifecycle") or {}
    lane_id = record.get("lane_id")
    prior = source.get("id")
    return (
        inputs.get("scoped_writer") is None
        and record.get("checkout_handoff") is None
        and source.get("kind") == "work_lane"
        and isinstance(prior, str) and re.fullmatch(r"[a-f0-9]{32}", prior) is not None
        and prior != lane_id
        and inputs.get("lane_id") == lane_id
        and record.get("lifecycle_source") == lifecycle.get("source") == source
        and lifecycle.get("owner_id") == inputs.get("lease_owner_id") == f"lane:{lane_id}"
        and (lifecycle.get("identity") or {}).get("action") == "new"
        and lifecycle.get("checkout_path") == inputs.get("target_path")
        and lifecycle.get("expected_branch") == inputs.get("branch")
        and lifecycle.get("expected_head") == inputs.get("base_head")
    )


def _published_pr_receipt_binding(
    record: dict[str, Any],
    assessment: dict[str, Any],
    *,
    pr_number: int,
    pr_origin: str,
) -> dict[str, Any]:
    """Recover the exact native publication preimage from a terminal receipt.

    This binds a PR identity to the historical observation; it does not prove
    that the PR or checkout is still current. The two lease observations are
    the only permitted difference between native terminalization and replay.
    """
    inputs = record.get("inputs")
    if (
        not isinstance(inputs, dict)
        or record.get("inputs_sha256") != _sha(inputs)
        or inputs.get("lane_id") != record.get("lane_id")
        or inputs.get("lease_owner_id") != f"lane:{record.get('lane_id')}"
        or not _published_pr_closeout_controller(record)
        or type(pr_number) is not int
        or pr_number <= 0
        or pr_origin not in lane_closeout.PR_ORIGINS
    ):
        raise RuntimeError("published PR receipt input binding is invalid")
    validated = lane_closeout.validate_terminal_assessment(assessment)
    head = validated.get("terminal_head_sha")
    expected_state = "pr_updated" if pr_origin == "updated" else "pr_opened"
    if (
        not isinstance(head, str)
        or SHA40_RE.fullmatch(head) is None
        or validated.get("lane_id") != record.get("lane_id")
        or validated.get("closeout_state") != expected_state
        or validated.get("lease_release_ready") is not True
    ):
        raise RuntimeError("published PR receipt terminal binding is invalid")
    published_head = validated.get("published_head_sha", head)
    descendant = published_head != head
    for lease_active in (True, False):
        observation = lane_closeout.LaneCloseoutObservation(
            lane_id=record["lane_id"], repository=inputs["repo"],
            workspace=inputs["target_path"], branch=inputs["branch"],
            base_revision=inputs["base_head"], writer_state="completed",
            task_active=False, process_active=False, lease_active=lease_active,
            git_dirty=False, head_sha=head, remote_head_sha=published_head,
            ahead_commits=0, behind_commits=None if descendant else 0, pr_number=pr_number,
            pr_state="open", pr_head_sha=published_head, pr_origin=pr_origin,
        )
        observed = lane_closeout.assess(
            observation, observed_at_unix=validated["observed_at_unix"],
            verified_descendant_publication=descendant,
        )
        if _terminal_assessment_replay_equivalent(validated, observed):
            return {
                "schema_version": 1,
                "kind": "grabowski.work_lane_published_pr",
                "lane_id": record["lane_id"],
                "repository": inputs["repo"],
                "checkout_path": inputs["target_path"],
                "branch": inputs["branch"],
                "head_sha": head,
                **({"published_head_sha": published_head} if descendant else {}),
                "pr_number": pr_number,
                "pr_origin": pr_origin,
                "observation_sha256": validated["observation_sha256"],
            }
    raise RuntimeError("published PR receipt does not reproduce terminal observation")


def _validate_published_pr_receipt_binding(
    record: dict[str, Any], wrapper: dict[str, Any], assessment: dict[str, Any]
) -> None:
    publication = wrapper.get("published_pr")
    if publication is None:
        if "published_head_sha" in assessment:
            raise RuntimeError("descendant closeout requires a native publication binding")
        return
    if not isinstance(publication, dict) or publication != _published_pr_receipt_binding(
        record, assessment, pr_number=publication.get("pr_number"),
        pr_origin=publication.get("pr_origin"),
    ):
        raise RuntimeError("published PR receipt binding drifted")


def _terminal_closeout_assessment(record: dict[str, Any]) -> dict[str, Any] | None:
    terminal = record.get("terminal_closeout")
    if terminal is None:
        return None
    if not isinstance(terminal, dict) or terminal.get("schema_version") != 1 or terminal.get("kind") != "grabowski.work_lane_terminal_closeout":
        raise RuntimeError("work-lane terminal closeout wrapper is invalid")
    assessment = terminal.get("assessment")
    if not isinstance(assessment, dict):
        raise RuntimeError("work-lane terminal closeout assessment is missing")
    checkout_physical_identity = terminal.get("checkout_physical_identity")
    if checkout_physical_identity is not None and not isinstance(
        checkout_physical_identity, dict
    ):
        raise RuntimeError("work-lane terminal closeout physical identity is invalid")
    validated = lane_closeout.validate_terminal_assessment(assessment)
    if (validated.get("lane_id") != record.get("lane_id")
        or terminal.get("closeout_state") != validated.get("closeout_state")
        or terminal.get("assessment_sha256") != validated.get("assessment_sha256")):
        raise RuntimeError("work-lane terminal closeout binding is invalid")
    _validate_published_pr_receipt_binding(record, terminal, validated)
    return validated


def _verify_lane_physical_continuity(
    record: dict[str, Any], original: dict[str, Any],
) -> dict[str, Any]:
    """Recover a missing successor witness from its exact native handoff.

    The verifier's historical return value is deliberately an exact-device
    identity. Older same-checkout handoffs persisted that value, without the
    predecessor's stable witness. Do not rewrite either receipt, synthesize a
    witness, or relax the generic historical-remap verifier.
    """
    try:
        return physical_checkout.verify_physical_checkout_identity(
            original, allow_historical_device_remap=True
        )
    except physical_checkout.HistoricalDeviceRemapUnproven:
        inputs = record.get("inputs") or {}
        handoff = record.get("checkout_handoff")
        lifecycle = (record.get("worktree_receipt") or {}).get("lifecycle") or {}
        owner = inputs.get("lease_owner_id")
        if (
            record.get("state") != "ready"
            or record.get("inputs_sha256") != _sha(inputs)
            or inputs.get("lane_id") != record.get("lane_id")
            or owner != f"lane:{record.get('lane_id')}"
            or (inputs.get("source") or {}).get("kind") != "work_lane"
            or not isinstance(handoff, dict)
            or not _direct_controller_record(record)
            or handoff.get("physical_checkout") != original
            or lifecycle.get("physical_checkout") != original
            or lifecycle.get("checkout_key") != handoff.get("checkout_key")
            or lifecycle.get("checkout_path") != inputs.get("target_path")
            or lifecycle.get("owner_id") != owner
            or lifecycle.get("source") != record.get("lifecycle_source")
            or lifecycle.get("expected_branch") != inputs.get("branch")
            or lifecycle.get("expected_head") != inputs.get("base_head")
        ):
            raise
        predecessor_id = handoff.get("predecessor_lane_id")
        if not isinstance(predecessor_id, str) or re.fullmatch(r"[0-9a-f]{32}", predecessor_id) is None:
            raise
        prior = _read_state(_state_root() / f"{predecessor_id}.json")
        if (
            prior is None
            or prior.get("lane_id") != predecessor_id
            or prior.get("receipt_sha256") != handoff.get("predecessor_receipt_sha256")
        ):
            raise
        bound = prior.get("inputs") or {}
        old_lifecycle = (prior.get("worktree_receipt") or {}).get("lifecycle") or {}
        assessment = _terminal_closeout_assessment(prior)
        terminal = prior.get("terminal_closeout") or {}
        publication = terminal.get("published_pr") or {}
        handoff_publication = handoff.get("publication") or {}
        historical = terminal.get("checkout_physical_identity")
        retained = handoff.get("retained_identity") or {}
        if (
            prior.get("state") != "ready"
            or not isinstance(assessment, dict)
            or assessment.get("closeout_state") not in {"pr_opened", "pr_updated"}
            or assessment.get("lease_release_ready") is not True
            or prior.get("inputs_sha256") != _sha(bound)
            or bound.get("repo") != inputs.get("repo")
            or bound.get("target_path") != inputs.get("target_path")
            or bound.get("branch") != inputs.get("branch")
            or _same_checkout_predecessor_source(prior) is None
            or old_lifecycle.get("checkout_key") != lifecycle.get("checkout_key")
            or old_lifecycle.get("checkout_path") != lifecycle.get("checkout_path")
            or old_lifecycle.get("owner_id") != bound.get("lease_owner_id")
            or retained.get("owner_id") != bound.get("lease_owner_id")
            or retained.get("expected_branch") != inputs.get("branch")
            or retained.get("expected_head") != assessment.get("terminal_head_sha")
            or not publication
            or publication.get("pr_number") != handoff_publication.get("pr_number")
            or handoff_publication.get("state") != "OPEN"
            or handoff_publication.get("head_ref_name") != inputs.get("branch")
            or handoff_publication.get("head_sha") != inputs.get("base_head")
            or not isinstance(historical, dict)
            or not isinstance(historical.get("historical_witness"), dict)
        ):
            raise
        # The exact handoff must describe the same original physical objects
        # as the terminal witness; only the coherent device mapping may vary.
        nodes = ("root", "git_dir", "common_dir")
        if not all(
            original[node]["path"] == historical[node]["path"]
            and original[node]["inode"] == historical[node]["inode"]
            for node in nodes
        ) or not all(
            (original[left]["device"] == original[right]["device"])
            == (historical[left]["device"] == historical[right]["device"])
            for left in nodes for right in nodes
        ):
            raise
        verified = physical_checkout.verify_physical_checkout_identity(
            historical, allow_historical_device_remap=True
        )
        fresh = physical_checkout.capture_physical_checkout_identity(
            lifecycle["checkout_path"], include_stable_witness=True
        )
        if (
            fresh["physical_identity_sha256"] != verified["physical_identity_sha256"]
            or fresh.get("historical_witness") != historical["historical_witness"]
        ):
            raise RuntimeError("same-checkout historical witness changed during readback")
        return fresh


def _terminal_checkout_physical_identity(
    record: dict[str, Any],
    *,
    expected: dict[str, Any] | None = None,
    historical_pending: bool = False,
) -> dict[str, Any] | None:
    """Capture or verify the exact managed checkout bound to terminal evidence.

    Work Lanes without a managed checkout lifecycle remain valid for generic
    terminalization. Managed checkout lanes must preserve the physical root,
    git-dir and common-dir identity across terminal retries. Only a durable
    pending intent may reanchor a witnessed historical device renumbering.
    In-call comparisons still require the exact freshly observed identity.
    """
    worktree_receipt = record.get("worktree_receipt")
    lifecycle = (
        worktree_receipt.get("lifecycle")
        if isinstance(worktree_receipt, dict)
        else None
    )
    if not isinstance(lifecycle, dict):
        if expected is not None:
            raise RuntimeError(
                "terminal physical checkout identity exists without managed lifecycle"
            )
        return None
    checkout_path = lifecycle.get("checkout_path")
    inputs = record.get("inputs")
    if (
        not isinstance(checkout_path, str)
        or not checkout_path
        or not isinstance(inputs, dict)
        or inputs.get("target_path") != checkout_path
    ):
        raise RuntimeError("terminal managed checkout path binding is invalid")
    try:
        if expected is None:
            observed = physical_checkout.capture_physical_checkout_identity(
                checkout_path, include_stable_witness=True
            )
            # Do not turn an unverified replacement into a new durable witness.
            original = lifecycle.get("physical_checkout")
            if isinstance(original, dict):
                verified = _verify_lane_physical_continuity(record, original)
                if (
                    verified["physical_identity_sha256"] != observed["physical_identity_sha256"]
                    or ("historical_witness" in verified
                        and verified["historical_witness"] != observed.get("historical_witness"))
                ):
                    raise RuntimeError("terminal checkout changed during physical readback")
        elif historical_pending:
            verified = physical_checkout.verify_physical_checkout_identity(
                expected, allow_historical_device_remap=True
            )
            if verified["physical_identity_sha256"] == expected["physical_identity_sha256"]:
                observed = expected
            else:
                # The historical verifier establishes unchanged objects and
                # coherent device remapping. Bind the current exact identity
                # and the same stable witness, not a new unverified object.
                observed = physical_checkout.capture_physical_checkout_identity(
                    checkout_path, include_stable_witness=True
                )
                if (
                    observed["physical_identity_sha256"] != verified["physical_identity_sha256"]
                    or observed.get("historical_witness") != expected.get("historical_witness")
                ):
                    raise RuntimeError("terminal checkout changed during historical readback")
        else:
            observed = physical_checkout.verify_physical_checkout_identity(expected)
    except Exception as exc:
        raise RuntimeError(
            f"terminal managed checkout physical identity is invalid: {type(exc).__name__}: {exc}"
        ) from exc
    root = observed.get("root")
    if not isinstance(root, dict) or root.get("path") != checkout_path:
        raise RuntimeError("terminal managed checkout physical root drifted")
    # Keep the original receipt on exact comparisons; persist a freshly
    # witnessed identity only after an authorized historical continuation.
    return expected if expected is not None and not historical_pending else observed


def _terminal_closeout_pending_assessment(
    record: dict[str, Any],
) -> dict[str, Any] | None:
    pending = record.get("terminal_closeout_pending")
    if pending is None:
        return None
    if (
        not isinstance(pending, dict)
        or pending.get("schema_version") != 1
        or pending.get("kind") != TERMINAL_PENDING_KIND
    ):
        raise RuntimeError("work-lane terminal closeout pending wrapper is invalid")
    assessment = pending.get("assessment")
    if not isinstance(assessment, dict):
        raise RuntimeError("work-lane terminal closeout pending assessment is missing")
    validated = lane_closeout.validate_terminal_assessment(assessment)
    expected_receipt_sha256 = pending.get("expected_receipt_sha256")
    if (
        validated.get("lane_id") != record.get("lane_id")
        or pending.get("closeout_state") != validated.get("closeout_state")
        or pending.get("assessment_sha256") != validated.get("assessment_sha256")
        or not isinstance(expected_receipt_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", expected_receipt_sha256) is None
    ):
        raise RuntimeError("work-lane terminal closeout pending binding is invalid")
    _validate_published_pr_receipt_binding(record, pending, validated)
    return validated


def _text(value: Any, label: str, *, pattern: re.Pattern[str] | None = None) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip() or "\x00" in value:
        raise ValueError(f"{label} must be trimmed non-empty text")
    if pattern is not None and pattern.fullmatch(value) is None:
        raise ValueError(f"{label} has an invalid format")
    return value


def _terminal_closeout_audit_event(
    record: dict[str, Any], assessment: dict[str, Any]
) -> dict[str, Any]:
    terminal = record.get("terminal_closeout")
    if not isinstance(terminal, dict):
        raise RuntimeError("work-lane terminal closeout wrapper is missing")
    expected_preimage = terminal.get("expected_receipt_sha256")
    receipt_sha256 = record.get("receipt_sha256")
    resource_closeout = record.get("resource_lease_closeout")
    if (
        isinstance(resource_closeout, dict)
        and resource_closeout.get("kind") == TERMINAL_RESOURCE_CLOSEOUT_KIND
    ):
        receipt_sha256 = resource_closeout.get("terminal_receipt_sha256")
    if (
        not isinstance(expected_preimage, str)
        or re.fullmatch(r"[0-9a-f]{64}", expected_preimage) is None
        or not isinstance(receipt_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", receipt_sha256) is None
    ):
        raise RuntimeError("work-lane terminal closeout audit binding is invalid")
    material = {
        "operation": "work-lane-terminal-closeout",
        "lane_id": record["lane_id"],
        "state": "persisted",
        "closeout_state": assessment["closeout_state"],
        "assessment_sha256": assessment["assessment_sha256"],
        "receipt_sha256": receipt_sha256,
        "expected_receipt_sha256": expected_preimage,
    }
    return {**material, "terminal_transition_sha256": _sha(material)}


def _terminal_closeout_audit_lookup(
    events: list[dict[str, Any]],
) -> Callable[[dict[str, Any]], str | None]:
    """Resolve only exact requested events from one verified immutable view.

    Memory is bounded by the requested events and one audit segment, not
    the historical chain. A changed request cannot reuse this observation.
    """
    import grabowski_audit_query as audit_query

    expected = {_sha(event): dict(event) for event in events}
    by_transition: dict[str, list[str]] = {}
    for key, event in expected.items():
        transition = event.get("terminal_transition_sha256")
        if not isinstance(transition, str) or re.fullmatch(r"[0-9a-f]{64}", transition) is None:
            raise ValueError("terminal closeout audit transition digest is invalid")
        by_transition.setdefault(transition, []).append(key)
    found: dict[str, str] = {}
    errors: dict[str, str] = {}
    if expected:
        snapshot = audit_query.capture_verified_audit_snapshot()
        for segment in snapshot.segments:
            data = audit_query._load_snapshot_segment(segment)
            lines = data.splitlines()
            if len(lines) != segment.records:
                raise RuntimeError("verified audit segment record count changed")
            for line in lines:
                # The snapshot has already verified the chain and the loader
                # checked the segment bytes. Only skip projection for objects
                # that cannot contain the transition key. JSON permits escaped
                # ASCII in keys, so retain every possible Unicode escape.
                if (
                    b'"terminal_transition_sha256"' not in line
                    and b"\\u" not in line
                    and line.lstrip().startswith(b"{")
                ):
                    continue
                record = json.loads(line.decode("utf-8"))
                if not isinstance(record, dict):
                    raise RuntimeError("verified audit chain yielded a non-object record")
                transition = record.get("terminal_transition_sha256")
                if not isinstance(transition, str):
                    continue
                for key in by_transition.get(transition, ()):
                    if not all(record.get(k) == v for k, v in expected[key].items()):
                        continue
                    if key in found or key in errors:
                        errors[key] = "terminal closeout audit contains duplicate transition records"
                        continue
                    digest = record.get("record_sha256")
                    if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
                        errors[key] = "terminal closeout audit record digest is invalid"
                    else:
                        found[key] = digest
            del lines, data

    def lookup(event: dict[str, Any]) -> str | None:
        key = _sha(event)
        if expected.get(key) != event:
            raise RuntimeError("terminal closeout audit event changed after batch selection")
        if key in errors:
            raise RuntimeError(errors[key])
        return found.get(key)

    return lookup


def _find_terminal_closeout_audit(event: dict[str, Any]) -> str | None:
    return _terminal_closeout_audit_lookup([event])(event)


def _ensure_terminal_closeout_audit(
    record: dict[str, Any],
    assessment: dict[str, Any],
    *,
    audit_fn: Callable[[dict[str, Any]], str | None] | None,
    audit_lookup_fn: Callable[[dict[str, Any]], str | None] | None,
) -> str | None:
    if audit_fn is None:
        if audit_lookup_fn is not None:
            raise ValueError("audit_lookup_fn requires audit_fn")
        return None
    if audit_lookup_fn is None:
        raise ValueError("audit_fn requires audit_lookup_fn for retry-safe closeout")
    event = _terminal_closeout_audit_event(record, assessment)
    existing = audit_lookup_fn(event)
    if existing is not None:
        if not isinstance(existing, str) or re.fullmatch(r"[0-9a-f]{64}", existing) is None:
            raise RuntimeError("terminal closeout audit lookup returned an invalid digest")
        return existing
    appended = audit_fn(event)
    if not isinstance(appended, str) or re.fullmatch(r"[0-9a-f]{64}", appended) is None:
        raise RuntimeError("terminal closeout audit append returned an invalid digest")
    readback = audit_lookup_fn(event)
    if readback != appended:
        raise RuntimeError("terminal closeout audit append readback mismatch")
    return appended


def reconcile_terminal_closeout_audit(
    lane_id: str,
    *,
    expected_receipt_sha256: str,
    audit_fn: Callable[[dict[str, Any]], str | None],
    audit_lookup_fn: Callable[[dict[str, Any]], str | None],
) -> dict[str, Any]:
    """Repair only a missing audit record for an already-persisted terminal lane.

    This path does not reassess Git, leases, processes, or terminal semantics. It
    reuses the exact stored terminal assessment and its original CAS preimage,
    then idempotently ensures the corresponding audit transition exists.
    """
    _text(lane_id, "lane_id", pattern=re.compile(r"[0-9a-f]{32}\Z"))
    _text(
        expected_receipt_sha256,
        "expected_receipt_sha256",
        pattern=re.compile(r"[0-9a-f]{64}\Z"),
    )
    with _lane_lock(lane_id) as receipt_path:
        record = _read_state(receipt_path)
        if record is None or record.get("lane_id") != lane_id:
            raise RuntimeError("work-lane receipt is missing or bound to another lane")
        assessment = _terminal_closeout_assessment(record)
        if assessment is None:
            raise RuntimeError("work-lane source has no terminal closeout evidence")
        terminal = record.get("terminal_closeout")
        if (
            not isinstance(terminal, dict)
            or terminal.get("expected_receipt_sha256") != expected_receipt_sha256
        ):
            raise RuntimeError(
                "work-lane terminal audit reconciliation CAS preimage changed"
            )
        event = _terminal_closeout_audit_event(record, assessment)
        audit_record_sha256 = _ensure_terminal_closeout_audit(
            record,
            assessment,
            audit_fn=audit_fn,
            audit_lookup_fn=audit_lookup_fn,
        )
        if audit_record_sha256 is None:
            raise RuntimeError("work-lane terminal audit reconciliation produced no audit digest")
        return {
            "schema_version": 1,
            "kind": "grabowski.work_lane_terminal_audit_reconciliation",
            "lane_id": lane_id,
            "closeout_state": assessment["closeout_state"],
            "assessment_sha256": assessment["assessment_sha256"],
            "expected_receipt_sha256": expected_receipt_sha256,
            "lane_receipt_sha256": record.get("receipt_sha256"),
            "terminal_transition_sha256": event["terminal_transition_sha256"],
            "terminal_closeout_audit_record_sha256": audit_record_sha256,
            "does_not_establish": [
                "fresh_terminal_assessment",
                "fresh_git_state",
                "fresh_process_state",
                "fresh_lease_state",
                "checkout_cleanup_authority",
            ],
        }


def _converge_terminal_checkout_lifecycle(
    record: dict[str, Any],
    *,
    assessment: dict[str, Any],
) -> dict[str, Any] | None:
    """Move one exact terminal Work Lane checkout out of active capacity.

    The durable lane closeout stays the terminal truth.  This follow-on
    transition only changes checkout lifecycle accounting: retention and the
    checkout remain intact, while the active creation slot is released.
    """
    if not isinstance(assessment, dict):
        raise RuntimeError("terminal Work Lane assessment is invalid")
    if assessment.get("phase") != "terminal":
        raise RuntimeError("checkout lifecycle convergence requires terminal assessment")
    if assessment.get("lease_release_ready") is not True:
        return None
    terminal_head_sha = assessment.get("terminal_head_sha")
    if terminal_head_sha is None:
        return None
    head = checkouts._validate_git_object_id(terminal_head_sha, "terminal_head_sha")
    worktree_receipt = record.get("worktree_receipt")
    if not isinstance(worktree_receipt, dict):
        return None
    lifecycle = worktree_receipt.get("lifecycle")
    if not isinstance(lifecycle, dict):
        return None
    inputs = record.get("inputs")
    if not isinstance(inputs, dict):
        raise RuntimeError("terminal Work Lane inputs are missing")
    checkout_key = lifecycle.get("checkout_key")
    checkout_path = lifecycle.get("checkout_path")
    owner_id = lifecycle.get("owner_id")
    recorded_branch = lifecycle.get("expected_branch")
    recorded_source = lifecycle.get("source")
    if not all(
        isinstance(value, str) and value
        for value in (checkout_key, checkout_path, owner_id, recorded_branch)
    ):
        raise RuntimeError("terminal Work Lane checkout lifecycle identity is incomplete")
    if (
        inputs.get("target_path") != checkout_path
        or inputs.get("branch") != recorded_branch
        or inputs.get("lease_owner_id") != owner_id
    ):
        raise RuntimeError("terminal Work Lane checkout lifecycle identity drifted")

    # The durable worktree receipt preserves the checkout identity at lane
    # creation time. A later, CAS-validated lifecycle identity rebind may
    # legitimately move the same checkout to a successor branch before the
    # lane becomes terminal. Prefer that canonical binding when present, while
    # keeping the original receipt as the immutable lane-identity anchor.
    expected_branch = recorded_branch
    current_lifecycle = checkouts._lifecycle_bindings([checkout_key]).get(checkout_key)
    if current_lifecycle is not None:
        if (
            current_lifecycle.get("checkout_key") != checkout_key
            or current_lifecycle.get("checkout_path") != checkout_path
            or current_lifecycle.get("owner_id") != owner_id
            or current_lifecycle.get("source") != recorded_source
        ):
            raise RuntimeError(
                "terminal Work Lane canonical checkout lifecycle identity drifted"
            )
        rebound_branch = current_lifecycle.get("expected_branch")
        if not isinstance(rebound_branch, str) or not rebound_branch:
            raise RuntimeError(
                "terminal Work Lane canonical checkout branch is invalid"
            )
        expected_branch = rebound_branch

    repo_value = inputs.get("repo")
    if not isinstance(repo_value, str) or not repo_value:
        raise RuntimeError("terminal Work Lane repository identity is missing")
    top_level, common_dir, worktree = checkouts._worktree_for_path(
        Path(repo_value), Path(checkout_path)
    )
    if worktree.get("checkout_key") != checkout_key:
        raise RuntimeError("terminal Work Lane checkout key drifted")
    checkouts._require_clean_linked(worktree)
    checkouts._require_expected(worktree, head, expected_branch)

    if (
        current_lifecycle is not None
        and current_lifecycle.get("phase") == "archived"
    ):
        if current_lifecycle.get("expected_head") != head:
            raise RuntimeError(
                "terminal Work Lane archived lifecycle head drifted"
            )
        retention = checkouts._retention_records([checkout_key]).get(checkout_key)
        if (
            not isinstance(retention, dict)
            or retention.get("checkout_key") != checkout_key
            or retention.get("repo_common_dir") != str(common_dir)
            or retention.get("repo_path") != str(top_level)
            or retention.get("checkout_path") != checkout_path
            or retention.get("owner_id") != owner_id
            or retention.get("expected_head") != head
            or retention.get("expected_branch") != expected_branch
        ):
            raise RuntimeError(
                "terminal Work Lane archived lifecycle retention evidence drifted"
            )
        archive = checkouts._latest_archive_for_key(checkout_key)
        if (
            not isinstance(archive, dict)
            or not isinstance(archive.get("archive_id"), str)
            or archive.get("checkout_key") != checkout_key
            or archive.get("owner_id") != owner_id
            or archive.get("repo_path") != str(top_level)
            or archive.get("checkout_path") != checkout_path
            or archive.get("head") != head
            or archive.get("branch") != expected_branch
            or archive.get("cleaned_at_unix") is not None
            or archive.get("cleanup_plan_id") is not None
        ):
            raise RuntimeError(
                "terminal Work Lane archived lifecycle archive evidence drifted"
            )
        verified_refs = checkouts._verify_recovery_refs(
            top_level, archive.get("recovery_refs", [])
        )
        if not verified_refs or not all(
            item.get("present") is True for item in verified_refs
        ):
            raise RuntimeError(
                "terminal Work Lane archived lifecycle recovery refs are incomplete"
            )
        return {
            "state": "archived",
            "checkout_key": checkout_key,
            "owner_id": owner_id,
            "expected_head": head,
            "expected_branch": expected_branch,
            "archive_id": archive["archive_id"],
            "active_capacity_released": True,
            "retention_preserved": True,
            "archive_preserved": True,
        }

    binding = checkouts._mark_checkout_completed_retained(
        checkout_key=checkout_key,
        owner_id=owner_id,
        expected_head=head,
        expected_branch=expected_branch,
    )
    if binding.get("phase") != "completed_retained":
        raise RuntimeError("terminal checkout lifecycle transition did not converge")
    return {
        "state": "completed_retained",
        "checkout_key": checkout_key,
        "owner_id": owner_id,
        "expected_head": binding.get("expected_head"),
        "expected_branch": binding.get("expected_branch"),
        "active_capacity_released": True,
        "retention_preserved": True,
    }


def _terminal_lane_resource_observation(
    record: dict[str, Any],
) -> tuple[str, list[str], list[dict[str, Any]]]:
    inputs = record.get("inputs")
    if not isinstance(inputs, dict):
        raise TerminalLeaseConvergenceError("terminal Work Lane inputs are missing")
    lane_id = record.get("lane_id")
    owner_id = inputs.get("lease_owner_id")
    if (
        not isinstance(lane_id, str)
        or not isinstance(owner_id, str)
        or owner_id != f"lane:{lane_id}"
    ):
        raise TerminalLeaseConvergenceError(
            "terminal Work Lane lease owner identity is invalid"
        )
    raw_keys = inputs.get("resource_keys")
    if not isinstance(raw_keys, list) or any(
        not isinstance(key, str) for key in raw_keys
    ):
        raise TerminalLeaseConvergenceError(
            "terminal Work Lane resource key set is invalid"
        )
    registered_resource_keys = _normalize_lane_resource_keys(raw_keys)
    # Terminal cleanup observes the *current owner*, not just the 512-key
    # registration manifest. Keyset pages avoid silently truncating late leases.
    snapshots: list[dict[str, Any]] = []
    start_after_key: str | None = None
    while len(snapshots) < MAX_TERMINAL_OWNER_OBSERVED_LEASES:
        limit = min(
            MAX_OWNER_LEASE_LIST_PAGE,
            MAX_TERMINAL_OWNER_OBSERVED_LEASES - len(snapshots),
        )
        kwargs: dict[str, Any] = {
            "owner_id": owner_id, "include_expired": False, "limit": limit,
        }
        if start_after_key is not None:
            kwargs["start_after_key"] = start_after_key
        page = resources.list_resources(**kwargs)
        if not isinstance(page, list) or len(page) > limit:
            raise TerminalLeaseConvergenceError(
                "terminal Work Lane owner lease observation is invalid"
            )
        page_snapshots = sorted(
            (_lease_snapshot(lease, owner_id=owner_id) for lease in page),
            key=lambda item: item["resource_key"],
        )
        for snapshot in page_snapshots:
            key = snapshot["resource_key"]
            if start_after_key is not None and key <= start_after_key:
                raise TerminalLeaseConvergenceError(
                    "terminal Work Lane owner lease inventory is not strictly ordered"
                )
            snapshots.append(snapshot)
            start_after_key = key
        if len(page) < limit:
            break
    live_count = resources.count_resources(
        owner_id=owner_id, include_expired=False
    )
    if live_count != len(snapshots):
        raise TerminalLeaseConvergenceError(
            "terminal Work Lane owner lease inventory changed or exceeds bounded view"
        )
    return owner_id, registered_resource_keys, snapshots


def _converge_terminal_resource_leases(
    record: dict[str, Any],
    *,
    assessment: dict[str, Any],
    permit_deferred: bool = False,
) -> dict[str, Any] | None:
    """Release every unchanged live resource lease still owned by a terminal lane.

    The lane must first carry a durable terminal-closeout intent.  Current lease
    generations are observed from the resource store and released with exact
    snapshots, so a concurrent renew/reacquire fails closed instead of deleting
    newer authority.  Foreign owners are never touched.
    """
    if not isinstance(assessment, dict) or assessment.get("phase") != "terminal":
        raise TerminalLeaseConvergenceError(
            "resource lease convergence requires terminal assessment"
        )
    if assessment.get("lease_release_ready") is not True:
        return None
    if (
        assessment.get("closeout_state") in DEFERRED_RESOURCE_RELEASE_CLOSEOUT_STATES
        and not permit_deferred
    ):
        return None
    owner_id, registered_resource_keys, snapshots = (
        _terminal_lane_resource_observation(record)
    )
    released_keys: list[str] = []
    release_batch_count = 0
    remaining_snapshots = list(snapshots)
    while remaining_snapshots:
        expected_batch = remaining_snapshots[:MAX_RESOURCE_RELEASE_BATCH]
        owned_keys = [str(snapshot["resource_key"]) for snapshot in expected_batch]
        # Route every successful batch through the canonical audited mutation
        # seam before any later readback can fail.  Partial convergence then
        # remains durable in the resource audit even when a subsequent batch
        # or final observation requires reconciliation.
        release_receipt = resources.grabowski_resource_release(
            owner_id,
            owned_keys,
            force=False,
            expected_leases=expected_batch,
        )
        if (
            not isinstance(release_receipt, dict)
            or release_receipt.get("owner_id") != owner_id
            or release_receipt.get("force") is not False
            or release_receipt.get("snapshot_guarded") is not True
            or not isinstance(release_receipt.get("released"), list)
        ):
            raise TerminalLeaseConvergenceError(
                "terminal Work Lane resource release receipt is invalid"
            )
        released_snapshots = [
            _lease_snapshot(lease, owner_id=owner_id)
            for lease in release_receipt["released"]
        ]
        released_snapshots.sort(key=lambda item: item["resource_key"])
        if released_snapshots != expected_batch:
            raise TerminalLeaseConvergenceError(
                "terminal Work Lane resource release receipt changed identity"
            )
        released_keys.extend(owned_keys)
        release_batch_count += 1
        remaining_snapshots = remaining_snapshots[len(expected_batch) :]
        if remaining_snapshots:
            _, _, fresh_snapshots = _terminal_lane_resource_observation(record)
            if fresh_snapshots != remaining_snapshots:
                raise TerminalLeaseConvergenceError(
                    "terminal Work Lane owner lease inventory drifted during batched release"
                )
    _, _, residual_snapshots = _terminal_lane_resource_observation(record)
    if residual_snapshots:
        raise TerminalLeaseConvergenceError(
            "terminal Work Lane retains live owner resource leases after release"
        )
    return {
        "state": "released" if released_keys else "already_absent",
        "owner_id": owner_id,
        "registered_resource_key_count": len(registered_resource_keys),
        "released_resource_keys": released_keys,
        "release_batch_count": release_batch_count,
        "snapshot_guarded": bool(released_keys),
        "live_owner_lease_count": 0,
    }


def _terminal_resource_key_list(
    values: Any, *, label: str, allow_empty: bool
) -> list[str]:
    """Canonicalize resource keys already observed from the owner lease store.

    Deferred convergence can encounter legacy lease keys that predate the current
    resource-key grammar. They remain legitimate exact owner generations to
    release, so evidence validates bounded opaque identities instead of trying to
    reinterpret them through the current acquisition normalizer.
    """
    if not isinstance(values, list):
        raise TerminalLeaseConvergenceError(f"{label} must be a list")
    normalized: list[str] = []
    for value in values:
        if (
            not isinstance(value, str)
            or not value
            or value != value.strip()
            or "\x00" in value
            or len(value.encode("utf-8")) > 8192
        ):
            raise TerminalLeaseConvergenceError(f"{label} contains an invalid resource key")
        normalized.append(value)
    result = sorted(set(normalized))
    if len(result) != len(normalized):
        raise TerminalLeaseConvergenceError(f"{label} contains duplicate resource keys")
    if not result and not allow_empty:
        raise TerminalLeaseConvergenceError(f"{label} may not be empty")
    if len(result) > 4096:
        raise TerminalLeaseConvergenceError(f"{label} exceeds resource-key limit")
    return result


def _terminal_resource_closeout_evidence(
    record: dict[str, Any],
    *,
    assessment: dict[str, Any],
) -> dict[str, Any] | None:
    """Validate durable deferred resource-convergence evidence in one lane receipt."""
    raw = record.get("resource_lease_closeout")
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise TerminalLeaseConvergenceError(
            "terminal Work Lane resource closeout evidence is invalid"
        )
    inputs = record.get("inputs")
    if not isinstance(inputs, dict):
        raise TerminalLeaseConvergenceError(
            "terminal Work Lane inputs are missing from resource closeout evidence"
        )
    raw_registered = inputs.get("resource_keys")
    if not isinstance(raw_registered, list) or any(
        not isinstance(key, str) for key in raw_registered
    ):
        raise TerminalLeaseConvergenceError(
            "terminal Work Lane registered resource keys are invalid"
        )
    registered = _normalize_lane_resource_keys(raw_registered)
    released_raw = raw.get("released_resource_keys")
    released = _terminal_resource_key_list(
        released_raw,
        label="terminal Work Lane released resource keys",
        allow_empty=True,
    )
    if released != released_raw:
        raise TerminalLeaseConvergenceError(
            "terminal Work Lane released resource keys are not canonical"
        )
    lane_id = record.get("lane_id")
    owner_id = inputs.get("lease_owner_id")
    if (
        raw.get("schema_version") != 1
        or raw.get("kind") != TERMINAL_RESOURCE_CLOSEOUT_KIND
        or raw.get("lane_id") != lane_id
        or raw.get("owner_id") != owner_id
        or raw.get("closeout_state") != assessment.get("closeout_state")
        or raw.get("assessment_sha256") != assessment.get("assessment_sha256")
        or raw.get("registered_resource_key_count") != len(registered)
        or raw.get("registered_resource_keys_sha256") != _sha(registered)
        or raw.get("live_owner_lease_count") != 0
    ):
        raise TerminalLeaseConvergenceError(
            "terminal Work Lane resource closeout evidence binding is invalid"
        )
    terminal_receipt_sha256 = raw.get("terminal_receipt_sha256")
    if (
        not isinstance(terminal_receipt_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", terminal_receipt_sha256) is None
    ):
        raise TerminalLeaseConvergenceError(
            "terminal Work Lane resource closeout terminal receipt binding is invalid"
        )
    preimage = {
        key: value
        for key, value in record.items()
        if key not in {"receipt_sha256", "resource_lease_closeout"}
    }
    if _sha(preimage) != terminal_receipt_sha256:
        raise TerminalLeaseConvergenceError(
            "terminal Work Lane resource closeout terminal receipt preimage drifted"
        )
    state = raw.get("state")
    batch_count = raw.get("release_batch_count")
    snapshot_guarded = raw.get("snapshot_guarded")
    converged_at = raw.get("converged_at_unix")
    if (
        state not in {"released", "already_absent"}
        or isinstance(batch_count, bool)
        or not isinstance(batch_count, int)
        or batch_count < 0
        or not isinstance(snapshot_guarded, bool)
        or isinstance(converged_at, bool)
        or not isinstance(converged_at, int)
        or converged_at < 0
    ):
        raise TerminalLeaseConvergenceError(
            "terminal Work Lane resource closeout evidence result is invalid"
        )
    if state == "released":
        if not released or batch_count < 1 or snapshot_guarded is not True:
            raise TerminalLeaseConvergenceError(
                "terminal Work Lane released resource closeout evidence is incomplete"
            )
    elif released or batch_count != 0 or snapshot_guarded is not False:
        raise TerminalLeaseConvergenceError(
            "terminal Work Lane already-absent resource closeout evidence is inconsistent"
        )
    material = {
        key: value for key, value in raw.items() if key != "evidence_sha256"
    }
    if raw.get("evidence_sha256") != _sha(material):
        raise TerminalLeaseConvergenceError(
            "terminal Work Lane resource closeout evidence digest is invalid"
        )
    return dict(raw)


def _build_terminal_resource_closeout_evidence(
    record: dict[str, Any],
    *,
    assessment: dict[str, Any],
    result: dict[str, Any],
) -> dict[str, Any]:
    inputs = record.get("inputs")
    if not isinstance(inputs, dict):
        raise TerminalLeaseConvergenceError(
            "terminal Work Lane inputs are missing during resource convergence"
        )
    raw_registered = inputs.get("resource_keys")
    if not isinstance(raw_registered, list) or any(
        not isinstance(key, str) for key in raw_registered
    ):
        raise TerminalLeaseConvergenceError(
            "terminal Work Lane registered resource keys are invalid"
        )
    registered = _normalize_lane_resource_keys(raw_registered)
    released_raw = result.get("released_resource_keys")
    released = _terminal_resource_key_list(
        released_raw,
        label="terminal Work Lane convergence released resource keys",
        allow_empty=True,
    )
    material = {
        "schema_version": 1,
        "kind": TERMINAL_RESOURCE_CLOSEOUT_KIND,
        "lane_id": record.get("lane_id"),
        "closeout_state": assessment.get("closeout_state"),
        "assessment_sha256": assessment.get("assessment_sha256"),
        "terminal_receipt_sha256": record.get("receipt_sha256"),
        "owner_id": inputs.get("lease_owner_id"),
        "state": result.get("state"),
        "registered_resource_key_count": len(registered),
        "registered_resource_keys_sha256": _sha(registered),
        "released_resource_keys": released,
        "release_batch_count": result.get("release_batch_count"),
        "snapshot_guarded": result.get("snapshot_guarded"),
        "live_owner_lease_count": result.get("live_owner_lease_count"),
        "converged_at_unix": int(time.time()),
    }
    evidence = {**material, "evidence_sha256": _sha(material)}
    probe = {**record, "resource_lease_closeout": evidence}
    validated = _terminal_resource_closeout_evidence(
        probe, assessment=assessment
    )
    assert validated is not None
    return validated


def converge_terminal_resource_closeout(
    lane_id: str,
    *,
    expected_closeout_states: set[str] | frozenset[str],
) -> dict[str, Any]:
    """Converge and durably attest one terminal lane's owner leases at zero.

    Deferred closeout states retain coordination authority until their caller has
    completed the later publication/readback step and invokes this function. The
    resulting evidence is persisted in the lane receipt so later cleanup can
    distinguish explicit post-publication convergence from mere lease expiry.
    """
    _text(lane_id, "lane_id", pattern=re.compile(r"[0-9a-f]{32}\Z"))
    if (
        not isinstance(expected_closeout_states, (set, frozenset))
        or not expected_closeout_states
        or any(
            not isinstance(state, str) or not state
            for state in expected_closeout_states
        )
    ):
        raise ValueError("expected_closeout_states must be a non-empty set of strings")
    with _lane_lock(lane_id) as receipt_path:
        record = _read_state(receipt_path)
        if record is None or record.get("lane_id") != lane_id:
            raise RuntimeError("work-lane receipt is missing or bound to another lane")
        assessment = _terminal_closeout_assessment(record)
        if assessment is None:
            raise RuntimeError("work-lane has no durable terminal closeout")
        closeout_state = assessment.get("closeout_state")
        if closeout_state not in expected_closeout_states:
            raise RuntimeError("work-lane terminal closeout state is not accepted for resource release")
        existing = _terminal_resource_closeout_evidence(
            record, assessment=assessment
        )
        if existing is not None:
            _owner_id, _registered_keys, live_owner_leases = (
                _terminal_lane_resource_observation(record)
            )
            if live_owner_leases:
                raise TerminalLeaseConvergenceError(
                    "terminal Work Lane owner leases reappeared after durable resource closeout"
                )
            return {
                **existing,
                "durable_receipt_path": str(receipt_path),
                "durable_receipt_sha256": record["receipt_sha256"],
                "resource_lease_closeout": existing,
                "replayed": True,
            }
        result = _converge_terminal_resource_leases(
            record, assessment=assessment, permit_deferred=True
        )
        if result is None or result.get("live_owner_lease_count") != 0:
            raise TerminalLeaseConvergenceError(
                "terminal Work Lane resource closeout did not converge"
            )
        evidence = _build_terminal_resource_closeout_evidence(
            record, assessment=assessment, result=result
        )
        stored = _write_state(
            receipt_path,
            {
                **record,
                "resource_lease_closeout": evidence,
            },
        )
        durable = _terminal_resource_closeout_evidence(
            stored, assessment=assessment
        )
        assert durable is not None
        return {
            **result,
            "lane_id": lane_id,
            "closeout_state": closeout_state,
            "durable_receipt_path": str(receipt_path),
            "durable_receipt_sha256": stored["receipt_sha256"],
            "resource_lease_closeout": durable,
            "replayed": False,
        }


def _attach_lane_outcome(result: dict[str, Any]) -> None:
    """Optional observation only after native closeout and audit have converged."""
    if not result["terminal_closeout"].get("published_pr"):
        return
    try:
        import grabowski_tasks as tasks

        result["execution_outcome"] = tasks._lane_execution_outcome(result)
    except Exception as exc:
        # The PR and lease transition remain authoritative even on ledger failure.
        result["execution_outcome"] = {"unconfirmed": type(exc).__name__}


def _persist_terminal_closeout_impl(
    lane_id: str,
    assessment: dict[str, Any] | None,
    *,
    expected_receipt_sha256: str | None,
    audit_fn: Callable[[dict[str, Any]], str | None] | None = None,
    audit_lookup_fn: Callable[[dict[str, Any]], str | None] | None = None,
    _successor_handoff_guard: Callable[[dict[str, Any], dict[str, Any]], None] | None = None,
    _published_pr: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """CAS-persist one terminal assessment and converge release-ready lane leases.

    Terminalization is a retry-safe saga. A durable pending marker is written
    before terminal effects; normal work acquisition treats that marker as
    non-resumable. Closeout states that still require controller publication
    keep their leases until converge_terminal_resource_closeout is called after
    authoritative publication readback.
    """
    _text(lane_id, "lane_id", pattern=re.compile(r"[0-9a-f]{32}\Z"))
    if _published_pr is None:
        _text(
            expected_receipt_sha256,
            "expected_receipt_sha256",
            pattern=re.compile(r"[0-9a-f]{64}\Z"),
        )
        validated = lane_closeout.validate_terminal_assessment(assessment)
        if "published_head_sha" in validated:
            raise RuntimeError("descendant closeout requires native published PR observation")
        if validated.get("lane_id") != lane_id:
            raise RuntimeError("terminal closeout assessment is bound to another lane")
    elif (
        assessment is not None
        or expected_receipt_sha256 is not None
        or _successor_handoff_guard is not None
    ):
        raise ValueError("published PR closeout requires server-owned observation and CAS")

    with _lane_lock(lane_id) as receipt_path:
        record = _read_state(receipt_path)
        if record is None or record.get("lane_id") != lane_id:
            raise RuntimeError("work-lane receipt is missing or bound to another lane")

        pending_publication = _pending_source_publication(record)
        if pending_publication is not None and _published_pr is None:
            raise RuntimeError("pending source publication requires native publication readback before closeout")
        if _published_pr is not None:
            validated = lane_closeout.validate_terminal_assessment(
                _observe_published_pr_closeout(record, **_published_pr)
            )
            if validated.get("lane_id") != lane_id:
                raise RuntimeError("published PR closeout assessment is bound to another lane")
            if pending_publication is not None:
                # The native observation already proved exact local head,
                # actual remote publication, liveness and descendant ancestry.
                if (pending_publication["head"] != validated["terminal_head_sha"]
                        or pending_publication["branch"] != record["inputs"]["branch"]):
                    raise RuntimeError("native closeout cannot settle a different source publication")
                record = _write_state(receipt_path, {
                    **record, "source_publication": {
                        **pending_publication, "state": "verified_by_closeout",
                        "observed_remote_head": validated.get("published_head_sha", validated["terminal_head_sha"]),
                        "readback_at_unix": int(time.time()),
                    },
                })
            expected_receipt_sha256 = record["receipt_sha256"]

        publication_binding = (
            _published_pr_receipt_binding(
                record, validated, pr_number=_published_pr["pr_number"],
                pr_origin=_published_pr["pr_origin"],
            )
            if _published_pr is not None else None
        )
        existing = _terminal_closeout_assessment(record)
        if existing is not None:
            if not _terminal_assessment_replay_equivalent(existing, validated):
                raise RuntimeError("work-lane already records another terminal assessment")
            lifecycle = _converge_terminal_checkout_lifecycle(
                record, assessment=existing
            )
            resource_closeout = _converge_terminal_resource_leases(
                record, assessment=existing
            )
            audit_record_sha256 = _ensure_terminal_closeout_audit(
                record,
                existing,
                audit_fn=audit_fn,
                audit_lookup_fn=audit_lookup_fn,
            )
            result = {
                **record,
                "durable_receipt_path": str(receipt_path),
                "replayed": True,
            }
            if audit_record_sha256 is not None:
                result["terminal_closeout_audit_record_sha256"] = (
                    audit_record_sha256
                )
            if lifecycle is not None:
                result["checkout_lifecycle_closeout"] = lifecycle
            if resource_closeout is not None:
                result["resource_lease_closeout"] = resource_closeout
            _attach_lane_outcome(result)
            return result

        if (
            validated.get("closeout_state") == "successor_handoff"
            and _successor_handoff_guard is None
        ):
            raise RuntimeError(
                "successor handoff terminal effects require persist_successor_handoff_closeout"
            )

        pending = _terminal_closeout_pending_assessment(record)
        terminal_physical_identity: dict[str, Any] | None
        if pending is not None:
            pending_wrapper = record["terminal_closeout_pending"]
            previous_publication = pending_wrapper.get("published_pr")
            if previous_publication is not None and (
                publication_binding is None
                or any(previous_publication.get(key) != publication_binding.get(key)
                       for key in ("pr_number", "pr_origin", "branch", "head_sha", "published_head_sha"))
            ):
                raise RuntimeError("native published PR pending intent requires the same publication")
            pending_physical = pending_wrapper.get("checkout_physical_identity")
            has_managed_lifecycle = isinstance(
                (record.get("worktree_receipt") or {}).get("lifecycle")
                if isinstance(record.get("worktree_receipt"), dict)
                else None,
                dict,
            )
            if has_managed_lifecycle and not isinstance(pending_physical, dict):
                raise RuntimeError(
                    "terminal closeout pending lacks managed checkout physical identity"
                )
            terminal_physical_identity = _terminal_checkout_physical_identity(
                record,
                expected=(pending_physical if isinstance(pending_physical, dict) else None),
                historical_pending=True,
            )
            if record.get("receipt_sha256") != expected_receipt_sha256:
                raise RuntimeError(
                    "terminal closeout retry CAS must match the current durable pending receipt"
                )
            if not _terminal_pending_retry_equivalent(
                pending, validated, record=record
            ):
                raise RuntimeError(
                    "work-lane already records another terminal closeout intent"
                )
            # The pending wrapper is continuation/CAS evidence only. Normally
            # effects use the caller's freshly recomputed terminal assessment so
            # task/process/Git liveness cannot go stale across retries. For the
            # one format transition where legacy blocked-followup evidence lacks
            # durable_followup_id, exact legacy-observation reproduction above
            # proves the old pending assessment still describes the current
            # observation. Preserve that assessment as the canonical terminal
            # evidence so an already-created Bureau TaskSpec reproduction stays
            # bound to the original lane_assessment_sha256.
            if _legacy_blocked_followup_id_transition(pending, validated):
                effective = pending
            else:
                effective = validated
        else:
            if record.get("receipt_sha256") != expected_receipt_sha256:
                raise RuntimeError("work-lane terminal closeout CAS preimage changed")
            terminal_physical_identity = _terminal_checkout_physical_identity(record)
            pending_wrapper = {
                "schema_version": 1,
                "kind": TERMINAL_PENDING_KIND,
                "closeout_state": validated["closeout_state"],
                "assessment_sha256": validated["assessment_sha256"],
                "expected_receipt_sha256": expected_receipt_sha256,
                "assessment": validated,
                **({"published_pr": publication_binding} if publication_binding is not None else {}),
                **(
                    {"checkout_physical_identity": terminal_physical_identity}
                    if terminal_physical_identity is not None
                    else {}
                ),
            }
            record = _write_state(
                receipt_path,
                {
                    **record,
                    "terminal_closeout_pending": pending_wrapper,
                    "updated_at_unix": int(time.time()),
                },
            )
            effective = validated

        # The durable pending intent prevents normal work-acquire replay from
        # re-entering execution while terminal effects converge.  Checkout
        # validation comes first so dirty/head drift fails before lease release.
        if _successor_handoff_guard is not None:
            _successor_handoff_guard(record, effective)
        lifecycle = _converge_terminal_checkout_lifecycle(
            record, assessment=effective
        )
        resource_closeout = _converge_terminal_resource_leases(
            record, assessment=effective
        )

        wrapper = {
            "schema_version": 1,
            "kind": "grabowski.work_lane_terminal_closeout",
            "closeout_state": effective["closeout_state"],
            "assessment_sha256": effective["assessment_sha256"],
            "expected_receipt_sha256": pending_wrapper["expected_receipt_sha256"],
            "assessment": effective,
            **({"published_pr": publication_binding} if publication_binding is not None else {}),
            **(
                {"checkout_physical_identity": terminal_physical_identity}
                if terminal_physical_identity is not None
                else {}
            ),
        }
        final_record = dict(record)
        final_record.pop("terminal_closeout_pending", None)
        final_record.update(
            terminal_closeout=wrapper,
            updated_at_unix=int(time.time()),
        )
        stored = _write_state(receipt_path, final_record)
        audit_record_sha256 = _ensure_terminal_closeout_audit(
            stored,
            effective,
            audit_fn=audit_fn,
            audit_lookup_fn=audit_lookup_fn,
        )
        result = {
            **stored,
            "durable_receipt_path": str(receipt_path),
            "replayed": pending is not None,
        }
        if audit_record_sha256 is not None:
            result["terminal_closeout_audit_record_sha256"] = audit_record_sha256
        if lifecycle is not None:
            result["checkout_lifecycle_closeout"] = lifecycle
        if resource_closeout is not None:
            result["resource_lease_closeout"] = resource_closeout
        _attach_lane_outcome(result)
        return result


def persist_terminal_closeout(
    lane_id: str,
    assessment: dict[str, Any],
    *,
    expected_receipt_sha256: str,
    audit_fn: Callable[[dict[str, Any]], str | None] | None = None,
    audit_lookup_fn: Callable[[dict[str, Any]], str | None] | None = None,
) -> dict[str, Any]:
    """Persist ordinary terminal closeout; successor handoff has one typed entrypoint."""
    validated = lane_closeout.validate_terminal_assessment(assessment)
    if validated.get("closeout_state") == "successor_handoff":
        raise RuntimeError(
            "successor handoff closeout must use persist_successor_handoff_closeout"
        )
    return _persist_terminal_closeout_impl(
        lane_id,
        validated,
        expected_receipt_sha256=expected_receipt_sha256,
        audit_fn=audit_fn,
        audit_lookup_fn=audit_lookup_fn,
    )


def _successor_handoff_binding(assessment: dict[str, Any]) -> dict[str, Any]:
    validated = lane_closeout.validate_terminal_assessment(assessment)
    if validated.get("closeout_state") != "successor_handoff":
        raise RuntimeError("successor handoff requires successor_handoff terminal state")
    binding = validated.get("successor_handoff")
    required = {
        "schema_version",
        "kind",
        "predecessor_lane_id",
        "successor_lane_id",
        "predecessor_head_sha",
        "successor_head_sha",
        "successor_receipt_sha256",
        "pr_number",
    }
    if not isinstance(binding, dict) or set(binding) != required:
        raise RuntimeError("successor handoff assessment binding is invalid")
    if (
        binding.get("schema_version") != 1
        or binding.get("kind") != "grabowski.work_lane_successor_handoff"
        or binding.get("predecessor_lane_id") != validated.get("lane_id")
        or binding.get("predecessor_head_sha") != validated.get("terminal_head_sha")
    ):
        raise RuntimeError("successor handoff assessment identity is invalid")
    _text(
        binding.get("predecessor_lane_id"),
        "predecessor_lane_id",
        pattern=re.compile(r"[0-9a-f]{32}\Z"),
    )
    _text(
        binding.get("successor_lane_id"),
        "successor_lane_id",
        pattern=re.compile(r"[0-9a-f]{32}\Z"),
    )
    _text(
        binding.get("predecessor_head_sha"),
        "predecessor_head_sha",
        pattern=SHA40_RE,
    )
    _text(
        binding.get("successor_head_sha"),
        "successor_head_sha",
        pattern=SHA40_RE,
    )
    _text(
        binding.get("successor_receipt_sha256"),
        "successor_receipt_sha256",
        pattern=re.compile(r"[0-9a-f]{64}\Z"),
    )
    pr_number = binding.get("pr_number")
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
        raise RuntimeError("successor handoff pr_number is invalid")
    if binding["predecessor_lane_id"] == binding["successor_lane_id"]:
        raise RuntimeError("successor handoff cannot target the predecessor lane")
    return dict(binding)


def _successor_handoff_live_leases(
    record: dict[str, Any],
    *,
    expected_owner: str | None = None,
    expected_registered: list[str] | None = None,
    expected_leases: list[dict[str, Any]] | None = None,
) -> tuple[str, list[str], list[dict[str, Any]], int]:
    owner, registered, leases = _terminal_lane_resource_observation(record)
    if [item["resource_key"] for item in leases] != registered:
        raise RuntimeError("successor handoff successor lease set is incomplete or extended")
    if not leases:
        raise RuntimeError("successor handoff successor has no live resource leases")
    if expected_owner is not None and owner != expected_owner:
        raise RuntimeError("successor handoff successor lease owner drifted")
    if expected_registered is not None and registered != expected_registered:
        raise RuntimeError("successor handoff successor registered lease set drifted")
    if expected_leases is not None and leases != expected_leases:
        raise RuntimeError("successor handoff successor lease snapshot drifted")
    lease_now = int(time.time())
    minimum_expiry = min(int(item["expires_at_unix"]) for item in leases)
    minimum_remaining = minimum_expiry - lease_now
    if minimum_remaining < SUCCESSOR_HANDOFF_MIN_LEASE_REMAINING_SECONDS:
        raise RuntimeError("successor handoff successor leases are too close to expiry")
    return owner, registered, leases, minimum_remaining


def _github_pr_exact_head(
    repo: Path,
    *,
    pr_number: int,
    branch: str,
    head: str,
    required_state: str,
    require_ready_same_repo: bool = False,
) -> dict[str, Any]:
    """Require one exact GitHub PR publication for the successor head."""
    if required_state not in {"OPEN", "MERGED"}:
        raise RuntimeError("successor handoff PR state requirement is invalid")
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
        raise RuntimeError("successor handoff PR number is invalid")
    _text(branch, "successor handoff PR branch")
    _text(head, "successor handoff PR head", pattern=SHA40_RE)
    origin = _git_runner(repo, ["config", "--get-all", "remote.origin.url"])
    if (
        origin.get("timed_out") is True
        or int(origin.get("returncode", 1)) != 0
        or origin.get("stdout_truncated") is True
    ):
        raise RuntimeError("successor handoff could not verify GitHub origin")
    urls = [
        line.strip()
        for line in str(origin.get("stdout") or "").splitlines()
        if line.strip()
    ]
    if len(urls) != 1:
        raise RuntimeError("successor handoff requires one exact origin remote")
    github_repo = checkouts._github_repository_slug_from_remote_url(urls[0])
    if github_repo is None:
        raise RuntimeError("successor handoff origin is not one supported GitHub repository")
    viewed = operator._run(
        [
            "gh",
            "pr",
            "view",
            str(pr_number),
            "--repo",
            github_repo,
            "--json",
            "number,state,headRefName,headRefOid"
            + (",isCrossRepository,isDraft" if require_ready_same_repo else ""),
        ],
        cwd=repo,
        timeout_seconds=30,
        max_output_bytes=64 * 1024,
    )
    if (
        viewed.get("timed_out") is True
        or int(viewed.get("returncode", 1)) != 0
        or viewed.get("stdout_truncated") is True
    ):
        raise RuntimeError("successor handoff GitHub PR readback failed")
    try:
        payload = json.loads(str(viewed.get("stdout") or ""))
    except json.JSONDecodeError as exc:
        raise RuntimeError("successor handoff GitHub PR readback returned invalid JSON") from exc
    if not isinstance(payload, dict):
        raise RuntimeError("successor handoff GitHub PR readback returned invalid payload")
    if payload.get("number") != pr_number:
        raise RuntimeError("successor handoff GitHub PR number drifted")
    if require_ready_same_repo and (
        payload.get("isCrossRepository") is not False or payload.get("isDraft") is not False
    ):
        raise RuntimeError("published PR closeout requires a non-draft same-repository PR")
    if payload.get("state") != required_state:
        if required_state == "OPEN":
            raise RuntimeError("successor handoff requires the bound PR to remain open")
        raise RuntimeError("successor handoff pending retry requires the bound PR to be merged")
    published_branch = payload.get("headRefName")
    if not isinstance(published_branch, str) or not published_branch.strip():
        raise RuntimeError("successor handoff GitHub PR branch is missing")
    # An already-merged PR may have been published from another branch than
    # the predecessor's internal worktree. The exact merged head remains bound.
    if required_state == "OPEN" and published_branch != branch:
        raise RuntimeError("successor handoff GitHub PR branch drifted")
    observed_head = payload.get("headRefOid")
    if not isinstance(observed_head, str) or observed_head.lower() != head:
        raise RuntimeError("successor handoff GitHub PR head drifted")
    return {
        "repository": github_repo,
        "pr_number": pr_number,
        "state": required_state,
        "head_ref_name": published_branch,
        "head_sha": head,
    }


def _observe_published_pr_closeout(
    record: dict[str, Any],
    *,
    expected_inputs: dict[str, Any],
    pr_number: int,
    pr_origin: str,
) -> dict[str, Any]:
    """Bind the direct or issue-bound controller's published PR under its lane lock.

    No caller-supplied observations or hashes enter this path. The current lane
    receipt, exact checkout, publication and liveness are the evidence sources.
    Direct jobs require fresh, exact terminal success. Workspace roles stay separate.
    """
    if (
        type(pr_number) is not int
        or pr_number <= 0
        or not isinstance(pr_origin, str)
        or pr_origin not in lane_closeout.PR_ORIGINS
    ):
        raise ValueError("published PR closeout requires a positive PR number and opened or updated origin")
    inputs = record.get("inputs")
    if (
        not isinstance(inputs, dict)
        or inputs != expected_inputs
        or record.get("inputs_sha256") != _sha(inputs)
        or record.get("state") != "ready"
        or not _published_pr_closeout_controller(record)
    ):
        raise RuntimeError("published PR closeout requires the exact ready controller lane")
    lane_id = str(record["lane_id"])
    repo = Path(inputs["repo"])
    target = Path(inputs["target_path"])
    branch = inputs["branch"]
    lifecycle = (record.get("worktree_receipt") or {}).get("lifecycle")
    if not isinstance(lifecycle, dict) or not lifecycle.get("checkout_key"):
        raise RuntimeError("published PR closeout requires a managed checkout lifecycle")
    physical = _terminal_checkout_physical_identity(record)
    if physical is None:
        raise RuntimeError("published PR closeout requires physical checkout identity")

    def local_observation(expected_head: str | None = None) -> str:
        _require_published_writer_quiescence(record)
        top, common, checkout = checkouts._worktree_for_path(repo, target)
        if checkout.get("checkout_key") != lifecycle["checkout_key"]:
            raise RuntimeError("published PR closeout checkout key drifted")
        head = _text(checkout.get("head"), "published PR checkout head", pattern=SHA40_RE)
        checkouts._require_expected(checkout, expected_head or head, branch)
        checkouts._require_clean_linked(checkout)
        checkouts._require_no_blockers(checkouts._linked_checkout_coordination(
            target, top, common, branch=branch, include_processes=True,
            include_tasks=True, include_resources=True,
            ignored_lease_owner_ids=[inputs["lease_owner_id"]],
        ))
        return head

    head = local_observation()
    owner, registered, leases = _terminal_lane_resource_observation(record)
    ancestry = _git_runner(
        repo, ["--no-replace-objects", "merge-base", "--is-ancestor", inputs["base_head"], head],
    )
    if ancestry.get("returncode") != 0 or ancestry.get("timed_out") is True:
        raise RuntimeError("published PR closeout HEAD is not a verified descendant of the lane base")
    ref = f"refs/heads/{branch}"
    remote = _git_runner(repo, ["ls-remote", "--exit-code", "--refs", "origin", ref])
    fields = str(remote.get("stdout") or "").split()
    if (
        remote.get("returncode") != 0
        or remote.get("timed_out") is True
        or remote.get("stdout_truncated") is True
        or len(fields) != 2 or fields[1] != ref
        or SHA40_RE.fullmatch(fields[0]) is None
    ):
        raise RuntimeError("published PR closeout remote head is absent, unavailable or drifted")
    published_head = fields[0]
    descendant = published_head != head
    if descendant:
        # The local checkout may remain at the already published predecessor
        # after server-side PR base convergence. Prove its entire history is
        # reachable from the exact published head, without modifying either ref.
        proof = _git_runner(
            repo, ["--no-replace-objects", "merge-base", "--is-ancestor", head, published_head],
        )
        if (
            proof.get("returncode") != 0
            or proof.get("timed_out") is True
            or proof.get("stdout_truncated") is True
        ):
            raise RuntimeError("published PR closeout remote head does not prove local ancestry")
    _github_pr_exact_head(
        repo, pr_number=pr_number, branch=branch, head=published_head,
        required_state="OPEN", require_ready_same_repo=True,
    )
    # Network observations may take time. Revalidate exact local identity,
    # liveness and owner lease generations immediately before pending intent.
    local_observation(head)
    _terminal_checkout_physical_identity(record, expected=physical)
    if _terminal_lane_resource_observation(record) != (owner, registered, leases):
        raise RuntimeError("published PR closeout owner lease observation drifted")
    observation = lane_closeout.LaneCloseoutObservation(
        lane_id=lane_id, repository=str(repo), workspace=str(target),
        branch=branch, base_revision=inputs["base_head"], writer_state="completed",
        task_active=False, process_active=False, lease_active=bool(leases),
        git_dirty=False, head_sha=head, remote_head_sha=published_head,
        ahead_commits=0, behind_commits=None if descendant else 0, pr_number=pr_number,
        pr_state="open", pr_head_sha=published_head, pr_origin=pr_origin,
    )
    current = lane_closeout.assess(observation, verified_descendant_publication=descendant)
    terminal = _terminal_closeout_assessment(record)
    prior = terminal or _terminal_closeout_pending_assessment(record)
    if prior is not None:
        # Only the own-lease present -> absent transition may change the
        # observation on retry. Do not silently substitute another PR or head.
        compatible = {current["observation_sha256"]}
        if not leases:
            compatible.add(
                lane_closeout.assess(
                    replace(observation, lease_active=True),
                    verified_descendant_publication=descendant,
                )["observation_sha256"]
            )
        if (
            prior.get("observation_sha256") not in compatible
            or prior.get("terminal_head_sha") != head
        ):
            raise RuntimeError("published PR closeout conflicts with stored publication intent")
        if terminal is not None:
            if leases:
                raise RuntimeError("published PR closeout already terminal but owns live leases; reconcile existing intent")
            return prior
    return current


def _github_open_pr_exact_head(
    repo: Path,
    *,
    pr_number: int,
    branch: str,
    head: str,
) -> dict[str, Any]:
    return _github_pr_exact_head(
        repo,
        pr_number=pr_number,
        branch=branch,
        head=head,
        required_state="OPEN",
    )


def _github_merged_pr_exact_head(
    repo: Path,
    *,
    pr_number: int,
    branch: str,
    head: str,
) -> dict[str, Any]:
    return _github_pr_exact_head(
        repo,
        pr_number=pr_number,
        branch=branch,
        head=head,
        required_state="MERGED",
    )


def _verify_successor_handoff_locked(
    predecessor_record: dict[str, Any],
    successor_record: dict[str, Any],
    assessment: dict[str, Any],
    *,
    successor_receipt_path: Path | None = None,
    allow_terminal_successor_retry: bool = False,
) -> dict[str, Any]:
    binding = _successor_handoff_binding(assessment)
    predecessor_lane_id = str(binding["predecessor_lane_id"])
    successor_lane_id = str(binding["successor_lane_id"])
    if predecessor_record.get("lane_id") != predecessor_lane_id:
        raise RuntimeError("successor handoff predecessor lane changed")
    predecessor_inputs = predecessor_record.get("inputs")
    successor_inputs = successor_record.get("inputs")
    if (
        not isinstance(predecessor_inputs, dict)
        or predecessor_record.get("inputs_sha256") != _sha(predecessor_inputs)
        or predecessor_inputs.get("lane_id") != predecessor_lane_id
        or predecessor_inputs.get("lease_owner_id") != f"lane:{predecessor_lane_id}"
    ):
        raise RuntimeError("successor handoff predecessor inputs are invalid")
    if (
        successor_record.get("lane_id") != successor_lane_id
        or not isinstance(successor_inputs, dict)
        or successor_record.get("inputs_sha256") != _sha(successor_inputs)
        or successor_inputs.get("lane_id") != successor_lane_id
        or successor_inputs.get("lease_owner_id") != f"lane:{successor_lane_id}"
    ):
        raise RuntimeError("successor handoff successor inputs are invalid")
    successor_terminal = _terminal_closeout_assessment(successor_record)
    if successor_terminal is not None:
        if not allow_terminal_successor_retry:
            raise RuntimeError("successor handoff requires one active ready successor lane")
        pending_retry = _terminal_closeout_pending_assessment(predecessor_record)
        if (
            pending_retry is None
            or _successor_handoff_binding(pending_retry) != binding
        ):
            raise RuntimeError(
                "successor handoff terminal retry requires matching durable pending intent"
            )
        pending_observed_at = pending_retry.get("observed_at_unix")
        terminal_observed_at = successor_terminal.get("observed_at_unix")
        # Equality is deliberately fail-closed: second-granularity timestamps
        # cannot prove that pending intent existed before terminalization.
        if (
            type(pending_observed_at) is not int
            or type(terminal_observed_at) is not int
            or pending_observed_at >= terminal_observed_at
        ):
            raise RuntimeError(
                "successor handoff pending intent does not predate successor terminalization"
            )
    bound_successor_receipt = binding["successor_receipt_sha256"]
    current_successor_receipt = successor_record.get("receipt_sha256")
    if current_successor_receipt != bound_successor_receipt:
        terminal_wrapper = successor_record.get("terminal_closeout")
        terminal_preimage_receipt = (
            terminal_wrapper.get("expected_receipt_sha256")
            if isinstance(terminal_wrapper, dict)
            else None
        )
        if (
            not allow_terminal_successor_retry
            or successor_terminal is None
            or terminal_preimage_receipt != bound_successor_receipt
        ):
            raise RuntimeError("successor handoff successor receipt changed")
    if successor_terminal is None:
        if (
            successor_record.get("state") != "ready"
            or successor_record.get("terminal_closeout_pending") is not None
        ):
            raise RuntimeError("successor handoff requires one active ready successor lane")
    else:
        if successor_record.get("terminal_closeout_pending") is not None:
            raise RuntimeError("successor handoff terminal successor has pending closeout state")
        if successor_terminal.get("closeout_state") not in {"pr_merged", "deployed"}:
            raise RuntimeError(
                "successor handoff pending retry requires a merged or deployed successor"
            )
        if successor_terminal.get("terminal_head_sha") != binding["successor_head_sha"]:
            raise RuntimeError("successor handoff terminal successor head drifted")
        if successor_terminal.get("action_required") is not False:
            raise RuntimeError("successor handoff terminal successor still requires action")
    if successor_inputs.get("source") != {
        "kind": "work_lane",
        "id": predecessor_lane_id,
    }:
        raise RuntimeError("successor handoff successor source does not name predecessor")
    if successor_inputs.get("repo") != predecessor_inputs.get("repo"):
        raise RuntimeError("successor handoff lanes belong to different repositories")
    if successor_inputs.get("base_head") != binding["successor_head_sha"]:
        raise RuntimeError("successor handoff successor base does not match bound head")
    predecessor_created = predecessor_record.get("created_at_unix")
    successor_created = successor_record.get("created_at_unix")
    if (
        type(predecessor_created) is not int
        or type(successor_created) is not int
        or successor_created <= predecessor_created
    ):
        raise RuntimeError("successor handoff successor is not newer than predecessor")

    if successor_terminal is None:
        (
            successor_owner,
            successor_registered,
            successor_leases,
            _initial_minimum_remaining,
        ) = _successor_handoff_live_leases(successor_record)
    else:
        (
            successor_owner,
            successor_registered,
            successor_leases,
        ) = _terminal_lane_resource_observation(successor_record)
        if successor_leases:
            raise RuntimeError(
                "successor handoff terminal successor still owns live resource leases"
            )

    repo = Path(str(predecessor_inputs["repo"]))
    predecessor_path = Path(str(predecessor_inputs["target_path"]))
    successor_path = Path(str(successor_inputs["target_path"]))
    predecessor_top, predecessor_common, predecessor_checkout = (
        checkouts._worktree_for_path(repo, predecessor_path)
    )
    successor_top, successor_common, successor_checkout = checkouts._worktree_for_path(
        repo, successor_path
    )
    checkouts._require_clean_linked(predecessor_checkout)
    checkouts._require_expected(
        predecessor_checkout,
        str(binding["predecessor_head_sha"]),
        str(predecessor_inputs["branch"]),
    )
    checkouts._require_clean_linked(successor_checkout)
    checkouts._require_expected(
        successor_checkout,
        str(binding["successor_head_sha"]),
        str(successor_inputs["branch"]),
    )
    predecessor_coordination = checkouts._linked_checkout_coordination(
        predecessor_path,
        predecessor_top,
        predecessor_common,
        branch=predecessor_checkout.get("branch"),
        include_processes=True,
        include_tasks=True,
        include_resources=True,
        ignored_lease_owner_ids=[str(predecessor_inputs["lease_owner_id"])],
    )
    successor_coordination = checkouts._linked_checkout_coordination(
        successor_path,
        successor_top,
        successor_common,
        branch=successor_checkout.get("branch"),
        include_processes=True,
        include_tasks=True,
        include_resources=True,
        ignored_lease_owner_ids=[successor_owner],
    )
    checkouts._require_no_blockers(predecessor_coordination)
    checkouts._require_no_blockers(successor_coordination)
    ancestry = _git_runner(
        repo,
        [
            "--no-replace-objects",
            "merge-base",
            "--is-ancestor",
            str(binding["predecessor_head_sha"]),
            str(binding["successor_head_sha"]),
        ],
    )
    if int(ancestry.get("returncode", 1)) != 0:
        raise RuntimeError("successor handoff successor head is not a descendant")
    # Publication deliberately keeps the predecessor PR branch name while
    # the exact head SHA comes from the successor lane after base convergence.
    # A first-time handoff still requires an open PR. Only a retry whose pending
    # intent predated successor terminalization may accept that same exact PR as
    # already merged.
    publication = (
        _github_open_pr_exact_head(
            repo,
            pr_number=int(binding["pr_number"]),
            branch=str(predecessor_inputs["branch"]),
            head=str(binding["successor_head_sha"]),
        )
        if successor_terminal is None
        else _github_merged_pr_exact_head(
            repo,
            pr_number=int(binding["pr_number"]),
            branch=str(predecessor_inputs["branch"]),
            head=str(binding["successor_head_sha"]),
        )
    )

    # The GitHub read above crosses a network boundary. Re-orient the successor
    # afterwards so local checkout drift cannot hide behind an otherwise-stable
    # lease snapshot while predecessor authority is being released.
    (
        final_successor_top,
        final_successor_common,
        final_successor_checkout,
    ) = checkouts._worktree_for_path(repo, successor_path)
    checkouts._require_clean_linked(final_successor_checkout)
    checkouts._require_expected(
        final_successor_checkout,
        str(binding["successor_head_sha"]),
        str(successor_inputs["branch"]),
    )
    final_successor_coordination = checkouts._linked_checkout_coordination(
        successor_path,
        final_successor_top,
        final_successor_common,
        branch=final_successor_checkout.get("branch"),
        include_processes=True,
        include_tasks=True,
        include_resources=True,
        ignored_lease_owner_ids=[successor_owner],
    )
    checkouts._require_no_blockers(final_successor_coordination)
    final_successor_record = successor_record
    if successor_receipt_path is not None:
        reread = _read_state(successor_receipt_path)
        if reread is None or reread.get("lane_id") != successor_lane_id:
            raise RuntimeError("successor Work Lane receipt disappeared after publication")
        final_terminal = _terminal_closeout_assessment(reread)
        if reread.get("receipt_sha256") != binding["successor_receipt_sha256"]:
            terminal_wrapper = reread.get("terminal_closeout")
            terminal_preimage_receipt = (
                terminal_wrapper.get("expected_receipt_sha256")
                if isinstance(terminal_wrapper, dict)
                else None
            )
            if (
                not allow_terminal_successor_retry
                or final_terminal is None
                or terminal_preimage_receipt
                != binding["successor_receipt_sha256"]
            ):
                raise RuntimeError(
                    "successor handoff successor receipt changed after publication"
                )
        final_successor_record = reread
    if successor_terminal is None:
        (
            _final_owner,
            _final_registered,
            _final_leases,
            minimum_remaining,
        ) = _successor_handoff_live_leases(
            final_successor_record,
            expected_owner=successor_owner,
            expected_registered=successor_registered,
            expected_leases=successor_leases,
        )
    else:
        final_terminal = _terminal_closeout_assessment(final_successor_record)
        if (
            final_terminal is None
            or final_terminal.get("assessment_sha256")
            != successor_terminal.get("assessment_sha256")
            or final_terminal.get("terminal_head_sha")
            != binding["successor_head_sha"]
        ):
            raise RuntimeError(
                "successor handoff terminal successor changed after publication"
            )
        (
            final_owner,
            final_registered,
            final_leases,
        ) = _terminal_lane_resource_observation(final_successor_record)
        if (
            final_owner != successor_owner
            or final_registered != successor_registered
            or final_leases
        ):
            raise RuntimeError(
                "successor handoff terminal successor lease state changed after publication"
            )
        minimum_remaining = None
    return {
        "schema_version": 1,
        "kind": "grabowski.work_lane_successor_handoff_verification",
        "predecessor_lane_id": predecessor_lane_id,
        "successor_lane_id": successor_lane_id,
        "predecessor_head_sha": binding["predecessor_head_sha"],
        "successor_head_sha": binding["successor_head_sha"],
        "successor_receipt_sha256": binding["successor_receipt_sha256"],
        "successor_resource_key_count": len(successor_registered),
        "successor_minimum_lease_remaining_seconds": minimum_remaining,
        "publication": publication,
        "predecessor_coordination_blocking": False,
        "successor_coordination_blocking": False,
        "ancestry": "ancestor",
    }


def persist_successor_handoff_closeout(
    lane_id: str,
    *,
    successor_lane_id: str,
    expected_predecessor_head: str,
    expected_successor_head: str,
    expected_successor_receipt_sha256: str,
    expected_pr_number: int,
    expected_receipt_sha256: str,
    audit_fn: Callable[[dict[str, Any]], str | None] | None = None,
    audit_lookup_fn: Callable[[dict[str, Any]], str | None] | None = None,
) -> dict[str, Any]:
    """Terminalize a predecessor only while its exact live successor is locked."""
    assessment = lane_closeout.assess_successor_handoff(
        lane_id=lane_id,
        successor_lane_id=successor_lane_id,
        predecessor_head_sha=expected_predecessor_head,
        successor_head_sha=expected_successor_head,
        successor_receipt_sha256=expected_successor_receipt_sha256,
        pr_number=expected_pr_number,
    )
    _successor_handoff_binding(assessment)

    # Terminal replay must remain independent of later successor lifetime.
    with _lane_lock(lane_id) as predecessor_receipt_path:
        predecessor_record = _read_state(predecessor_receipt_path)
        if predecessor_record is None or predecessor_record.get("lane_id") != lane_id:
            raise RuntimeError("work-lane receipt is missing or bound to another lane")
        existing = _terminal_closeout_assessment(predecessor_record)
        retrying_pending = (
            _terminal_closeout_pending_assessment(predecessor_record) is not None
        )
    if existing is not None:
        result = _persist_terminal_closeout_impl(
            lane_id,
            assessment,
            expected_receipt_sha256=expected_receipt_sha256,
            audit_fn=audit_fn,
            audit_lookup_fn=audit_lookup_fn,
        )
        return {
            **result,
            "replayed": True,
            "successor_handoff_verification": None,
        }

    # Check immutable lineage before nested locking. This makes the only valid
    # lock direction successor -> predecessor and prevents reverse-handoff cycles.
    successor_inputs = _stored_lane_inputs(successor_lane_id)
    if successor_inputs.get("source") != {"kind": "work_lane", "id": lane_id}:
        raise RuntimeError("successor handoff successor source does not name predecessor")

    verification: dict[str, Any] = {}
    with _lane_lock(successor_lane_id) as successor_receipt_path:
        successor_record = _read_state(successor_receipt_path)
        if successor_record is None:
            raise RuntimeError("successor Work Lane receipt is missing")

        def pre_effect_guard(
            predecessor_record_value: dict[str, Any],
            assessment_value: dict[str, Any],
        ) -> None:
            current_successor = _read_state(successor_receipt_path)
            if current_successor is None:
                raise RuntimeError("successor Work Lane disappeared during handoff")
            current = _verify_successor_handoff_locked(
                predecessor_record_value,
                current_successor,
                assessment_value,
                successor_receipt_path=successor_receipt_path,
                allow_terminal_successor_retry=retrying_pending,
            )
            verification.clear()
            verification.update(current)

        result = _persist_terminal_closeout_impl(
            lane_id,
            assessment,
            expected_receipt_sha256=expected_receipt_sha256,
            audit_fn=audit_fn,
            audit_lookup_fn=audit_lookup_fn,
            _successor_handoff_guard=pre_effect_guard,
        )
    if result.get("replayed") is True and not verification:
        return {
            **result,
            "replayed": True,
            "successor_handoff_verification": None,
        }
    if not verification:
        raise RuntimeError("successor handoff verification was not produced")
    return {**result, "successor_handoff_verification": dict(verification)}


def _write_path_resource_keys(repo: Path, value: Any) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > MAX_WRITE_PATHS:
        raise ValueError(
            f"write_paths must be a list with at most {MAX_WRITE_PATHS} entries"
        )
    result: list[str] = []
    for index, item in enumerate(value):
        raw = _text(item, f"write_paths[{index}]")
        candidate = Path(raw).expanduser()
        if not candidate.is_absolute():
            candidate = repo / candidate
        candidate = candidate.resolve(strict=False)
        if candidate == repo or not candidate.is_relative_to(repo):
            raise ValueError(f"write_paths[{index}] must resolve below repo")
        result.append(f"path:{candidate}")
    return result


def _normalized_plan_write_scope(
    repo: Path, write_path_resources: list[str]
) -> list[str]:
    result: list[str] = []
    for resource_key in write_path_resources:
        if not resource_key.startswith("path:"):
            raise RuntimeError("normalized write path resource is invalid")
        path = Path(resource_key.removeprefix("path:"))
        try:
            relative = path.relative_to(repo)
        except ValueError as exc:
            raise RuntimeError("normalized write path escaped repository") from exc
        result.append(relative.as_posix())
    return sorted(set(result))


def _execution_plan_binding(
    value: Any,
    *,
    source_kind: str,
    source_id: str,
    repo: Path,
    write_path_resources: list[str],
) -> dict[str, Any] | None:
    if value is None:
        return None
    try:
        plan = execution_plan_contract.validate_execution_plan(value)
    except execution_plan_contract.ExecutionPlanError as exc:
        raise ValueError(f"execution_plan is invalid: {exc}") from exc
    expected_source = {"kind": source_kind, "id": source_id}
    if plan.get("source_binding") != expected_source:
        raise ValueError("execution_plan source binding does not match work lane source")
    expected_scope = _normalized_plan_write_scope(repo, write_path_resources)
    if plan.get("write_scope") != expected_scope:
        raise ValueError("execution_plan write scope does not match work lane write_paths")
    return plan


def _scoped_writer_argv(value: Any, writer: str | None) -> list[str] | None:
    if value is None:
        return None
    if writer is None:
        raise ValueError("scoped_writer_argv requires scoped_writer_actor")
    if not isinstance(value, list) or not value or len(value) > MAX_WRITER_ARGV:
        raise ValueError(
            f"scoped_writer_argv must contain between 1 and {MAX_WRITER_ARGV} arguments"
        )
    result: list[str] = []
    for index, item in enumerate(value):
        if (
            not isinstance(item, str)
            or not item
            or "\x00" in item
            or len(item.encode("utf-8")) > MAX_WRITER_ARGUMENT_BYTES
        ):
            raise ValueError(f"scoped_writer_argv[{index}] is invalid")
        result.append(item)
    return result


def _start_scoped_writer(
    argv: list[str], *, cwd: str, runtime_seconds: int
) -> dict[str, Any]:
    working_directory = Path(cwd).resolve(strict=True)
    try:
        operator._validate_argv(argv, cwd=working_directory)
        operator._job_runtime(runtime_seconds)
    except Exception as exc:
        raise ScopedWriterStartPreflight(str(exc)) from exc
    return operator._start_job(
        argv,
        cwd=str(working_directory),
        runtime_seconds=runtime_seconds,
    )


def _writer_job_receipt(result: dict[str, Any]) -> dict[str, Any]:
    required = ("job_id", "unit", "argv_sha256", "metadata_path")
    if not all(isinstance(result.get(key), str) and result[key] for key in required):
        raise RuntimeError("scoped writer start omitted durable job identity")
    receipt = {
        "job_id": result["job_id"],
        "unit": result["unit"],
        "owner": result.get("owner"),
        "argv_sha256": result["argv_sha256"],
        "cwd": result.get("cwd"),
        "runtime_seconds": result.get("runtime_seconds"),
        "metadata_path": result["metadata_path"],
        "expected_receipt": result.get("expected_receipt"),
        "final_status": result.get("final_status"),
    }
    return {**receipt, "receipt_sha256": _sha(receipt)}


def _read_scoped_writer_status(unit: str) -> dict[str, Any]:
    """Read one existing scoped writer through the canonical durable job contract."""

    result = operator.grabowski_job_status(unit)
    if not isinstance(result, dict):
        raise RuntimeError("scoped writer durable status readback is invalid")
    return result


def _scoped_writer_liveness(
    writer_job: dict[str, Any],
    read_writer_status_fn: Callable[[str], dict[str, Any]],
) -> dict[str, Any]:
    """Project only exact durable evidence needed to exclude a concurrent writer."""

    unit = writer_job.get("unit")
    if not isinstance(unit, str) or not unit:
        raise RuntimeError("scoped writer durable unit identity is invalid")
    status = read_writer_status_fn(unit)
    if not isinstance(status, dict) or status.get("unit") != unit:
        raise RuntimeError("scoped writer durable status is bound to another unit")
    final_status = status.get("final_status")
    terminalization = status.get("terminalization_evidence")
    systemd_visible = status.get("systemd_visible")
    if (
        not isinstance(final_status, str)
        or not final_status
        or not isinstance(systemd_visible, bool)
        or not isinstance(terminalization, dict)
        or terminalization.get("final_status") != final_status
        or terminalization.get("systemd_visible") is not systemd_visible
    ):
        raise RuntimeError("scoped writer durable finalization evidence is invalid")

    finalization_receipt = status.get("finalization_receipt")
    collected_terminal = bool(
        not systemd_visible
        and final_status in SYSTEMD_PROVEN_TERMINAL_SCOPED_WRITER_STATUSES
        and terminalization.get("source") == "persisted-runner-receipt"
        and terminalization.get("query_valid") is True
        and terminalization.get("receipt_valid") is True
        and isinstance(finalization_receipt, dict)
        and finalization_receipt.get("valid") is True
        and finalization_receipt.get("final_status") == final_status
        and terminalization.get("receipt_sha256")
        == finalization_receipt.get("receipt_sha256")
        and terminalization.get("payload_sha256")
        == finalization_receipt.get("payload_sha256")
    )

    # A visible terminal unit is direct quiescence evidence. After systemd has
    # already collected a short-lived unit, accept only a fresh valid not-found
    # observation that the canonical job-status path paired with the exact
    # bound finalization receipt. A receipt by itself remains insufficient.
    if systemd_visible and final_status in SYSTEMD_PROVEN_TERMINAL_SCOPED_WRITER_STATUSES:
        terminality_basis = "systemd_visible_terminal"
    elif collected_terminal:
        terminality_basis = "collected_bound_finalization"
    elif not systemd_visible and final_status == "launch_failed":
        terminality_basis = "proven_nonstart"
    else:
        terminality_basis = "unproven"
    terminal = terminality_basis != "unproven"
    material = {
        "unit": unit,
        "final_status": final_status,
        "systemd_visible": systemd_visible,
        "terminality_basis": terminality_basis,
        "terminalization_evidence_sha256": _sha(terminalization),
        "finalization_receipt_sha256": (
            _sha(finalization_receipt)
            if isinstance(finalization_receipt, dict)
            else None
        ),
    }
    return {
        **material,
        "terminal": terminal,
        "status_sha256": _sha(material),
    }


def _normalize(
    parameters: dict[str, Any], *, require_fresh_retention: bool = True
) -> dict[str, Any]:
    if not isinstance(parameters, dict):
        raise ValueError("parameters must be an object")
    controller_actor = _text(parameters.get("controller_actor"), "controller_actor", pattern=ACTOR_RE)
    controller_role = parameters.get("controller_role", "controller")
    if controller_role != "controller":
        raise ValueError("controller_role must be controller")
    writer = parameters.get("scoped_writer_actor")
    if writer is not None:
        writer = _text(writer, "scoped_writer_actor", pattern=ACTOR_RE)
        if writer == controller_actor:
            raise ValueError("scoped_writer_actor must differ from controller_actor")
    source_kind, source_id = checkouts._source_binding(
        _text(parameters.get("source_kind"), "source_kind"),
        _text(parameters.get("source_id"), "source_id"),
    )
    repo = Path(_text(parameters.get("repo"), "repo")).expanduser().resolve(strict=True)
    if not repo.is_dir():
        raise ValueError("repo must be an existing directory")
    target = Path(_text(parameters.get("target_path"), "target_path")).expanduser()
    if not target.is_absolute():
        raise ValueError("target_path must be absolute")
    target = target.resolve(strict=False)
    repo_parent = repo.parent.resolve(strict=True)
    if target == repo or not target.is_relative_to(repo_parent):
        raise ValueError("target_path must be below the repository parent and differ from repo")
    if not target.parent.exists() or not target.parent.is_dir():
        raise ValueError("target_path parent must already exist")
    branch = _text(parameters.get("branch"), "branch")
    base_head = _text(parameters.get("base_head"), "base_head").lower()
    if SHA40_RE.fullmatch(base_head) is None:
        raise ValueError("base_head must be an exact lowercase 40-character commit")
    purpose = checkouts._purpose(_text(parameters.get("purpose"), "purpose"))
    artifact_class = checkouts._artifact_class(parameters.get("artifact_class", "implementation-worktree"))
    retention_value = parameters.get("retention_until_unix")
    if require_fresh_retention:
        retention = checkouts._retention_until(retention_value)
    else:
        if not isinstance(retention_value, int) or isinstance(retention_value, bool) or retention_value < 0:
            raise ValueError("retention_until_unix must be a non-negative integer timestamp")
        retention = retention_value
    ttl = parameters.get("ttl_seconds", 7200)
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not 120 <= ttl <= 86400:
        raise ValueError("ttl_seconds must be between 120 and 86400")
    idempotency_key = _text(parameters.get("idempotency_key"), "idempotency_key", pattern=IDEMPOTENCY_RE)
    system_convergence = parameters.get("system_convergence")
    if system_convergence is not None and not isinstance(system_convergence, dict):
        raise ValueError("system_convergence must be an object or null")
    normalized_system_convergence_plan = work_admission.plan_system_convergence(
        system_convergence
    )
    normalized_system_convergence = (
        dict(system_convergence) if system_convergence is not None else None
    )
    requested = parameters.get("resource_keys") or []
    if not isinstance(requested, list) or not all(isinstance(item, str) for item in requested):
        raise ValueError("resource_keys must be a list of strings")
    path_resources = _write_path_resource_keys(repo, parameters.get("write_paths"))
    execution_plan = _execution_plan_binding(
        parameters.get("execution_plan"),
        source_kind=source_kind,
        source_id=source_id,
        repo=repo,
        write_path_resources=path_resources,
    )
    writer_argv = _scoped_writer_argv(parameters.get("scoped_writer_argv"), writer)
    writer_runtime = parameters.get("scoped_writer_runtime_seconds", 7200)
    if (
        isinstance(writer_runtime, bool)
        or not isinstance(writer_runtime, int)
        or not 120 <= writer_runtime <= 86400
    ):
        raise ValueError(
            "scoped_writer_runtime_seconds must be between 120 and 86400"
        )
    required = [f"path:{target}", f"repo:{repo}:branch:{branch}"]
    resource_keys = _normalize_lane_resource_keys(
        [*requested, *path_resources, *required]
    )
    identity = {
        "source": {"kind": source_kind, "id": source_id},
        "controller": {"actor": controller_actor, "role": "controller"},
        "scoped_writer": ({"actor": writer, "role": "scoped_writer"} if writer else None),
        "repo": str(repo),
        "base_head": base_head,
        "branch": branch,
        "target_path": str(target),
        "purpose": purpose,
        "artifact_class": artifact_class,
        "retention_until_unix": retention,
        "resource_keys": resource_keys,
        "idempotency_key": idempotency_key,
        "system_convergence": normalized_system_convergence,
        "system_convergence_plan": normalized_system_convergence_plan,
    }
    if execution_plan is not None:
        identity["execution_plan"] = execution_plan
    if writer_argv is not None:
        identity["scoped_writer_command"] = {
            "argv_sha256": _sha(writer_argv),
            "argc": len(writer_argv),
            "runtime_seconds": writer_runtime,
        }
    lane_id = _sha(identity)[:32]
    return {
        **identity,
        "lane_id": lane_id,
        "lease_owner_id": f"lane:{lane_id}",
        "ttl_seconds": ttl,
        "_scoped_writer_argv": writer_argv,
    }


def _lifecycle_source(inputs: dict[str, Any]) -> dict[str, str]:
    source = inputs.get("source")
    if not isinstance(source, dict):
        raise RuntimeError("work lane source binding is missing")
    kind = source.get("kind")
    source_id = source.get("id")
    if not isinstance(kind, str) or not isinstance(source_id, str):
        raise RuntimeError("work lane source binding is invalid")
    if kind in DIRECT_SOURCE_KINDS:
        lane_id = inputs.get("lane_id")
        if not isinstance(lane_id, str) or not lane_id:
            raise RuntimeError("direct work lane identity is missing")
        return {"kind": "work_lane", "id": lane_id}
    return {"kind": kind, "id": source_id}


def _git_runner(
    cwd: Path,
    arguments: list[str],
    *,
    timeout_seconds: int | float = 60,
) -> dict[str, Any]:
    command = ["git", "-C", str(cwd), *arguments]
    command = operator._validate_argv(command, cwd=cwd)
    environment = operator._git_environment()
    # --no-replace-objects alone does not disable legacy info/grafts.
    # Ancestry proofs must use the actual commit graph, not local grafts.
    if arguments[:1] == ["--no-replace-objects"]:
        environment["GIT_GRAFT_FILE"] = os.devnull
    return operator._run(
        command,
        cwd=cwd,
        timeout_seconds=timeout_seconds,
        max_output_bytes=250_000,
        environment=environment,
    )


CONTINUATION_TRACKED_PATH_LIMIT = 100_000
CONTINUATION_SNAPSHOT_TIMEOUT_SECONDS = 75.0
CONTINUATION_AUTHORIZATION_TIMEOUT_SECONDS = 40.0


def _bounded_raw_nul_git_probe(
    cwd: Path,
    arguments: list[str],
    *,
    max_records: int,
    max_stdout_bytes: int,
    timeout_seconds: int | float = 30,
) -> subprocess.CompletedProcess[bytes]:
    """Run one byte-preserving Git read with pre-buffer record and byte bounds."""

    if max_records < 1 or max_stdout_bytes < 1 or timeout_seconds < 1:
        raise ValueError("bounded raw Git probe limits must be positive")
    command = [
        "git",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        *arguments,
    ]
    process = subprocess.Popen(
        command,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=operator._git_environment(),
    )
    assert process.stdout is not None
    output = bytearray()
    record_count = 0
    deadline = time.monotonic() + timeout_seconds
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError("bounded raw Git probe timed out")
            ready, _, _ = select.select([process.stdout], [], [], remaining)
            if not ready:
                raise RuntimeError("bounded raw Git probe timed out")
            chunk = os.read(process.stdout.fileno(), 64 * 1024)
            if not chunk:
                break
            output.extend(chunk)
            record_count += chunk.count(b"\0")
            if record_count > max_records:
                raise RuntimeError("bounded raw Git probe record limit exceeded")
            if len(output) > max_stdout_bytes:
                raise RuntimeError("bounded raw Git probe byte limit exceeded")
        remaining = max(0.001, deadline - time.monotonic())
        returncode = process.wait(timeout=remaining)
        return subprocess.CompletedProcess(
            command,
            returncode,
            bytes(output),
            b"",
        )
    except Exception:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
        raise
    finally:
        process.stdout.close()


def _effect_observed(output: dict[str, Any]) -> bool:
    post = output.get("post_state")
    return bool(
        isinstance(post, dict)
        and (
            post.get("target_registered") is True
            or post.get("target_path_exists") is True
            or isinstance(post.get("branch_ref_head"), str)
        )
    )


@contextmanager
def _continuation_lifecycle_guard(timeout_seconds: float) -> Iterator[None]:
    """Exclude managed checkout-registry and lifecycle writers through authorization."""

    if timeout_seconds <= 0:
        raise RuntimeError("managed worktree continuation preimage deadline exceeded")
    guard_deadline = time.monotonic() + timeout_seconds
    # Lock order is checkout operation lock -> lifecycle DB transaction. All
    # supported Grabowski worktree-admin mutations use the same operation lock,
    # so registry uniqueness stays stable through the guarded yield.
    remaining = guard_deadline - time.monotonic()
    if remaining <= 0:
        raise RuntimeError("managed worktree continuation preimage deadline exceeded")
    with checkouts._operation_lock(deadline_monotonic=guard_deadline):
        connection = checkouts._database()
        try:
            remaining = guard_deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError("managed worktree continuation preimage deadline exceeded")
            timeout_ms = max(1, min(10_000, int(remaining * 1000)))
            connection.execute(f"PRAGMA busy_timeout={timeout_ms}")
            connection.execute("BEGIN IMMEDIATE")
            if time.monotonic() >= guard_deadline:
                raise RuntimeError("managed worktree continuation preimage deadline exceeded")
            yield
        finally:
            if connection.in_transaction:
                connection.rollback()
            connection.close()


@contextmanager
def _continuation_authorization_guard(
    continuation_preimage: dict[str, Any] | None,
    *,
    timeout_seconds: float = CONTINUATION_AUTHORIZATION_TIMEOUT_SECONDS,
) -> Iterator[None]:
    """Revalidate lifecycle and effective Git worktree through authorization."""

    if continuation_preimage is None:
        yield
        return
    checkout_key = continuation_preimage.get("checkout_key")
    checkout_path = continuation_preimage.get("checkout_path")
    expected_lifecycle_sha256 = continuation_preimage.get("lifecycle_sha256")
    expected_retention_until_unix = continuation_preimage.get(
        "lifecycle_retention_until_unix"
    )
    expected_branch_preimage_sha256 = continuation_preimage.get(
        "branch_preimage_sha256"
    )
    expected_index_sha256 = continuation_preimage.get("index_sha256")
    expected_tracked_worktree_sha256 = continuation_preimage.get(
        "tracked_worktree_sha256"
    )
    expected_untracked_preimage_sha256 = continuation_preimage.get(
        "untracked_preimage_sha256"
    )
    expected_untracked_worktree_sha256 = continuation_preimage.get(
        "untracked_worktree_sha256"
    )
    expected_untracked_count = continuation_preimage.get("untracked_count")
    expected_registered_git_dir = continuation_preimage.get("registered_git_dir")
    expected_hashes = (
        expected_branch_preimage_sha256,
        expected_index_sha256,
        expected_tracked_worktree_sha256,
        expected_untracked_preimage_sha256,
        expected_untracked_worktree_sha256,
    )
    if (
        not isinstance(checkout_key, str)
        or not isinstance(checkout_path, str)
        or not checkout_path
        or not Path(checkout_path).is_absolute()
        or not isinstance(expected_lifecycle_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", expected_lifecycle_sha256) is None
        or any(
            not isinstance(value, str)
            or re.fullmatch(r"[0-9a-f]{64}", value) is None
            for value in expected_hashes
        )
        or isinstance(expected_untracked_count, bool)
        or not isinstance(expected_untracked_count, int)
        or expected_untracked_count < 0
        or not isinstance(expected_registered_git_dir, dict)
        or not isinstance(expected_registered_git_dir.get("path"), str)
        or not isinstance(expected_registered_git_dir.get("device"), int)
        or not isinstance(expected_registered_git_dir.get("inode"), int)
        or isinstance(expected_retention_until_unix, bool)
        or not isinstance(expected_retention_until_unix, int)
    ):
        raise RuntimeError(
            "managed worktree continuation authorization evidence is invalid"
        )
    authorization_deadline = time.monotonic() + timeout_seconds

    def remaining_authorization_seconds() -> float:
        remaining = authorization_deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError(
                "managed worktree continuation authorization deadline exceeded"
            )
        return remaining

    def authorization_probe(
        cwd: Path, argv: list[str]
    ) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [
                "git",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.fsmonitor=false",
                *argv,
            ],
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=remaining_authorization_seconds(),
            env=operator._git_environment(),
        )

    def authorization_index_probe(
        cwd: Path, argv: list[str]
    ) -> subprocess.CompletedProcess[bytes]:
        return _bounded_raw_nul_git_probe(
            cwd,
            argv,
            max_records=100_000,
            max_stdout_bytes=32 * 1024 * 1024,
            timeout_seconds=remaining_authorization_seconds(),
        )

    def authorization_untracked_probe(
        cwd: Path, argv: list[str]
    ) -> subprocess.CompletedProcess[bytes]:
        return _bounded_raw_nul_git_probe(
            cwd,
            argv,
            max_records=100,
            max_stdout_bytes=512 * 1024,
            timeout_seconds=remaining_authorization_seconds(),
        )

    with _continuation_lifecycle_guard(remaining_authorization_seconds()):
        lifecycle = checkouts._strict_lifecycle_binding(checkout_key)
        if (
            not isinstance(lifecycle, dict)
            or _sha(lifecycle) != expected_lifecycle_sha256
        ):
            raise RuntimeError(
                "managed worktree continuation lifecycle authority changed before authorization"
            )
        retention_until_unix = lifecycle.get("retention_until_unix")
        if (
            retention_until_unix != expected_retention_until_unix
            or retention_until_unix <= int(time.time())
        ):
            raise RuntimeError(
                "managed worktree continuation lifecycle retention expired before authorization"
            )
        checkout = Path(checkout_path)
        try:
            git_preimage._require_effective_git_toplevel(
                checkout,
                authorization_probe,
                deadline_monotonic=authorization_deadline,
            )
        except Exception as exc:
            raise RuntimeError(
                "managed worktree continuation effective Git worktree changed before authorization"
            ) from exc
        try:
            current_branch_preimage = git_preimage.capture_branch_preimage(
                checkout,
                authorization_probe,
                require_attached=True,
                index_probe=authorization_index_probe,
                max_tracked_paths=CONTINUATION_TRACKED_PATH_LIMIT,
                max_tracked_bytes=1024 * 1024 * 1024,
                deadline_monotonic=authorization_deadline,
                reject_gitlinks=True,
            )
            current_untracked_preimage = git_preimage.capture_untracked_preimage(
                checkout,
                authorization_untracked_probe,
                max_paths=100,
                max_total_bytes=256 * 1024 * 1024,
                deadline_monotonic=authorization_deadline,
            )
            index_flags = authorization_index_probe(
                checkout, ["ls-files", "-v", "-z"]
            )
            if index_flags.returncode != 0:
                raise RuntimeError(
                    "managed worktree continuation index flags could not be revalidated"
                )
            index_flag_entries = [
                entry for entry in index_flags.stdout.split(b"\0") if entry
            ]
            index_flag_tags = [
                chr(entry[0]) for entry in index_flag_entries if entry
            ]
            if any(tag.islower() for tag in index_flag_tags):
                raise RuntimeError(
                    "managed worktree continuation has assume-unchanged index entries before authorization"
                )
            if any(tag.upper() == "S" for tag in index_flag_tags):
                raise RuntimeError(
                    "managed worktree continuation has skip-worktree index entries before authorization"
                )
            current_physical = current_branch_preimage.get("physical_checkout")
            current_common_dir = (
                current_physical.get("common_dir")
                if isinstance(current_physical, dict)
                else None
            )
            current_common_path = (
                current_common_dir.get("path")
                if isinstance(current_common_dir, dict)
                else None
            )
            if not isinstance(current_common_path, str):
                raise RuntimeError(
                    "managed worktree continuation physical common directory is invalid before authorization"
                )
            current_registered_git_dir = (
                physical_checkout.capture_registered_linked_worktree_git_dir(
                    current_common_path, checkout
                )
            )
            git_preimage._require_effective_git_toplevel(
                checkout,
                authorization_probe,
                deadline_monotonic=authorization_deadline,
            )
        except Exception as exc:
            raise RuntimeError(
                "managed worktree continuation Git state could not be revalidated before authorization"
            ) from exc
        if current_registered_git_dir != expected_registered_git_dir:
            raise RuntimeError(
                "managed worktree continuation registered Git directory changed before authorization"
            )
        current_git_state = (
            current_branch_preimage.get("preimage_sha256"),
            current_branch_preimage.get("index_sha256"),
            current_branch_preimage.get("worktree_sha256"),
            current_untracked_preimage.get("preimage_sha256"),
            current_untracked_preimage.get("worktree_sha256"),
            current_untracked_preimage.get("count"),
        )
        expected_git_state = (
            expected_branch_preimage_sha256,
            expected_index_sha256,
            expected_tracked_worktree_sha256,
            expected_untracked_preimage_sha256,
            expected_untracked_worktree_sha256,
            expected_untracked_count,
        )
        if current_git_state != expected_git_state:
            raise RuntimeError(
                "managed worktree continuation Git state changed before authorization"
            )
        try:
            physical_checkout.verify_physical_checkout_identity(current_physical)
        except Exception as exc:
            raise RuntimeError(
                "managed worktree continuation physical checkout changed before authorization"
            ) from exc
        remaining_authorization_seconds()
        if retention_until_unix <= int(time.time()):
            raise RuntimeError(
                "managed worktree continuation lifecycle retention expired before authorization"
            )
        remaining_authorization_seconds()
        yield


def _resumable_checkout(existing: dict[str, Any]) -> bool:
    return existing.get("state") == "ready" or (
        existing.get("state") == "blocked"
        and (
            existing.get("error_class") == "WORKTREE_CONTINUATION_CONFLICT"
            or (
                existing.get("leases_acquired") is False
                and (existing.get("acquisition") or {}).get("state") == "failed"
            )
        )
    )


def _continuation_preimage(
    existing: dict[str, Any] | None,
    inputs: dict[str, Any],
    lifecycle_source: dict[str, str],
    runner: Callable[[Path, list[str]], dict[str, Any]],
) -> dict[str, Any] | None:
    """Bind live Git state when resuming an already prepared managed work lane."""

    if not isinstance(existing, dict) or not _resumable_checkout(existing):
        return None
    prior = existing.get("worktree_receipt")
    if not isinstance(prior, dict) or prior.get("result_state") not in SUCCESS_STATES:
        return None
    prior_lifecycle = prior.get("lifecycle")
    if not isinstance(prior_lifecycle, dict):
        return None
    prior_physical = prior_lifecycle.get("physical_checkout")
    if not isinstance(prior_physical, dict):
        raise RuntimeError(
            "managed worktree continuation lacks ensure-time physical identity"
        )

    target = Path(inputs["target_path"])
    repo = Path(inputs["repo"])
    _top_level, registered_common_dir, record = checkouts._worktree_for_path(repo, target)
    checkouts._require_linked(record)
    checkout_key = record.get("checkout_key")
    if not isinstance(checkout_key, str) or checkout_key != prior_lifecycle.get("checkout_key"):
        raise RuntimeError("managed worktree continuation checkout identity drifted")
    try:
        # The durable ensure receipt may predate a mount namespace change.
        # Reanchor only here; every subsequent snapshot and authorization
        # uses this fresh, exact physical identity and registered Git directory.
        expected_physical = _verify_lane_physical_continuity(existing, prior_physical)
    except Exception as exc:
        raise RuntimeError(
            "managed worktree continuation differs from ensure-time physical identity"
        ) from exc
    physical_common = expected_physical.get("common_dir")
    if (
        not isinstance(physical_common, dict)
        or physical_common.get("path") != str(registered_common_dir)
    ):
        raise RuntimeError(
            "managed worktree continuation ensure-time identity is not bound to the registered Git common directory"
        )
    try:
        current_registered_git_dir = (
            physical_checkout.capture_registered_linked_worktree_git_dir(
                registered_common_dir, target
            )
        )
    except Exception as exc:
        raise RuntimeError(
            "managed worktree continuation registered Git directory could not be resolved"
        ) from exc
    if current_registered_git_dir != expected_physical.get("git_dir"):
        raise RuntimeError(
            "managed worktree continuation registered Git directory drifted"
        )

    expected_lifecycle = {
        "checkout_path": str(target),
        "owner_id": inputs["lease_owner_id"],
        "source": lifecycle_source,
        "artifact_class": inputs["artifact_class"],
        "phase": "active",
        "expected_branch": inputs["branch"],
    }
    if record.get("branch") != inputs["branch"] or record.get("detached"):
        raise RuntimeError("managed worktree continuation branch identity drifted")

    snapshot_deadline = time.monotonic() + CONTINUATION_SNAPSHOT_TIMEOUT_SECONDS

    def remaining_snapshot_seconds() -> float:
        remaining = snapshot_deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("managed worktree continuation preimage deadline exceeded")
        return remaining

    def capture_lifecycle() -> dict[str, Any]:
        remaining_snapshot_seconds()
        lifecycle = checkouts._strict_lifecycle_binding(checkout_key)
        remaining_snapshot_seconds()
        if not isinstance(lifecycle, dict) or any(
            lifecycle.get(field) != value
            for field, value in expected_lifecycle.items()
        ):
            raise RuntimeError(
                "managed worktree continuation lifecycle authority drifted"
            )
        prior_head = lifecycle.get("expected_head")
        if not isinstance(prior_head, str) or SHA40_RE.fullmatch(prior_head) is None:
            raise RuntimeError(
                "managed worktree continuation prior HEAD evidence is invalid"
            )
        require_active_lifecycle_retention(lifecycle)
        return lifecycle

    def require_active_lifecycle_retention(lifecycle: dict[str, Any]) -> int:
        retention_until_unix = lifecycle.get("retention_until_unix")
        if (
            isinstance(retention_until_unix, bool)
            or not isinstance(retention_until_unix, int)
        ):
            raise RuntimeError(
                "managed worktree continuation lifecycle retention evidence is invalid"
            )
        if retention_until_unix <= int(time.time()):
            raise RuntimeError(
                "managed worktree continuation lifecycle retention expired"
            )
        return retention_until_unix

    def raw_probe(cwd: Path, argv: list[str]) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", *argv],
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=remaining_snapshot_seconds(),
            env=operator._git_environment(),
        )

    def bounded_tracked_index_probe(
        cwd: Path, argv: list[str]
    ) -> subprocess.CompletedProcess[bytes]:
        return _bounded_raw_nul_git_probe(
            cwd,
            argv,
            max_records=100_000,
            max_stdout_bytes=32 * 1024 * 1024,
            timeout_seconds=remaining_snapshot_seconds(),
        )

    def bounded_untracked_probe(
        cwd: Path, argv: list[str]
    ) -> subprocess.CompletedProcess[bytes]:
        return _bounded_raw_nul_git_probe(
            cwd,
            argv,
            max_records=100,
            max_stdout_bytes=512 * 1024,
            timeout_seconds=remaining_snapshot_seconds(),
        )

    def snapshot_runner(arguments: list[str]) -> dict[str, Any]:
        timeout_seconds = remaining_snapshot_seconds()
        if runner is _git_runner:
            if arguments[0] == "status" or arguments == ["ls-files", "-v", "-z"]:
                # These complete observations can exceed the display-oriented
                # text runner's output cap. Keep the existing shared deadline
                # and byte/record bounds; the exact worktree/index digests are
                # still established by the separately bracketed raw preimage.
                raw = bounded_tracked_index_probe(target, arguments)
                if arguments[0] == "ls-files" and raw.stdout and not raw.stdout.endswith(b"\0"):
                    raise RuntimeError("managed worktree continuation index flag readback incomplete")
                result = {
                    "returncode": raw.returncode,
                    "stdout": raw.stdout.decode("utf-8", errors="backslashreplace"),
                }
            else:
                result = _git_runner(
                    target,
                    arguments,
                    timeout_seconds=timeout_seconds,
                )
        else:
            result = runner(target, arguments)
        remaining_snapshot_seconds()
        return result

    def capture_snapshot() -> dict[str, Any]:
        lifecycle = capture_lifecycle()
        prior_head = lifecycle["expected_head"]
        status = snapshot_runner(
            ["status", "--short", "--branch", "--untracked-files=normal"]
        )
        head = snapshot_runner(["rev-parse", "--verify", "HEAD^{commit}"])
        tracked_index = snapshot_runner(["diff-index", "--quiet", "HEAD", "--"])
        tracked_files = snapshot_runner(["diff-files", "--quiet", "--"])
        index_flags = snapshot_runner(["ls-files", "-v", "-z"])
        preimage_reads = (status, head, index_flags)
        if any(result.get("returncode") != 0 for result in preimage_reads):
            raise RuntimeError("managed worktree continuation Git readback failed")
        if (
            tracked_index.get("returncode") not in (0, 1)
            or tracked_files.get("returncode") not in (0, 1)
        ):
            raise RuntimeError("managed worktree continuation tracked state readback failed")
        if any(
            result.get("stdout_truncated") is True
            or result.get("stderr_truncated") is True
            for result in preimage_reads
        ):
            raise RuntimeError("managed worktree continuation Git readback was truncated")

        status_lines = [
            line for line in str(status.get("stdout") or "").splitlines() if line
        ]
        status_entries = status_lines[1:] if status_lines else []
        head_sha = str(head.get("stdout") or "").strip().lower()
        if SHA40_RE.fullmatch(head_sha) is None:
            raise RuntimeError("managed worktree continuation HEAD is invalid")

        try:
            branch_preimage = git_preimage.capture_branch_preimage(
                target,
                raw_probe,
                require_attached=True,
                index_probe=bounded_tracked_index_probe,
                max_tracked_paths=CONTINUATION_TRACKED_PATH_LIMIT,
                max_tracked_bytes=1024 * 1024 * 1024,
                deadline_monotonic=snapshot_deadline,
                reject_gitlinks=True,
            )
        except Exception as exc:
            raise RuntimeError(
                "managed worktree continuation raw Git preimage capture failed"
            ) from exc
        branch_physical = branch_preimage.get("physical_checkout")
        if (
            not isinstance(branch_physical, dict)
            or branch_physical.get("physical_identity_sha256")
            != expected_physical.get("physical_identity_sha256")
        ):
            raise RuntimeError("managed worktree continuation physical identity drifted")
        if branch_preimage.get("branch") != inputs["branch"]:
            raise RuntimeError("managed worktree continuation raw branch identity drifted")
        if branch_preimage.get("head") != head_sha:
            raise RuntimeError("managed worktree continuation raw HEAD identity drifted")
        if branch_preimage.get("operation_refs"):
            raise RuntimeError("managed worktree continuation has in-progress Git operation")

        index_entries = [
            entry for entry in str(index_flags.get("stdout") or "").split("\0") if entry
        ]
        tags = [entry[0] for entry in index_entries]
        if any(tag.islower() for tag in tags):
            raise RuntimeError(
                "managed worktree continuation has assume-unchanged index entries"
            )
        if any(tag.upper() == "S" for tag in tags):
            raise RuntimeError(
                "managed worktree continuation has skip-worktree index entries"
            )

        ancestry = raw_probe(
            target,
            [
                "--no-replace-objects",
                "merge-base",
                "--is-ancestor",
                prior_head,
                head_sha,
            ],
        )
        if ancestry.returncode != 0:
            raise RuntimeError(
                "managed worktree continuation HEAD is not a descendant of ensure"
            )
        try:
            untracked_preimage = git_preimage.capture_untracked_preimage(
                target,
                bounded_untracked_probe,
                max_paths=100,
                max_total_bytes=256 * 1024 * 1024,
                deadline_monotonic=snapshot_deadline,
            )
        except Exception as exc:
            raise RuntimeError(
                "managed worktree continuation untracked preimage capture failed"
            ) from exc
        try:
            git_preimage._require_effective_git_toplevel(
                target,
                raw_probe,
                deadline_monotonic=snapshot_deadline,
            )
        except Exception as exc:
            raise RuntimeError(
                "managed worktree continuation effective Git worktree changed after untracked capture"
            ) from exc
        remaining_snapshot_seconds()
        try:
            snapshot_registered_git_dir = (
                physical_checkout.capture_registered_linked_worktree_git_dir(
                    registered_common_dir, target
                )
            )
        except Exception as exc:
            raise RuntimeError(
                "managed worktree continuation registered Git directory changed during snapshot"
            ) from exc
        remaining_snapshot_seconds()
        if snapshot_registered_git_dir != expected_physical.get("git_dir"):
            raise RuntimeError(
                "managed worktree continuation registered Git directory changed during snapshot"
            )
        remaining_snapshot_seconds()
        try:
            snapshot_physical = (
                physical_checkout.verify_physical_checkout_identity(
                    expected_physical
                )
            )
        except Exception as exc:
            raise RuntimeError(
                "managed worktree continuation physical identity changed during preimage capture"
            ) from exc
        remaining_snapshot_seconds()

        return {
            "lifecycle": lifecycle,
            "lifecycle_sha256": _sha(lifecycle),
            "head": head_sha,
            "status_header": status_lines[0] if status_lines else "",
            "status_entries": status_entries[:100],
            "branch_preimage_sha256": branch_preimage["preimage_sha256"],
            "index_sha256": branch_preimage["index_sha256"],
            "tracked_worktree_sha256": branch_preimage["worktree_sha256"],
            "tracked_index_dirty": tracked_index.get("returncode") == 1,
            "tracked_worktree_dirty": tracked_files.get("returncode") == 1,
            "untracked_preimage_sha256": untracked_preimage["preimage_sha256"],
            "untracked_worktree_sha256": untracked_preimage["worktree_sha256"],
            "untracked_count": untracked_preimage["count"],
            "registered_git_dir": snapshot_registered_git_dir,
            "physical_identity_sha256": snapshot_physical[
                "physical_identity_sha256"
            ],
        }

    first_snapshot = capture_snapshot()
    with _continuation_lifecycle_guard(remaining_snapshot_seconds()):
        stable_snapshot = capture_snapshot()
        authority_fields = (
            "head",
            "branch_preimage_sha256",
            "index_sha256",
            "tracked_worktree_sha256",
            "tracked_index_dirty",
            "tracked_worktree_dirty",
            "untracked_preimage_sha256",
            "untracked_worktree_sha256",
            "untracked_count",
            "registered_git_dir",
            "physical_identity_sha256",
        )
        if any(
            first_snapshot[field] != stable_snapshot[field]
            for field in authority_fields
        ):
            raise RuntimeError(
                "managed worktree continuation Git state changed during stable readback"
            )

        if first_snapshot["lifecycle_sha256"] != stable_snapshot["lifecycle_sha256"]:
            raise RuntimeError(
                "managed worktree continuation lifecycle authority changed during stable readback"
            )

        stable_retention_until_unix = require_active_lifecycle_retention(
            stable_snapshot["lifecycle"]
        )
        material = {
            "schema_version": 1,
            "kind": "grabowski.work_lane_continuation_preimage",
            "lane_id": inputs["lane_id"],
            "checkout_key": checkout_key,
            "checkout_path": str(target),
            "physical_identity_sha256": expected_physical["physical_identity_sha256"],
            "branch": inputs["branch"],
            "head": stable_snapshot["head"],
            "ensure_head": stable_snapshot["lifecycle"]["expected_head"],
            "dirty": bool(stable_snapshot["status_entries"]),
            "status_header": stable_snapshot["status_header"],
            "status_entries": stable_snapshot["status_entries"],
            "branch_preimage_sha256": stable_snapshot["branch_preimage_sha256"],
            "index_sha256": stable_snapshot["index_sha256"],
            "tracked_worktree_sha256": stable_snapshot["tracked_worktree_sha256"],
            "tracked_index_dirty": stable_snapshot["tracked_index_dirty"],
            "tracked_worktree_dirty": stable_snapshot["tracked_worktree_dirty"],
            "untracked_preimage_sha256": stable_snapshot["untracked_preimage_sha256"],
            "untracked_worktree_sha256": stable_snapshot["untracked_worktree_sha256"],
            "untracked_count": stable_snapshot["untracked_count"],
            "registered_git_dir": stable_snapshot["registered_git_dir"],
            "prior_worktree_receipt_sha256": prior.get("durable_receipt_sha256"),
            "lifecycle_sha256": stable_snapshot["lifecycle_sha256"],
            "lifecycle_retention_until_unix": stable_retention_until_unix,
            "lifecycle_updated_at_unix": stable_snapshot["lifecycle"].get(
                "updated_at_unix"
            ),
        }
        result = {**material, "preimage_sha256": _sha(material)}
        require_active_lifecycle_retention(stable_snapshot["lifecycle"])
        return result


def _normalize_lane_resource_keys(values: list[str]) -> list[str]:
    """Normalize a bounded whole-lane manifest; atomic resource calls stay <=64."""
    # Raw input stays finite, but the lease limit applies after deduplication.
    if not isinstance(values, list) or len(values) > MAX_TERMINAL_OWNER_LEASES * 2:
        raise ValueError("Work Lane raw resource_keys exceed bounded input")
    normalized = sorted({resources.normalize_resource_key(key) for key in values})
    if not normalized:
        raise ValueError("at least one resource key is required")
    if len(normalized) > MAX_TERMINAL_OWNER_LEASES:
        raise ValueError("Work Lane normalized resource_keys exceed bounded manifest")
    return normalized


def _resource_acquisition_plan(resource_keys: list[str]) -> list[dict[str, Any]]:
    keys = _normalize_lane_resource_keys(resource_keys)
    bureau_keys = resources.bureau_leases.bureau_resource_keys(keys)
    if (
        not isinstance(bureau_keys, list)
        or any(not isinstance(key, str) for key in bureau_keys)
        or len(set(bureau_keys)) != len(bureau_keys)
        or not set(bureau_keys).issubset(keys)
    ):
        raise RuntimeError("Bureau resource classification returned an invalid partition")
    bureau_keys = sorted(bureau_keys)
    bureau_key_set = set(bureau_keys)
    standard_keys = [key for key in keys if key not in bureau_key_set]
    # Repository cardinality is global to the Work Lane. Without this
    # guard separate 64-key groups could each grant one repository authority.
    if sum(key.startswith("repo:") for key in standard_keys) > 1:
        raise ValueError("repository leases must be acquired one repository at a time")
    # Bureau gate combinations are one indivisible contract.  Splitting them
    # could separate mutually exclusive merge and worktree-admin authorities.
    if len(bureau_keys) > MAX_RESOURCE_RELEASE_BATCH:
        raise ValueError("Bureau partition exceeds the single atomic 64-key contract")
    plan: list[dict[str, Any]] = []
    if bureau_keys:
        plan.append({"contract_group": "bureau", "resource_keys": bureau_keys})
    # Standard resources may be grouped only under the same bounded lane owner;
    # all verified receipts are required before any worktree/writer effect.
    for offset in range(0, len(standard_keys), MAX_RESOURCE_RELEASE_BATCH):
        plan.append({
            "contract_group": "standard",
            "resource_keys": standard_keys[offset:offset + MAX_RESOURCE_RELEASE_BATCH],
        })
    return plan


def _lease_snapshot(lease: Any, *, owner_id: str) -> dict[str, Any]:
    if not isinstance(lease, dict) or not resources.LEASE_SNAPSHOT_KEYS.issubset(lease):
        raise LeaseAcquisitionOutcomeUnknown("acquisition lease snapshot is malformed")
    snapshot = {
        key: lease[key] for key in sorted(resources.LEASE_SNAPSHOT_KEYS)
    }
    if snapshot["owner_id"] != owner_id:
        raise LeaseAcquisitionOutcomeUnknown(
            "acquisition lease snapshot is owned by another owner"
        )
    for key in ("acquired_at_unix", "updated_at_unix", "expires_at_unix"):
        if type(snapshot[key]) is not int:
            raise LeaseAcquisitionOutcomeUnknown(
                f"acquisition lease {key} is invalid"
            )
    if not (
        snapshot["acquired_at_unix"]
        <= snapshot["updated_at_unix"]
        < snapshot["expires_at_unix"]
    ):
        raise LeaseAcquisitionOutcomeUnknown(
            "acquisition lease timestamps are inconsistent"
        )
    metadata_sha256 = snapshot["metadata_sha256"]
    if (
        not isinstance(metadata_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", metadata_sha256) is None
    ):
        raise LeaseAcquisitionOutcomeUnknown(
            "acquisition lease metadata SHA-256 is invalid"
        )
    return snapshot


def _acquisition_evidence(
    group: dict[str, Any], receipt: Any, *, owner_id: str
) -> dict[str, Any]:
    if not isinstance(receipt, dict) or receipt.get("owner_id") != owner_id:
        raise LeaseAcquisitionOutcomeUnknown(
            "resource acquisition omitted the expected owner identity"
        )
    leases = receipt.get("leases")
    if not isinstance(leases, list):
        raise LeaseAcquisitionOutcomeUnknown(
            "resource acquisition omitted exact lease evidence"
        )
    snapshots = [_lease_snapshot(lease, owner_id=owner_id) for lease in leases]
    snapshots.sort(key=lambda item: item["resource_key"])
    expected_keys = list(group["resource_keys"])
    if [item["resource_key"] for item in snapshots] != expected_keys:
        raise LeaseAcquisitionOutcomeUnknown(
            "resource acquisition lease evidence does not match its contract group"
        )
    preserved = receipt.get("preserved")
    if (
        not isinstance(preserved, list)
        or any(not isinstance(key, str) for key in preserved)
        or len(set(preserved)) != len(preserved)
        or not set(preserved).issubset(expected_keys)
    ):
        raise LeaseAcquisitionOutcomeUnknown(
            "resource acquisition preserved-set evidence is invalid"
        )
    contract_group = group["contract_group"]
    bureau_contract = receipt.get("bureau_contract")
    if contract_group == "bureau" and not isinstance(bureau_contract, dict):
        raise LeaseAcquisitionOutcomeUnknown(
            "Bureau resource acquisition omitted its contract evidence"
        )
    if contract_group == "standard" and bureau_contract is not None:
        raise LeaseAcquisitionOutcomeUnknown(
            "standard resource acquisition returned a Bureau contract"
        )
    preserved_set = set(preserved)
    return {
        "contract_group": contract_group,
        "resource_keys": expected_keys,
        "receipt": receipt,
        "attempt_lease_snapshots": [
            snapshot
            for snapshot in snapshots
            if snapshot["resource_key"] not in preserved_set
        ],
    }


def _acquisition_bundle(
    owner_id: str,
    plan: list[dict[str, Any]],
    acquisitions: list[dict[str, Any]],
) -> dict[str, Any]:
    if len(plan) == 1 and len(acquisitions) == 1:
        return acquisitions[0]["receipt"]
    return {
        "schema_version": 1,
        "kind": "grabowski.work_lane.lease_bundle",
        "owner_id": owner_id,
        "leases": [
            lease
            for acquisition in acquisitions
            for lease in acquisition["receipt"]["leases"]
        ],
        "preserved": sorted(
            {
                key
                for acquisition in acquisitions
                for key in acquisition["receipt"]["preserved"]
            }
        ),
        "reclaimed": [
            reclaimed
            for acquisition in acquisitions
            for reclaimed in acquisition["receipt"].get("reclaimed", [])
        ],
        "acquisitions": [acquisition["receipt"] for acquisition in acquisitions],
        "resource_classes": {
            group: sorted(
                key for acquisition in acquisitions
                if acquisition["contract_group"] == group
                for key in acquisition["resource_keys"]
            )
            for group in ("bureau", "standard")
            if any(acquisition["contract_group"] == group for acquisition in acquisitions)
        },
    }


def _group_evidence_fields(
    plan: list[dict[str, Any]], acquisitions: list[dict[str, Any]]
) -> dict[str, Any]:
    if len(plan) == 1:
        return {}
    return {
        "acquisition_plan": plan,
        "lease_acquisition_groups": acquisitions,
    }


@contextmanager
def _native_owner_inventory_pagination_guard(
    inventory_fn: Callable[..., Any],
) -> Iterator[Callable[..., Any]]:
    """Observe owner pages in the existing coherent ResourceStore WAL snapshot.

    A native transaction pins one image across pages, and its WAL/SHM source
    checks are shared with the existing ResourceStore reader. A proc-fd URI
    does NOT make SQLite sidecars follow the pinned database inode, so do not
    maintain a second, misleading /proc/self/fd based authority contract.
    As in ResourceStore, an actively hostile same-UID path swap is outside
    the snapshot's trust boundary.
    """
    if inventory_fn is not resources.list_resources:
        # Test-injected inventories retain their own pagination contract.
        yield inventory_fn
        return

    # Multi-batch acquisitions already occurred: a subsequent kill switch
    # must stop all further effects before opening an observer.
    operator._require_operator_mutation("resource_lease")
    try:
        with resources._resource_readonly_snapshot() as observer:
            initial_version = observer.execute("PRAGMA data_version").fetchone()
            if initial_version is None or type(initial_version[0]) is not int:
                raise LeaseAcquisitionOutcomeUnknown(
                    "lease inventory revision cannot be established"
                )
            observed_at_unix = resources._now()

            def pinned_page(
                *, owner_id: str, include_expired: bool, limit: int,
                start_after_key: str | None = None,
            ) -> list[dict[str, Any]]:
                if (
                    include_expired is not False
                    or type(limit) is not int
                    or not 1 <= limit <= MAX_OWNER_LEASE_LIST_PAGE
                    or (start_after_key is not None and (
                        not isinstance(start_after_key, str)
                        or not start_after_key
                        or "\x00" in start_after_key
                        or len(start_after_key.encode("utf-8")) > 8192
                    ))
                ):
                    raise LeaseAcquisitionOutcomeUnknown(
                        "lease inventory page contract is invalid"
                    )
                args: list[Any] = [resources._owner(owner_id), observed_at_unix]
                where = (
                    "owner_id=? AND typeof(expires_at_unix)='integer' "
                    "AND expires_at_unix>?"
                )
                if start_after_key is not None:
                    where += " AND resource_key>?"
                    args.append(start_after_key)
                args.append(limit)
                rows = observer.execute(
                    f"SELECT * FROM leases WHERE {where} ORDER BY resource_key LIMIT ?",
                    args,
                ).fetchall()
                return [resources._public(row) for row in rows]

            yield pinned_page
            # A read transaction masks external data_version increments until
            # it ends. Compare AFTER ending it, or a concurrent lease reacquire
            # can masquerade as an unchanged multi-page inventory.
            if observer.in_transaction:
                observer.execute("COMMIT")
            final_version = observer.execute("PRAGMA data_version").fetchone()
            if (
                final_version is None
                or type(final_version[0]) is not int
                or final_version[0] != initial_version[0]
            ):
                raise LeaseAcquisitionOutcomeUnknown(
                    "lease inventory changed during pagination"
                )
    except (sqlite3.Error, OSError, RuntimeError, ValueError) as exc:
        if isinstance(exc, LeaseAcquisitionOutcomeUnknown):
            raise
        # Once any lease was acquired, ambiguous data or source failures may
        # never be reported as a definite safe-to-retry acquisition failure.
        raise LeaseAcquisitionOutcomeUnknown(
            "lease inventory native snapshot unavailable"
        ) from exc


def _verify_multibatch_live_lease_generations(
    *, owner_id: str, required_keys: list[str],
    acquisitions: list[dict[str, Any]], inventory_fn: Callable[..., Any],
) -> None:
    """Prove every acquired lease remains current before delegated effects."""
    expected: dict[str, dict[str, Any]] = {}
    for group in acquisitions:
        for row in group["receipt"]["leases"]:
            snapshot = _lease_snapshot(row, owner_id=owner_id)
            key = snapshot["resource_key"]
            if key in expected:
                raise LeaseAcquisitionOutcomeUnknown("duplicate lease in batch receipts")
            expected[key] = snapshot
    if sorted(expected) != required_keys:
        raise LeaseAcquisitionOutcomeUnknown("multi-batch lease receipts are incomplete")
    with _native_owner_inventory_pagination_guard(inventory_fn) as read_page:
        observed: dict[str, dict[str, Any]] = {}
        start_after_key: str | None = None
        while True:
            remaining = MAX_TERMINAL_OWNER_OBSERVED_LEASES - len(observed)
            # Probe one extra row at the hard owner bound: exactly 4096 valid
            # generations are allowed, but a truncated 4097th must fail closed.
            limit = min(MAX_OWNER_LEASE_LIST_PAGE, max(1, remaining))
            kwargs: dict[str, Any] = {
                "owner_id": owner_id, "include_expired": False, "limit": limit,
            }
            if start_after_key is not None:
                kwargs["start_after_key"] = start_after_key
            page = read_page(**kwargs)
            if not isinstance(page, list) or len(page) > limit:
                raise LeaseAcquisitionOutcomeUnknown("live owner lease page is invalid")
            if remaining == 0:
                if page:
                    raise LeaseAcquisitionOutcomeUnknown(
                        "live owner lease inventory exceeds bounded view"
                    )
                break
            page_snapshots = sorted(
                (_lease_snapshot(row, owner_id=owner_id) for row in page),
                key=lambda item: item["resource_key"],
            )
            for snapshot in page_snapshots:
                key = snapshot["resource_key"]
                if (start_after_key is not None and key <= start_after_key) or key in observed:
                    raise LeaseAcquisitionOutcomeUnknown(
                        "live owner lease inventory contains duplicate or unordered keys"
                    )
                observed[key] = snapshot
                start_after_key = key
            if len(page) < limit:
                break
        now = int(time.time())
        for key, snapshot in expected.items():
            if (
                observed.get(key) != snapshot
                or snapshot["expires_at_unix"] <= now + 30
            ):
                raise LeaseAcquisitionOutcomeUnknown(
                    "multi-batch lease missing, changed, or too near expiry"
                )


def _definite_acquisition_failure(exc: Exception) -> bool:
    return isinstance(
        exc,
        (
            ValueError,
            PermissionError,
            resources.ResourceConflict,
            resources.bureau_leases.BureauLeaseContractError,
            work_admission.WorkAdmissionBlocked,
        ),
    )


def _verified_release_receipt(
    receipt: Any,
    *,
    owner_id: str,
    expected_leases: list[dict[str, Any]],
) -> dict[str, Any]:
    if (
        not isinstance(receipt, dict)
        or receipt.get("owner_id") != owner_id
        or receipt.get("snapshot_guarded") is not True
        or not isinstance(receipt.get("released"), list)
    ):
        raise LeaseCompensationOutcomeUnknown(
            "guarded lease release omitted exact outcome evidence"
        )
    try:
        released = [
            _lease_snapshot(lease, owner_id=owner_id)
            for lease in receipt["released"]
        ]
    except LeaseAcquisitionOutcomeUnknown as exc:
        raise LeaseCompensationOutcomeUnknown(str(exc)) from exc
    released.sort(key=lambda item: item["resource_key"])
    if released != expected_leases:
        raise LeaseCompensationOutcomeUnknown(
            "guarded lease release evidence does not match the requested snapshots"
        )
    return receipt


def _renew_preserved_multibatch_acquisitions(
    *,
    owner_id: str,
    ttl_seconds: int,
    plan: list[dict[str, Any]],
    acquisitions: list[dict[str, Any]],
    renew_resources_fn: Callable[..., dict[str, Any]],
    receipt_path: Path,
    base_record: dict[str, Any],
) -> None:
    """Renew preserved groups only after every native acquisition succeeded.

    Every renew is bounded by the original <=64-key atomic contract, guarded
    against the exact acquisition snapshots, and journaled before dispatch.
    A lost renewal reply is never interpreted as a harmless pre-effect error.
    """
    for group_index, acquisition in enumerate(acquisitions):
        preserved = sorted(acquisition["receipt"]["preserved"])
        if not preserved:
            continue
        old_leases = {
            row["resource_key"]: _lease_snapshot(row, owner_id=owner_id)
            for row in acquisition["receipt"]["leases"]
        }
        if all(
            old_leases[key]["expires_at_unix"] >= int(time.time()) + ttl_seconds
            for key in preserved
        ):
            continue
        # Only the inherited lease needs more lifetime. Renewing every group
        # key also mutates freshly acquired generations without necessity.
        keys = preserved
        originals = [old_leases[key] for key in keys]
        _write_state(
            receipt_path,
            {
                **base_record,
                "state": "acquiring",
                "decision": "HARD_BLOCK",
                "lease_receipt": _acquisition_bundle(owner_id, plan, acquisitions),
                **_group_evidence_fields(plan, acquisitions),
                "acquisition": {
                    "state": "preserved_renewal_in_flight",
                    "group_index": group_index,
                    "contract_group": acquisition["contract_group"],
                    "resource_keys": keys,
                    "expected_leases": originals,
                },
                "next_action": "reconcile_lease_renewal_before_retry",
            },
        )
        # A nonterminal error or lost response remains outcome_unknown; the
        # durable in-flight record prohibits a blind retry of any effect.
        renewal = renew_resources_fn(
            owner_id, keys, ttl_seconds=ttl_seconds, expected_leases=originals,
        )
        if (
            not isinstance(renewal, dict)
            or renewal.get("owner_id") != owner_id
            or renewal.get("snapshot_guarded") is not True
            or not isinstance(renewal.get("leases"), list)
        ):
            raise LeaseAcquisitionOutcomeUnknown("preserved renewal receipt is invalid")
        current = sorted(
            (_lease_snapshot(row, owner_id=owner_id) for row in renewal["leases"]),
            key=lambda row: row["resource_key"],
        )
        if [row["resource_key"] for row in current] != keys:
            raise LeaseAcquisitionOutcomeUnknown("preserved renewal keys changed")
        for before, after in zip(originals, current):
            if (
                before["resource_key"] != after["resource_key"]
                or before["acquired_at_unix"] != after["acquired_at_unix"]
                or before["metadata_sha256"] != after["metadata_sha256"]
                or before["expires_at_unix"] > after["expires_at_unix"]
                or before["updated_at_unix"] > after["updated_at_unix"]
                or after["expires_at_unix"] < int(time.time()) + ttl_seconds - 3
            ):
                raise LeaseAcquisitionOutcomeUnknown(
                    "preserved renewal changed generation or did not extend TTL"
                )
        previous_rows = {
            row["resource_key"]: row for row in acquisition["receipt"]["leases"]
        }
        current_by_key = {row["resource_key"]: row for row in renewal["leases"]}
        current_snapshots = {row["resource_key"]: row for row in current}
        acquisition["preserved_renewal"] = {
            "original_leases": originals,
            "current_leases": current,
            "renewal_receipt": renewal,
        }
        # Keep freshly acquired generations and their compensation snapshots
        # unchanged. Only preserved rows have a new successful CAS snapshot.
        acquisition["receipt"] = {
            **acquisition["receipt"],
            "leases": [
                current_by_key.get(key, previous_rows[key])
                for key in acquisition["resource_keys"]
            ],
        }
        _write_state(
            receipt_path,
            {
                **base_record,
                "state": "acquiring",
                "lease_receipt": _acquisition_bundle(owner_id, plan, acquisitions),
                **_group_evidence_fields(plan, acquisitions),
                "acquisition": {
                    "state": "preserved_group_renewed",
                    "group_index": group_index,
                    "contract_group": acquisition["contract_group"],
                    "resource_keys": keys,
                },
                "next_action": "verify_multibatch_leases_before_worktree",
            },
        )


def _compensate_acquisitions(
    *,
    owner_id: str,
    plan: list[dict[str, Any]],
    acquisitions: list[dict[str, Any]],
    release_resources_fn: Callable[..., dict[str, Any]],
    receipt_path: Path,
    base_record: dict[str, Any],
    lease_receipt: dict[str, Any],
) -> tuple[dict[str, Any], bool]:
    released_groups: list[dict[str, Any]] = []
    restored_preserved_groups: list[dict[str, Any]] = []
    preserved_keys = sorted(
        {
            key
            for acquisition in acquisitions
            for key in acquisition["resource_keys"]
            if key not in {row["resource_key"] for row in acquisition["attempt_lease_snapshots"]}
        }
    )
    for acquisition in reversed(acquisitions):
        renewal = acquisition.get("preserved_renewal")
        if renewal is not None:
            before = list(renewal["original_leases"])
            current = list(renewal["current_leases"])
            keys = [row["resource_key"] for row in before]
            in_flight = {
                "state": "preserved_restore_in_flight",
                "contract_group": acquisition["contract_group"],
                "resource_keys": keys,
                "original_leases": before,
                "expected_renewed_leases": current,
                "released_groups": released_groups,
                "restored_preserved_groups": restored_preserved_groups,
                "preserved_resource_keys": preserved_keys,
            }
            _write_state(
                receipt_path,
                {
                    **base_record,
                    "state": "compensating",
                    "decision": "HARD_BLOCK",
                    "lease_receipt": lease_receipt,
                    **_group_evidence_fields(plan, acquisitions),
                    "compensation": in_flight,
                    "next_action": "complete_guarded_preserved_lease_restore",
                },
            )
            try:
                restored = resources.restore_renewed_work_lane_leases(
                    owner_id, keys,
                    expected_renewed_leases=current,
                    original_leases=before,
                )
                if (
                    not isinstance(restored, dict)
                    or restored.get("owner_id") != owner_id
                    or restored.get("snapshot_guarded") is not True
                    or not isinstance(restored.get("restored"), list)
                    or [
                        _lease_snapshot(row, owner_id=owner_id)
                        for row in restored["restored"]
                    ] != before
                ):
                    raise LeaseCompensationOutcomeUnknown(
                        "preserved owner lease restoration receipt is invalid"
                    )
            except Exception as exc:
                return (
                    {
                        **in_flight,
                        "state": "outcome_unknown",
                        "error_class": type(exc).__name__,
                        "error": str(exc)[:2048],
                    },
                    False,
                )
            restored_preserved_groups.append({
                "contract_group": acquisition["contract_group"],
                "original_leases": before,
                "expected_renewed_leases": current,
                "restore_receipt": restored,
            })
        expected_leases = list(acquisition["attempt_lease_snapshots"])
        if not expected_leases:
            continue
        resource_keys = [item["resource_key"] for item in expected_leases]
        in_flight = {
            "state": "group_in_flight",
            "contract_group": acquisition["contract_group"],
            "resource_keys": resource_keys,
            "expected_leases": expected_leases,
            "released_groups": released_groups,
            "restored_preserved_groups": restored_preserved_groups,
            "preserved_resource_keys": preserved_keys,
        }
        _write_state(
            receipt_path,
            {
                **base_record,
                "state": "compensating",
                "decision": "HARD_BLOCK",
                "lease_receipt": lease_receipt,
                **_group_evidence_fields(plan, acquisitions),
                "compensation": in_flight,
                "next_action": "complete_guarded_lease_compensation",
            },
        )
        try:
            release_receipt = release_resources_fn(
                owner_id,
                resource_keys,
                expected_leases=expected_leases,
            )
            release_receipt = _verified_release_receipt(
                release_receipt,
                owner_id=owner_id,
                expected_leases=expected_leases,
            )
        except Exception as exc:
            return (
                {
                    **in_flight,
                    "state": "outcome_unknown",
                    "error_class": type(exc).__name__,
                    "error": str(exc)[:2048],
                },
                False,
            )
        released_groups.append(
            {
                "contract_group": acquisition["contract_group"],
                "resource_keys": resource_keys,
                "expected_leases": expected_leases,
                "release_receipt": release_receipt,
            }
        )
    released = [
        lease
        for group in released_groups
        for lease in group["release_receipt"]["released"]
    ]
    return (
        {
            "state": "complete",
            "snapshot_guarded": True,
            "released": released,
            "released_groups": released_groups,
            "restored_preserved_groups": restored_preserved_groups,
            "preserved_resource_keys": preserved_keys,
        },
        True,
    )


SAME_CHECKOUT_HANDOFF_REASON = "native terminal PR same-checkout handoff"


def _expired_scoped_publication(prior: dict[str, Any], evidence: dict[str, Any]) -> bool:
    # An expired deadline is never authority to move a ref. Route this one
    # stale checkout through the full publication and generation CAS instead.
    publication = (prior.get("terminal_closeout") or {}).get("published_pr") or {}
    deadline = prior["inputs"].get("retention_until_unix")
    return (
        _scoped_pr_job(prior) is not None
        and publication.get("published_head_sha") is not None
        and evidence.get("archive") is None
        and type(deadline) is int and deadline <= checkouts._now()
        and (evidence.get("lifecycle") or {}).get("retention_until_unix") == deadline
        and (evidence.get("retention") or {}).get("retention_until_unix") == deadline
    )


def _same_checkout_predecessor(inputs: dict[str, Any]) -> dict[str, Any] | None:
    source = inputs["source"]
    if source["kind"] != "work_lane" or not re.fullmatch(r"[0-9a-f]{32}", source["id"]):
        return None
    prior = _read_state(_state_root() / f"{source['id']}.json")
    if prior is None:
        return None
    bound = prior.get("inputs") or {}
    if bound.get("target_path") != inputs["target_path"]:
        return None  # preserve existing separate-checkout successor semantics
    if bound.get("repo") != inputs["repo"]:
        raise RuntimeError("same-checkout predecessor repository drifted")
    # Native handoff is an exception to protected-identity admission, not
    # a replacement for ordinary terminal reuse after retention has expired.
    # This preliminary read selects a path only; the normal identity CAS
    # still checks current protection before every new admission.
    from grabowski_checkout_identity import _load_evidence
    key = checkouts._checkout_key(
        checkouts._git_common_dir(Path(inputs["repo"])), Path(inputs["target_path"]),
    )
    connection = checkouts._readonly_connection(checkouts.CHECKOUT_DB)
    if connection is not None:
        with closing(connection):
            connection.execute("BEGIN")
            evidence = _load_evidence(connection, key, checkouts._now())
            if not evidence["protected"] and not _expired_scoped_publication(prior, evidence):
                return None
    return prior


def _direct_controller_record(record: dict[str, Any]) -> bool:
    inputs = record.get("inputs") or {}
    source = inputs.get("source") or {}
    if inputs.get("scoped_writer") is not None:
        return False
    if source.get("kind") in DIRECT_SOURCE_KINDS:
        return True
    handoff = record.get("checkout_handoff")
    return bool(
        source.get("kind") == "work_lane"
        and isinstance(handoff, dict)
        and handoff.get("schema_version") == 1
        and handoff.get("kind") == "grabowski.same_checkout_handoff"
        and handoff.get("successor_inputs_sha256") == _sha(inputs)
        and handoff.get("predecessor_lane_id") == source.get("id")
        and handoff.get("successor_lane_id") == record.get("lane_id")
        and record.get("lifecycle_source") == {"kind": "work_lane", "id": record.get("lane_id")}
        and handoff.get("handoff_sha256") == _sha({
            key: value for key, value in handoff.items() if key != "handoff_sha256"
        })
    )


def _same_checkout_predecessor_source(record: dict[str, Any]) -> dict[str, str] | None:
    """Recover the original lifecycle source without relabeling historical lanes."""
    if _direct_controller_record(record) or (
        _scoped_pr_job(record) is not None
        and isinstance((record.get("terminal_closeout") or {}).get("published_pr"), dict)
    ):
        expected = {"kind": "work_lane", "id": record.get("lane_id")}
    else:
        source = (record.get("inputs") or {}).get("source") or {}
        if (
            source.get("kind") != "github_issue"
            or not _published_pr_controller_record(record)
            or not isinstance(
                (record.get("terminal_closeout") or {}).get("published_pr"), dict
            )
        ):
            return None
        # Issue lanes need the native historical publication receipt; the
        # legacy direct-lane discovery path is not a new source authority.
        expected = source
    return expected if record.get("lifecycle_source") == expected else None


def _unique_open_pr(repo: Path, branch: str, head: str) -> tuple[str, int]:
    origin = _git_runner(repo, ["config", "--get-all", "remote.origin.url"])
    urls = str(origin.get("stdout") or "").splitlines()
    slug = checkouts._github_repository_slug_from_remote_url(urls[0]) if len(urls) == 1 else None
    if origin.get("returncode") != 0 or origin.get("timed_out") or origin.get("stdout_truncated") or not slug:
        raise RuntimeError("exact PR lookup requires exact GitHub origin")
    listed = operator._run(
        ["gh", "pr", "list", "--repo", slug, "--state", "open",
         "--head", branch, "--limit", "2", "--json", "number,headRefName,headRefOid,isCrossRepository,isDraft"],
        cwd=repo, timeout_seconds=30, max_output_bytes=65536,
    )
    if listed.get("returncode") != 0 or listed.get("timed_out") or listed.get("stdout_truncated"):
        raise RuntimeError("exact PR lookup could not discover publication")
    rows = json.loads(str(listed.get("stdout") or ""))
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise RuntimeError("exact PR lookup requires a unique open PR")
    row = rows[0]
    if (row.get("headRefName") != branch or row.get("headRefOid") != head
        or row.get("isCrossRepository") is not False or row.get("isDraft") is not False):
        raise RuntimeError("exact PR lookup identity drifted")
    number = row.get("number")
    if type(number) is not int or number <= 0:
        raise RuntimeError("open PR number is invalid")
    return slug, number


def _handoff_publication(
    prior: dict[str, Any], assessment: dict[str, Any], *, successor_head: str,
) -> dict[str, Any]:
    inputs = prior["inputs"]
    repo = Path(inputs["repo"])
    branch = inputs["branch"]
    historical_head = assessment.get("published_head_sha", assessment["terminal_head_sha"])
    head = successor_head
    publication = prior["terminal_closeout"].get("published_pr")
    if publication is None:
        if head != historical_head:
            raise RuntimeError("descendant handoff requires a bound historical PR publication")
        # Legacy native receipts bind the PR number in the observation digest.
        # Discover it from the exact live branch rather than asking a caller to
        # reconstruct a digest or accepting another PR with a matching head.
        _, number = _unique_open_pr(repo, branch, head)
        publication = _published_pr_receipt_binding(
            prior, assessment, pr_number=number,
            pr_origin="updated" if assessment["closeout_state"] == "pr_updated" else "opened",
        )
    ref = f"refs/heads/{branch}"
    remote = _git_runner(repo, ["ls-remote", "--exit-code", "--refs", "origin", ref])
    if (remote.get("returncode") != 0 or remote.get("timed_out") or remote.get("stdout_truncated")
        or str(remote.get("stdout") or "").split() != [head, ref]):
        raise RuntimeError("same-checkout handoff remote branch drifted")
    return _github_pr_exact_head(
        repo, pr_number=publication["pr_number"], branch=branch, head=head,
        required_state="OPEN", require_ready_same_repo=True,
    )


def _same_checkout_workspace_preimage(
    prior: dict[str, Any], inputs: dict[str, Any], *,
    allowed_predecessor_head: str | None = None,
) -> dict[str, Any]:
    """Revalidate the physical checkout and actual writer liveness."""
    repo, target = Path(inputs["repo"]), Path(inputs["target_path"])
    top, common, checkout = checkouts._worktree_for_path(repo, target)
    key = checkout.get("checkout_key")
    old_lifecycle = (prior.get("worktree_receipt") or {}).get("lifecycle") or {}
    predecessor_source = _same_checkout_predecessor_source(prior)
    if (
        predecessor_source is None
        or not key or key != old_lifecycle.get("checkout_key")
        or old_lifecycle.get("checkout_path") != str(target)
        or old_lifecycle.get("owner_id") != prior["inputs"]["lease_owner_id"]
        or old_lifecycle.get("source") != predecessor_source
    ):
        raise RuntimeError("same-checkout handoff checkout identity drifted")
    checkouts._require_clean_linked(checkout)
    actual_head = checkout.get("head")
    advance = (
        allowed_predecessor_head is not None
        and actual_head == allowed_predecessor_head
        and actual_head != inputs["base_head"]
    )
    checkouts._require_expected(
        checkout, allowed_predecessor_head if advance else inputs["base_head"], inputs["branch"],
    )
    index_flags = checkouts._git_read(target, ["ls-files", "-v", "-z"])
    if any(entry and (entry[0].islower() or entry[0] == "S")
           for entry in index_flags.stdout.split("\0")):
        raise RuntimeError("same-checkout handoff index flags obscure checkout cleanliness")
    physical = prior["terminal_closeout"].get("checkout_physical_identity")
    if not isinstance(physical, dict):
        raise RuntimeError("same-checkout handoff lacks historical physical identity")
    observed = physical_checkout.verify_physical_checkout_identity(
        physical, allow_historical_device_remap=True,
    )
    if (
        observed["root"]["path"] != str(target)
        or observed["common_dir"]["path"] != str(common)
        or observed["git_dir"] != physical_checkout.capture_registered_linked_worktree_git_dir(common, target)
    ):
        raise RuntimeError("same-checkout handoff physical identity drifted")
    if _terminal_lane_resource_observation(prior)[2]:
        raise RuntimeError("same-checkout predecessor still owns live leases")
    checkouts._require_no_blockers(checkouts._linked_checkout_coordination(
        target, top, common, branch=inputs["branch"],
        ignored_lease_owner_ids=[inputs["lease_owner_id"]],
    ))
    return {"checkout_key": key, "repo_common_dir": str(common), "physical_checkout": observed,
            **({"advance_from_head": actual_head} if advance else {})}


def _same_checkout_local_preimage(
    prior: dict[str, Any], inputs: dict[str, Any],
    evidence: dict[str, Any], generation: dict[str, Any] | None, *,
    allow_published_predecessor: bool = False,
    defer_missing_successor_ancestry: bool = False,
) -> dict[str, Any]:
    assessment = _terminal_closeout_assessment(prior)
    bound = prior.get("inputs") or {}
    owner = bound.get("lease_owner_id")
    predecessor_source = _same_checkout_predecessor_source(prior)
    source = {"kind": "work_lane", "id": prior.get("lane_id")}
    if (
        not isinstance(assessment, dict)
        or assessment.get("closeout_state") not in {"pr_opened", "pr_updated"}
        or assessment.get("lease_release_ready") is not True
        or prior.get("state") != "ready"
        or predecessor_source is None
        or prior.get("inputs_sha256") != _sha(bound)
        or owner != f"lane:{prior.get('lane_id')}"
        or inputs["source"] != source
        or inputs.get("scoped_writer") is not None
        or bound.get("repo") != inputs["repo"]
        or bound.get("target_path") != inputs["target_path"]
        or bound.get("branch") != inputs["branch"]
    ):
        raise RuntimeError("same-checkout handoff requires exact terminal direct PR predecessor")
    _require_published_writer_quiescence(prior)
    terminal_head = assessment["terminal_head_sha"]
    historical_head = assessment.get("published_head_sha", terminal_head)
    head = inputs["base_head"]
    if terminal_head != historical_head or historical_head != head:
        if not isinstance(prior["terminal_closeout"].get("published_pr"), dict):
            raise RuntimeError("descendant handoff requires a bound historical PR publication")
        # A native descendant-publication closeout binds two different heads:
        # the retained local terminal commit and its published successor.
        # Prove both links again before allowing the existing forward effect.
        for ancestor, descendant in (
            (terminal_head, historical_head), (historical_head, head),
        ):
            if ancestor == descendant:
                continue
            # Only the object-import preflight may defer the missing final
            # link. Every identity CAS still proves the complete ancestry.
            if defer_missing_successor_ancestry and descendant == head:
                continue
            proof = _git_runner(
                Path(inputs["repo"]),
                ["--no-replace-objects", "merge-base", "--is-ancestor", ancestor, descendant],
            )
            if (
                proof.get("returncode") != 0
                or proof.get("timed_out") is True
                or proof.get("stdout_truncated") is True
            ):
                raise RuntimeError("same-checkout handoff does not prove published ancestry")
    lifecycle = evidence.get("lifecycle") or {}
    retention = evidence.get("retention") or {}
    prior_identity = evidence.get("prior_identity") or {}
    archive = evidence.get("archive")
    archived = archive is not None
    expected_retained_head = head if archived else terminal_head
    if (
        (not evidence.get("protected") and not _expired_scoped_publication(prior, evidence))
        or lifecycle.get("phase") != ("archived" if archived else "completed_retained")
        or not isinstance(generation, dict) or generation.get("state") != "active"
        or not isinstance(generation.get("generation_id"), str)
        or json.loads(generation["identity_json"]).get("owner_id") != owner
        or any(prior_identity.get(k) != v for k, v in {
            "owner_id": owner, "expected_head": expected_retained_head,
            "expected_branch": inputs["branch"],
            "source_kind": predecessor_source["kind"],
            "source_id": predecessor_source["id"],
        }.items())
        or any(retention.get(k) != lifecycle.get(k) for k in (
            "checkout_key", "repo_common_dir", "checkout_path", "owner_id",
            "expected_head", "expected_branch",
        ))
        or (not archived and retention.get("purpose") != lifecycle.get("purpose"))
    ):
        raise RuntimeError("same-checkout handoff retained identity or generation drifted")
    archive_evidence = {}
    if archived:
        # Native archive operations already record recovery refs and preserve
        # the previous owner. Consume that exact evidence via the existing
        # identity supersession CAS; never delete the checkout or its refs.
        if (
            not isinstance(archive, dict)
            or archive.get("cleaned_at_unix") is not None
            or archive.get("head") != head
            or archive.get("branch") != inputs["branch"]
            or archive.get("purpose") != retention.get("purpose")
            or any(archive.get(k) != lifecycle.get(k) for k in (
                "checkout_key", "repo_common_dir", "checkout_path", "owner_id",
            ))
            or type(archive.get("created_at_unix")) is not int
            or type(lifecycle.get("terminal_at_unix")) is not int
            or archive["created_at_unix"] < lifecycle["terminal_at_unix"]
            or archive["created_at_unix"] != lifecycle.get("archived_at_unix")
        ):
            raise RuntimeError("same-checkout handoff archive identity drifted")
        public_archive = checkouts._archive_public(archive)
        refs = public_archive["recovery_refs"]
        ref_base = (
            f"{checkouts.ARCHIVE_REF_ROOT}/{lifecycle['checkout_key'][:16]}"
            f"/{archive['archive_id']}"
        )
        if (
            sorted(refs, key=lambda item: item["ref"]) != [
                {"role": "branch-head", "ref": f"{ref_base}/branch-head", "target": head},
                {"role": "head", "ref": f"{ref_base}/head", "target": head},
            ]
            or not all(item["present"] for item in checkouts._verify_recovery_refs(
                Path(inputs["repo"]), refs,
            ))
        ):
            raise RuntimeError("same-checkout handoff archive recovery refs drifted")
        archive_evidence = {
            "archive_id": archive["archive_id"],
            "archive_sha256": _sha(public_archive),
        }
    # Only an unarchived terminal predecessor with exact native publication
    # and proven ancestry may need a fast-forward. A descendant closeout
    # deliberately retains the original local terminal head.
    predecessor_head = (
        terminal_head if allow_published_predecessor and not archived
        and terminal_head != head
        and isinstance(prior["terminal_closeout"].get("published_pr"), dict)
        else None
    )
    workspace = _same_checkout_workspace_preimage(
        prior, inputs, allowed_predecessor_head=predecessor_head,
    )
    if (
        lifecycle.get("checkout_key") != workspace["checkout_key"]
        or lifecycle.get("checkout_path") != inputs["target_path"]
        or lifecycle.get("repo_common_dir") != workspace["repo_common_dir"]
    ):
        raise RuntimeError("same-checkout handoff canonical lifecycle drifted")
    return {
        "checkout_key": workspace["checkout_key"], "generation_id": generation["generation_id"],
        "physical_checkout": workspace["physical_checkout"], "retained_identity": prior_identity,
        **({"advance_from_head": workspace["advance_from_head"]}
           if "advance_from_head" in workspace else {}),
        **archive_evidence,
    }


def _require_same_checkout_import_leases(
    connection: sqlite3.Connection, inputs: dict[str, Any], acquired: dict[str, Any],
) -> None:
    owner = inputs["lease_owner_id"]
    snapshots = acquired.get("leases") or []
    if (
        acquired.get("owner_id") != owner
        or sorted(row["resource_key"] for row in snapshots) != inputs["resource_keys"]
    ):
        raise RuntimeError("same-checkout object import requires exact successor lease scope")
    now = int(time.time())
    live = connection.execute(
        "SELECT * FROM leases WHERE owner_id=? AND expires_at_unix>? ORDER BY resource_key",
        (owner, now),
    ).fetchall()
    if [row["resource_key"] for row in live] != inputs["resource_keys"]:
        raise RuntimeError("same-checkout object import successor owner scope drifted")
    for snapshot, current in zip(sorted(snapshots, key=lambda row: row["resource_key"]), live):
        observed = resources._public(current)
        if (
            not _same_handoff_lease_generation(
                _lease_snapshot(snapshot, owner_id=owner), _lease_snapshot(observed, owner_id=owner),
            )
            or observed["expires_at_unix"] <= now + SUCCESSOR_HANDOFF_MIN_LEASE_REMAINING_SECONDS
        ):
            raise RuntimeError("same-checkout object import successor lease generation drifted")


def _exact_import_object_present(repo: Path, head: str) -> bool:
    observed = _git_runner(repo, ["--no-replace-objects", "cat-file", "-t", head])
    if observed.get("timed_out") is True or observed.get("stdout_truncated") is True:
        raise RuntimeError("exact object observation failed")
    if observed.get("returncode") == 0:
        if str(observed.get("stdout", "")).strip() != "commit":
            raise RuntimeError("exact import object is not a commit")
        return True
    if observed.get("returncode") not in {1, 128}:
        raise RuntimeError("exact object observation failed")
    return False


class _ExactRemoteObjectDrift(RuntimeError):
    def __init__(self, observed_head: str) -> None:
        super().__init__("exact object import remote head drifted")
        self.observed_head = observed_head


class _FreshBaseImportObsolete(RuntimeError):
    def __init__(self, resolution: dict[str, Any]) -> None:
        super().__init__("fresh base import target absent after verified remote drift")
        self.resolution = resolution


def _exact_import_shallow_snapshot(
    repo: Path, runner: Callable[..., dict[str, Any]],
) -> dict[str, Any]:
    """Bind the shallow boundary for both immediate checks and pending replay."""
    shallow = runner(repo, ["rev-parse", "--is-shallow-repository"])
    state = str(shallow.get("stdout", "")).strip()
    if (
        shallow.get("returncode") != 0 or shallow.get("timed_out") is True
        or shallow.get("stdout_truncated") is True or state not in {"false", "true"}
    ):
        raise RuntimeError("exact object import shallow state unavailable")
    if state == "false":
        return {"state": state}
    observed = runner(repo, ["rev-parse", "--path-format=absolute", "--git-path", "shallow"])
    path = Path(str(observed.get("stdout", "")).strip())
    if (
        observed.get("returncode") != 0 or observed.get("timed_out") is True
        or observed.get("stdout_truncated") is True or not path.is_absolute()
        or path.is_symlink() or not path.is_file()
    ):
        raise RuntimeError("exact object import shallow boundary unavailable")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise RuntimeError("exact object import shallow boundary unavailable")
        content = stream.read(1024 * 1024 + 1)
    if not content or len(content) > 1024 * 1024 or any(
        SHA40_RE.fullmatch(line.decode("ascii")) is None for line in content.splitlines()
    ):
        raise RuntimeError("exact object import shallow boundary invalid")
    return {
        "state": state, "path": str(path), "sha256": hashlib.sha256(content).hexdigest(),
        "bytes": len(content),
    }


def _materialize_exact_remote_object(
    inputs: dict[str, Any], *, source_branch: str,
    before_fetch: Callable[[], None], reuse_present: bool = False,
    fresh_pr: bool = False,
) -> None:
    """Shared, pinned, ref-isolated exact object transport; caller owns admission."""
    import grabowski_grips as grips

    repo = Path(inputs["repo"])
    branch, head = source_branch, inputs["base_head"]
    receipt: dict[str, Any] = {"checks": []}
    runner = grips._default_command_runner
    remote = grips._validate_remote_materialization_target(repo, "origin", receipt, runner)
    boundary_before = _exact_import_shallow_snapshot(repo, runner)
    if boundary_before["state"] == "true" and source_branch != "main" and not fresh_pr:
        raise RuntimeError("exact object import requires a non-shallow repository")

    # Fresh main or PR materialization needs object identity, not a
    # full-ancestry assertion. Preserve the existing shallow boundary exactly;
    # successor handoff remains restricted to full repositories.
    def verify_shallow_boundary() -> None:
        if _exact_import_shallow_snapshot(repo, runner) != boundary_before:
            raise RuntimeError("exact object import shallow boundary changed or unverified")

    observed_head = grips._remote_materialization_head(
        repo, remote, branch, receipt, runner, "remote_head_before", head,
    )
    if observed_head != head:
        raise _ExactRemoteObjectDrift(observed_head)
    if not (reuse_present and _exact_import_object_present(repo, head)):
        pinned, config = grips._remote_materialization_pinned_target(remote)
        # Persist intent after transport preflight, before any possible object write.
        before_fetch()
        fetch = runner(repo, [
            "-c", config,
            "-c", "protocol.ext.allow=never",
            "-c", "fetch.writeCommitGraph=false",
            "-c", "gc.auto=0",
            "-c", "maintenance.auto=false",
            "fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules",
            "--no-prune", "--no-prune-tags", "--no-update-shallow", "--refmap=",
            "--upload-pack=git-upload-pack", pinned, head,
        ])
        verify_shallow_boundary()
        if fetch.get("returncode") != 0 or fetch.get("timed_out") is True:
            raise RuntimeError("exact object import failed")
        if not _exact_import_object_present(repo, head):
            raise RuntimeError("exact commit was not materialized")
    if grips._remote_materialization_head(
        repo, remote, branch, receipt, runner, "remote_head_after_import", head,
        effect_started=True,
    ) != head:
        raise RuntimeError("exact object import remote head changed during fetch")
    verify_shallow_boundary()


def _import_same_checkout_successor_object(
    inputs: dict[str, Any], *, before_fetch: Callable[[], None],
) -> None:
    """Import only an exact already observed PR head, never refs or a worktree."""
    branch = inputs["branch"]
    if branch in {"main", "master"}:
        raise RuntimeError("same-checkout object import requires a non-protected PR branch")
    _materialize_exact_remote_object(inputs, source_branch=branch, before_fetch=before_fetch)


def _fresh_base_import_record(
    record: dict[str, Any] | None, inputs: dict[str, Any],
) -> dict[str, Any] | None:
    journal = (record or {}).get("object_import")
    if not isinstance(journal, dict) or journal.get("kind") not in {"fresh_protected_base", "fresh_pr_head"}:
        return None
    pr = journal["kind"] == "fresh_pr_head"
    if pr and (
        inputs["source"]["kind"] not in DIRECT_SOURCE_KINDS or inputs.get("scoped_writer") is not None
        or inputs["branch"] in {"main", "master"}
        or type(journal.get("pr_number")) is not int or journal["pr_number"] <= 0
        or not isinstance(journal.get("pr_repo"), str) or not journal["pr_repo"]
    ):
        raise RuntimeError("fresh PR object import journal binding differs")
    if (
        journal.get("inputs_sha256") != _sha(inputs)
        or journal.get("target_head") != inputs["base_head"]
        or journal.get("source_branch") != (inputs["branch"] if pr else "main")
        or journal.get("state") not in {"pending", "verified"}
        or not isinstance(journal.get("preimage"), dict)
        or type(journal.get("attempt_count")) is not int
        or journal["attempt_count"] < 0
    ):
        raise RuntimeError("fresh base object import journal binding differs")
    if (record or {}).get("state") == "ready" and journal["state"] != "verified":
        raise RuntimeError("ready work lane has an unresolved base object import")
    return journal


def _fresh_base_import_preimage(inputs: dict[str, Any]) -> dict[str, Any]:
    """Prove that the requested worktree/branch has not been created."""
    repo, target = Path(inputs["repo"]), Path(inputs["target_path"])
    branch = inputs["branch"]
    if branch in {"main", "master"} or os.path.lexists(target):
        raise RuntimeError("fresh base object import requires an absent non-protected worktree")

    def read(argv: list[str], expected_returncode: int = 0) -> str:
        observed = _git_runner(repo, argv)
        if (
            observed.get("returncode") != expected_returncode
            or observed.get("timed_out") is True
            or observed.get("stdout_truncated") is True
        ):
            raise RuntimeError("fresh base object import preimage cannot be established")
        return str(observed.get("stdout", ""))

    if Path(read(["rev-parse", "--show-toplevel"]).strip()).resolve(strict=True) != repo:
        raise RuntimeError("fresh base object import repository root differs")
    entries = worktree_ensure._parse_worktrees(read(["worktree", "list", "--porcelain"]))
    if any(
        worktree_ensure._same_path(str(entry.get("path", "")), target)
        or entry.get("branch") == branch
        for entry in entries
    ):
        raise RuntimeError("fresh base object import target or branch is registered")
    read(["show-ref", "--verify", "--quiet", f"refs/heads/{branch}"], expected_returncode=1)
    return {
        "physical_checkout": physical_checkout.capture_physical_checkout_identity(repo),
        "canonical_head": read(["rev-parse", "--verify", "HEAD"]).strip(),
        "target_path": str(target), "branch": branch,
        "shallow_snapshot": _exact_import_shallow_snapshot(repo, _git_runner),
    }


def _fresh_base_import_scope_matches(left: dict[str, Any], right: dict[str, Any]) -> bool:
    # Canonical HEAD is historical observation, not checkout identity.
    # Bind shallow metadata before a fetch so pending replay cannot bless a
    # changed boundary merely because the requested object is now present.
    # Legacy journals predate shallow admission and therefore bind full
    # repositories only; a missing field is never accepted for shallow state.
    def normalized(value: dict[str, Any]) -> dict[str, Any]:
        scope = {key: item for key, item in value.items() if key != "canonical_head"}
        scope.setdefault("shallow_snapshot", {"state": "false"})
        return scope

    return normalized(left) == normalized(right)


def _fresh_base_import_has_inner_receipt(
    inputs: dict[str, Any], lifecycle_source: dict[str, str],
) -> bool:
    ensure_inputs = worktree_ensure._normalize_inputs(_ensure_parameters(inputs, lifecycle_source))
    with worktree_ensure._locked_receipt(ensure_inputs["idempotency_key"]) as (path, _):
        return worktree_ensure._read_receipt(path) is not None


def _materialize_fresh_base_object(
    inputs: dict[str, Any], acquired: dict[str, Any], lifecycle_source: dict[str, str],
    previous: dict[str, Any] | None, persist: Callable[[dict[str, Any]], None],
) -> dict[str, Any]:
    """Import the exact protected base or a uniquely bound open PR before checkout."""
    ensure_inputs = worktree_ensure._normalize_inputs(_ensure_parameters(inputs, lifecycle_source))
    # Same existing lane/checkout/resource barriers as successor object import.
    # An inner receipt delegates recovery to the native existing-effect path;
    # it never authorizes fresh creation here.
    with worktree_ensure._locked_receipt(ensure_inputs["idempotency_key"]) as (path, _):
        if worktree_ensure._read_receipt(path) is not None:
            raise RuntimeError("fresh base import cannot precede an existing worktree receipt")
        with checkouts._operation_lock(), closing(resources._database()) as resource_guard:
            resource_guard.execute("BEGIN IMMEDIATE")
            _require_same_checkout_import_leases(resource_guard, inputs, acquired)
            preimage = _fresh_base_import_preimage(inputs)
            if previous is not None and not _fresh_base_import_scope_matches(
                previous["preimage"], preimage,
            ):
                raise RuntimeError("fresh base object import preimage drifted")
            journal = dict(previous) if previous is not None else {
                "kind": "fresh_protected_base", "inputs_sha256": _sha(inputs),
                "source_branch": "main", "target_head": inputs["base_head"],
                "preimage": preimage, "attempt_count": 0,
                "initial_lease_receipt_sha256": _sha(acquired),
                "initial_preserved_lease_snapshots": [
                    _lease_snapshot(row, owner_id=inputs["lease_owner_id"])
                    for row in acquired["leases"]
                    if row["resource_key"] in acquired["preserved"]
                ],
            }

            def before_fetch() -> None:
                nonlocal journal
                _require_same_checkout_import_leases(resource_guard, inputs, acquired)
                if journal.get("state") == "verified":
                    # A lost previously verified object is not permission to
                    # overwrite the original journal or silently fetch again.
                    raise RuntimeError("verified fresh base object no longer readable")
                journal = {
                    **journal, "state": "pending", "attempt_count": journal["attempt_count"] + 1,
                    "last_fetch_intent_at_unix": int(time.time()),
                    "last_fetch_lease_receipt_sha256": _sha(acquired),
                    "last_readback": "target_absent",
                }
                persist(journal)

            repo = Path(inputs["repo"])
            head = inputs["base_head"]

            # A PR tip is mutable. Re-check the publication even if a lost
            # fetch response left a locally readable commit. Never switch
            # sources on replay or infer a PR from a free-form source ID.
            def import_pr() -> None:
                branch = inputs["branch"]
                slug, number = _unique_open_pr(repo, branch, head)
                if previous is None:
                    journal.update(
                        kind="fresh_pr_head", source_branch=branch, pr_repo=slug, pr_number=number,
                    )
                elif (slug, number) != (journal["pr_repo"], journal["pr_number"]):
                    raise RuntimeError("fresh PR import publication changed")
                _materialize_exact_remote_object(
                    inputs, source_branch=branch, before_fetch=before_fetch,
                    reuse_present=True, fresh_pr=True,
                )
                if _unique_open_pr(repo, branch, head) != (slug, number):
                    raise RuntimeError("fresh PR import publication changed after fetch")

            if journal["kind"] == "fresh_pr_head":
                import_pr()
            elif previous is None or not _exact_import_object_present(repo, head):
                try:
                    _materialize_exact_remote_object(
                        inputs, source_branch="main", before_fetch=before_fetch,
                        reuse_present=True,
                    )
                except _ExactRemoteObjectDrift as exc:
                    if previous is None:
                        if (inputs["source"]["kind"] not in DIRECT_SOURCE_KINDS
                                or inputs.get("scoped_writer") is not None):
                            raise
                        import_pr()
                    else:
                        _require_same_checkout_import_leases(resource_guard, inputs, acquired)
                        observed_preimage = _fresh_base_import_preimage(inputs)
                        if not _fresh_base_import_scope_matches(preimage, observed_preimage):
                            raise RuntimeError("fresh base object import preimage changed") from exc
                        if not _exact_import_object_present(repo, head):
                            # No checkout/branch was created; other transferred
                            # objects are not proven absent. Preserve the journal.
                            raise _FreshBaseImportObsolete({
                                "state": "obsolete",
                                "journal_sha256": _sha(previous),
                                "target_head": head,
                                "observed_remote_head": exc.observed_head,
                                "exact_object_present": False,
                                "checkout_effect_observed": False,
                                "other_object_effects": "not_established",
                                "preimage": observed_preimage,
                                "lease_receipt_sha256": _sha(acquired),
                            }) from exc
            _require_same_checkout_import_leases(resource_guard, inputs, acquired)
            if not _fresh_base_import_scope_matches(
                _fresh_base_import_preimage(inputs), preimage,
            ):
                raise RuntimeError("fresh base object import preimage changed")
            if not _exact_import_object_present(repo, head):
                raise RuntimeError("exact fresh base object readback failed")
            if previous is not None and previous["state"] == "verified":
                return previous
            verified = {
                **journal, "state": "verified",
                "last_readback": "exact_commit_present_and_bound",
                "readback_at_unix": int(time.time()),
            }
            persist(verified)
            return verified


def _derive_same_checkout_handoff(
    inputs: dict[str, Any], prior: dict[str, Any], acquired: dict[str, Any], *,
    record_import_intent: Callable[[dict[str, Any]], None] | None = None,
    expected_handoff: dict[str, Any] | None = None,
    record_import_readback: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    from grabowski_checkout_identity import _load_evidence, _current_generation
    key = checkouts._checkout_key(checkouts._git_common_dir(Path(inputs["repo"])), Path(inputs["target_path"]))
    def observe(*, defer_missing_successor_ancestry=False):
        connection = checkouts._readonly_connection(checkouts.CHECKOUT_DB)
        if connection is None:
            raise RuntimeError("same-checkout handoff lacks checkout identity database")
        with closing(connection):
            connection.execute("BEGIN")
            return _same_checkout_local_preimage(
                prior, inputs, _load_evidence(connection, key, checkouts._now()),
                _current_generation(connection, key),
                allow_published_predecessor=True,
                defer_missing_successor_ancestry=defer_missing_successor_ancestry,
            )

    assessment = _terminal_closeout_assessment(prior)
    head = inputs["base_head"]

    def object_present() -> bool:
        observed = _git_runner(
            Path(inputs["repo"]), ["--no-replace-objects", "cat-file", "-t", head],
        )
        if observed.get("timed_out") is True or observed.get("stdout_truncated") is True:
            raise RuntimeError("same-checkout successor object observation failed")
        if observed.get("returncode") == 0:
            if str(observed.get("stdout", "")).strip() != "commit":
                raise RuntimeError("same-checkout successor object is not a commit")
            return True
        if observed.get("returncode") not in {1, 128}:
            raise RuntimeError("same-checkout successor object observation failed")
        return False

    def materialize_intent(preimage, publication):
        material = {
            "schema_version": 1, "kind": "grabowski.same_checkout_handoff",
            "predecessor_lane_id": prior["lane_id"],
            "predecessor_receipt_sha256": prior["receipt_sha256"],
            "successor_lane_id": inputs["lane_id"], "successor_inputs_sha256": _sha(inputs),
            "successor_lease_snapshot_sha256": (
                expected_handoff["successor_lease_snapshot_sha256"]
                if expected_handoff is not None else _sha([
                    _lease_snapshot(row, owner_id=inputs["lease_owner_id"])
                    for row in sorted(acquired["leases"], key=lambda row: row["resource_key"])
                ])
            ),
            "publication": publication, **preimage,
        }
        return {**material, "handoff_sha256": _sha(material)}

    if expected_handoff is None and object_present():
        before = observe()
        publication = _handoff_publication(prior, assessment, successor_head=head)
        after = observe()
    else:
        if (
            not isinstance(assessment, dict)
            or not isinstance(prior.get("terminal_closeout", {}).get("published_pr"), dict)
            or head == assessment["terminal_head_sha"]
            or record_import_intent is None
        ):
            raise RuntimeError("same-checkout object import requires native descendant publication")
        # acquire_work already holds the successor lane lock. Use the same
        # checkout/resource writer barrier as the native checkout advance.
        # A journaled import may be read back; it never reopens the predecessor.
        with checkouts._operation_lock(), closing(resources._database()) as resource_guard:
            resource_guard.execute("BEGIN IMMEDIATE")
            _require_same_checkout_import_leases(resource_guard, inputs, acquired)
            present = object_present()
            if record_import_readback is not None:
                record_import_readback("target_present" if present else "target_absent")
            before = observe(defer_missing_successor_ancestry=not present)
            publication = _handoff_publication(prior, assessment, successor_head=head)
            if _read_state(_state_root() / f"{prior['lane_id']}.json") != prior:
                raise RuntimeError("same-checkout object import predecessor receipt drifted")
            intent = materialize_intent(before, publication)
            if expected_handoff is not None and intent != expected_handoff:
                raise RuntimeError("same-checkout object import intent drifted")
            if not present:
                _import_same_checkout_successor_object(
                    inputs, before_fetch=lambda: record_import_intent(intent),
                )
            _require_same_checkout_import_leases(resource_guard, inputs, acquired)
            # Do not defer either ancestry link for the final preimage.
            after = observe()
            if publication != _handoff_publication(prior, assessment, successor_head=head):
                raise RuntimeError("same-checkout object import publication drifted")
    if before != after or _read_state(_state_root() / f"{prior['lane_id']}.json") != prior:
        raise RuntimeError("same-checkout handoff preimage changed during publication readback")
    result = materialize_intent(after, publication)
    if expected_handoff is not None and result != expected_handoff:
        raise RuntimeError("same-checkout object import readback differs from durable intent")
    return result


def _handoff_supersession(handoff: dict[str, Any]) -> dict[str, Any]:
    identity = handoff["retained_identity"]
    return {
        "schema_version": 1, "expected_checkout_key": handoff["checkout_key"],
        "expected_generation_id": handoff["generation_id"],
        "expected_archive_id": handoff.get("archive_id"),
        "expected_owner_id": identity["owner_id"], "expected_head": identity["expected_head"],
        "expected_branch": identity["expected_branch"],
        "authorized_by_owner_id": identity["owner_id"],
        "handoff_receipt_sha256": handoff["handoff_sha256"],
        "new_owner_id": f"lane:{handoff['successor_lane_id']}",
        "reason": SAME_CHECKOUT_HANDOFF_REASON,
    }


def _same_handoff_lease_generation(before: dict[str, Any], after: dict[str, Any]) -> bool:
    """A guarded renewal preserves the server-owned generation nonce in metadata."""
    return (
        all(before[key] == after[key] for key in (
            "resource_key", "owner_id", "acquired_at_unix", "metadata_sha256",
        ))
        and before["updated_at_unix"] <= after["updated_at_unix"]
        and before["expires_at_unix"] <= after["expires_at_unix"]
    )


def _same_checkout_handoff_journal(
    ensure_inputs: dict[str, Any], *, require_live_leases: bool = True,
    allow_pending_import: bool = False,
) -> dict[str, Any]:
    """Read the exact server-written successor intent, including live leases.

    Only the import recovery path may read a provisional handoff. Checkout
    mutation and identity CAS continue to require CHECKOUT_HANDOFF_PENDING.
    """
    owner = ensure_inputs["lease_owner_id"]
    lane_id = owner.removeprefix("lane:")
    if owner != f"lane:{lane_id}" or not re.fullmatch(r"[0-9a-f]{32}", lane_id):
        raise RuntimeError("same-checkout handoff successor owner is invalid")
    record = _read_state(_state_root() / f"{lane_id}.json")
    if not isinstance(record, dict):
        raise RuntimeError("same-checkout handoff journal is missing")
    handoff = record.get("checkout_handoff")
    inputs = record.get("inputs") or {}
    pending_import = record.get("error_class") == "CHECKOUT_OBJECT_IMPORT_PENDING"
    import_record = record.get("object_import") or {}
    permitted_state = record.get("error_class") == "CHECKOUT_HANDOFF_PENDING" or (
        allow_pending_import and pending_import
        and isinstance(handoff, dict)
        and import_record.get("state") == "pending"
        and import_record.get("handoff_sha256") == handoff.get("handoff_sha256")
        and import_record.get("target_head") == inputs.get("base_head")
    )
    if (
        not isinstance(handoff, dict)
        or record.get("state") != "outcome_unknown"
        or not permitted_state
        or not _direct_controller_record(record)
        or record.get("inputs_sha256") != _sha(inputs)
        or handoff.get("successor_inputs_sha256") != _sha(inputs)
        or ensure_inputs.get("identity_supersession") != _handoff_supersession(handoff)
        or {k: v for k, v in ensure_inputs.items() if k not in {"repo_common_dir", "checkout_key"}}
           != worktree_ensure._normalize_inputs(_ensure_parameters(
                inputs, record["lifecycle_source"], handoff
            ))
    ):
        raise RuntimeError("same-checkout handoff journal does not authorize identity CAS")
    prior = _read_state(_state_root() / f"{handoff['predecessor_lane_id']}.json")
    if prior is None or prior.get("receipt_sha256") != handoff["predecessor_receipt_sha256"]:
        raise RuntimeError("same-checkout handoff predecessor receipt drifted")
    snapshots = (record.get("lease_receipt") or {}).get("leases") or []
    if (
        not snapshots or sorted(row["resource_key"] for row in snapshots) != inputs["resource_keys"]
        or handoff.get("successor_lease_snapshot_sha256") != _sha([
            _lease_snapshot(row, owner_id=owner)
            for row in sorted(snapshots, key=lambda row: row["resource_key"])
        ])
    ):
        raise RuntimeError("same-checkout handoff successor lease scope or generation binding drifted")
    if not require_live_leases:
        return handoff
    recovery = record.get("handoff_recovery_lease")
    if recovery is not None:
        if (
            not isinstance(recovery, dict)
            or recovery.get("state") != "acquired"
            or recovery.get("handoff_sha256") != handoff["handoff_sha256"]
            or recovery.get("owner_id") != owner
            or not isinstance(recovery.get("lease_receipt"), dict)
            or recovery["lease_receipt"].get("owner_id") != owner
            or recovery.get("lease_receipt_sha256") != _sha(recovery["lease_receipt"])
        ):
            raise RuntimeError("same-checkout handoff recovery lease journal invalid")
        snapshots = recovery["lease_receipt"].get("leases") or []
        if sorted(row["resource_key"] for row in snapshots) != inputs["resource_keys"]:
            raise RuntimeError("same-checkout handoff recovery lease scope drifted")
    for row in snapshots:
        observed = resources.inspect_resource(row["resource_key"])
        if (
            observed is None
            or not _same_handoff_lease_generation(
                _lease_snapshot(row, owner_id=owner), _lease_snapshot(observed, owner_id=owner),
            )
            or observed["expires_at_unix"] <= int(time.time()) + SUCCESSOR_HANDOFF_MIN_LEASE_REMAINING_SECONDS
        ):
            raise RuntimeError("same-checkout handoff successor lease generation drifted")
    return handoff


def _advance_same_checkout_handoff(
    ensure_inputs: dict[str, Any], handoff: dict[str, Any],
    runner: Callable[[Path, list[str]], dict[str, Any]],
) -> None:
    """Advance only a journal-bound clean published predecessor, then allow identity CAS.

    The outer pending Work Lane intent precedes all Git effects. A partial Git
    effect stays fenced: never reset, force or compensate from an uncertain tree.
    An exact clean target is a readback, not a reason to run the Git effect again.
    """
    old = handoff.get("advance_from_head")
    if old is None:
        return
    from grabowski_checkout_identity import _current_generation, _load_evidence
    from grabowski_post_merge_sync_apply import _run, _tree, _stdout

    with checkouts._operation_lock(), closing(checkouts._database()) as connection, closing(resources._database()) as resource_guard:
        connection.execute("BEGIN IMMEDIATE")
        resource_guard.execute("BEGIN IMMEDIATE")
        if _same_checkout_handoff_journal(ensure_inputs) != handoff:
            raise RuntimeError("same-checkout advancement journal changed")
        record = _read_state(_state_root() / f"{handoff['successor_lane_id']}.json")
        prior = _read_state(_state_root() / f"{handoff['predecessor_lane_id']}.json")
        inputs = record["inputs"]
        target = Path(inputs["target_path"])
        head, branch = inputs["base_head"], inputs["branch"]
        if branch in {"main", "master"} or old == head:
            raise RuntimeError("same-checkout advancement requires a non-protected descendant branch")
        workspace = _same_checkout_workspace_preimage(prior, inputs, allowed_predecessor_head=old)
        if any(workspace[k] != handoff.get(k) for k in ("checkout_key", "physical_checkout")):
            raise RuntimeError("same-checkout advancement physical identity drifted")
        if "advance_from_head" not in workspace:
            return
        if _committed_handoff_reservation(ensure_inputs, handoff, connection):
            raise RuntimeError("same-checkout advancement cannot change a committed successor")
        current = _same_checkout_local_preimage(
            prior, inputs, _load_evidence(connection, handoff["checkout_key"], checkouts._now()),
            _current_generation(connection, handoff["checkout_key"]),
            allow_published_predecessor=True,
        )
        if (current.get("advance_from_head") != old
                or any(current[k] != handoff.get(k) for k in current)):
            raise RuntimeError("same-checkout advancement preimage drifted")
        if _handoff_publication(prior, _terminal_closeout_assessment(prior),
                                successor_head=head) != handoff["publication"]:
            raise RuntimeError("same-checkout advancement publication drifted")
        # No in-progress Git operation or hidden index state may be consumed.
        git_dir = Path(workspace["physical_checkout"]["git_dir"]["path"])
        if any(os.path.lexists(git_dir / name) for name in (
            "MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "REBASE_HEAD",
            "rebase-merge", "rebase-apply", "sequencer", "BISECT_LOG", "index.lock",
        )):
            raise RuntimeError("same-checkout advancement has an in-progress Git operation")
        if _same_checkout_handoff_journal(ensure_inputs) != handoff:
            raise RuntimeError("same-checkout advancement lease changed before Git effect")
        # Reuse the native sync's non-destructive index transition and ref CAS.
        # The resource writer slot and checkout operation lock are held through
        # exact readback. The runner is the existing server-owned Git runner.
        ref = f"refs/heads/{branch}"
        if _stdout(_run(target, runner, ["symbolic-ref", "HEAD"])) != ref:
            raise RuntimeError("same-checkout advancement branch changed")
        if _stdout(_run(target, runner, ["rev-parse", "--verify", ref])) != old:
            raise RuntimeError("same-checkout advancement ref changed")
        physical_checkout.verify_physical_checkout_identity(handoff["physical_checkout"])
        _run(target, runner, ["--no-replace-objects", "-c", "submodule.recurse=false",
                              "read-tree", "-u", "-m", old, head])
        target_tree = _tree(target, runner, head)
        if (_stdout(_run(target, runner, ["write-tree"])).lower() != target_tree
                or _run(target, runner, ["diff", "--quiet", "--"], allowed_returncodes=(0, 1))["returncode"] != 0):
            raise RuntimeError("same-checkout advancement index or worktree differs from target")
        physical_checkout.verify_physical_checkout_identity(handoff["physical_checkout"])
        _run(target, runner, ["update-ref", "--no-deref", ref, head, old])
        final = _same_checkout_workspace_preimage(prior, inputs)
        if any(final[k] != handoff.get(k) for k in ("checkout_key", "physical_checkout")):
            raise RuntimeError("same-checkout advancement post-state physical identity drifted")
        if _handoff_publication(prior, _terminal_closeout_assessment(prior),
                                successor_head=head) != handoff["publication"]:
            raise RuntimeError("same-checkout advancement publication changed during effect")


def _validate_same_checkout_handoff_reservation_replay(ensure_inputs: dict[str, Any]) -> None:
    handoff = _same_checkout_handoff_journal(ensure_inputs)
    record = _read_state(_state_root() / f"{handoff['successor_lane_id']}.json")
    prior = _read_state(_state_root() / f"{handoff['predecessor_lane_id']}.json")
    if prior is None or prior.get("receipt_sha256") != handoff["predecessor_receipt_sha256"]:
        raise RuntimeError("same-checkout handoff predecessor receipt drifted")
    workspace = _same_checkout_workspace_preimage(prior, record["inputs"])
    if (
        workspace["checkout_key"] != handoff["checkout_key"]
        or workspace["physical_checkout"] != handoff["physical_checkout"]
    ):
        raise RuntimeError("same-checkout handoff reservation replay physical identity drifted")


def _validate_same_checkout_handoff_cas(
    ensure_inputs: dict[str, Any], evidence: dict[str, Any], generation: dict[str, Any] | None,
) -> None:
    # The checkout transaction excludes competing checkout generation changes.
    # Lane receipts and lease observations are separate stores; this is a
    # fresh preimage check, not a transaction spanning those stores.
    handoff = _same_checkout_handoff_journal(ensure_inputs)
    record = _read_state(_state_root() / f"{handoff['successor_lane_id']}.json")
    prior = _read_state(_state_root() / f"{handoff['predecessor_lane_id']}.json")
    if prior is None or prior.get("receipt_sha256") != handoff["predecessor_receipt_sha256"]:
        raise RuntimeError("same-checkout handoff predecessor receipt drifted")
    current = _same_checkout_local_preimage(prior, record["inputs"], evidence, generation)
    if any(current[key] != handoff.get(key) for key in current):
        raise RuntimeError("same-checkout handoff CAS preimage drifted")


def _ensure_idempotency_key(lane_id: str, handoff: dict[str, Any] | None = None) -> str:
    # Each newly derived, server-bound handoff attempt has its own immutable
    # inner receipt. Recovery of a committed attempt retains the same digest.
    return f"work-acquire:{lane_id}" + (
        f":{handoff['handoff_sha256']}" if handoff is not None else ""
    )


def _ensure_parameters(
    inputs: dict[str, Any], lifecycle_source: dict[str, str],
    handoff: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        **({"identity_supersession": _handoff_supersession(handoff)} if handoff is not None else {}),
        "repo": inputs["repo"],
        "target_path": inputs["target_path"],
        "branch": inputs["branch"],
        "base_head": inputs["base_head"],
        "lease_owner_id": inputs["lease_owner_id"],
        "purpose": inputs["purpose"],
        "source_kind": lifecycle_source["kind"],
        "source_id": lifecycle_source["id"],
        "artifact_class": inputs["artifact_class"],
        "retention_until_unix": inputs["retention_until_unix"],
        "idempotency_key": _ensure_idempotency_key(inputs["lane_id"], handoff),
        "system_convergence": inputs["system_convergence"],
        "system_convergence_plan_sha256": inputs["system_convergence_plan"][
            "plan_sha256"
        ],
    }


def _lane_authority(
    inputs: dict[str, Any], lifecycle_source: dict[str, str]
) -> dict[str, Any]:
    return {
        "controller": inputs["controller"],
        "scoped_writer": inputs["scoped_writer"],
        "source": inputs["source"],
        "lifecycle_source": lifecycle_source,
        "writer_effects": [
            "implement",
            "test",
            "commit",
            "push",
            "pull-request-create-or-update",
        ],
        "controller_only_effects": [
            "merge",
            "deployment",
            "bureau-terminalization",
            "closeout",
        ],
        "single_writer_scope": "overlapping-resource-lane",
    }


def _work_lane_lease_metadata(
    inputs: dict[str, Any], lifecycle_source: dict[str, str],
) -> dict[str, Any]:
    return {
        "schema_version": 1, "kind": LANE_KIND,
        "lane_id": inputs["lane_id"],
        "controller_actor": inputs["controller"]["actor"],
        "controller_role": "controller",
        "scoped_writer_actor": (inputs["scoped_writer"] or {}).get("actor"),
        "source": inputs["source"], "lifecycle_source": lifecycle_source,
        "repo": inputs["repo"], "branch": inputs["branch"],
        "target_path": inputs["target_path"],
    }


def _committed_handoff_reservation(
    ensure_inputs: dict[str, Any], handoff: dict[str, Any],
    connection: sqlite3.Connection,
) -> bool:
    """Distinguish a committed exact CAS from a fresh publication admission.

    This is observation only. The native prepare transaction revalidates the
    reservation, current generation, physical checkout and live lease before
    completing any effects. An aborted or superseded intent is not absence.
    """
    from grabowski_checkout_identity import (
        _current_generation, _intent_key, _requested_identity,
    )
    prepared = {
        **ensure_inputs, "checkout_key": handoff["checkout_key"],
        "repo_common_dir": handoff["physical_checkout"]["common_dir"]["path"],
    }
    identity = _requested_identity(prepared)
    intent = _intent_key(prepared, identity)
    reservation = connection.execute(
        "SELECT * FROM checkout_identity_reservations WHERE intent_key=?", (intent,),
    ).fetchone()
    if reservation is None:
        return False
    generation = _current_generation(connection, handoff["checkout_key"])
    if (
        generation is None or generation["generation_id"] != reservation["generation_id"]
        or generation["state"] not in {"reserved", "active"}
        or reservation["state"] not in {"reserved", "active"}
        or reservation["action"] != "supersession"
        or reservation["checkout_key"] != handoff["checkout_key"]
        or json.loads(reservation["requested_identity_json"]) != identity
        or json.loads(generation["identity_json"]) != identity
        or json.loads(reservation["supersession_json"] or "null") != _handoff_supersession(handoff)
    ):
        raise RuntimeError("handoff recovery reservation is no longer current")
    return True


def _check_handoff_publication_before_reservation(
    ensure_inputs: dict[str, Any], handoff: dict[str, Any], prior: dict[str, Any],
) -> None:
    # Once the identity CAS commits, replay completes that local transaction;
    # it does not assert that the historical PR is still open. Fresh effects
    # continue to require live publication admission.
    connection = checkouts._readonly_connection(checkouts.CHECKOUT_DB)
    if connection is None:
        raise RuntimeError("handoff recovery checkout store unavailable")
    with closing(connection):
        connection.execute("BEGIN")
        committed = _committed_handoff_reservation(ensure_inputs, handoff, connection)
    if not committed and _handoff_publication(
        prior, _terminal_closeout_assessment(prior),
        successor_head=handoff["publication"]["head_sha"],
    ) != handoff["publication"]:
        raise RuntimeError("handoff recovery publication drifted")


def _recover_expired_handoff_leases(
    existing: dict[str, Any], inputs: dict[str, Any],
    lifecycle_source: dict[str, str], receipt_path: Path,
    *, acquire_resources_fn: Callable[..., dict[str, Any]],
    inspect_resource_fn: Callable[[str], dict[str, Any] | None],
) -> dict[str, Any]:
    """Acquire fresh authority for an unfinished native handoff, never renew an expired lease.

    The caller holds the exact lane lock. Original handoff/lease evidence stays
    immutable. A lost acquisition response is replayed only via native
    same-owner/same-metadata admission, not by accepting unbound observed rows.
    No ensure effect is authorized until the complete new bundle is persisted.
    """
    ensure_inputs = worktree_ensure._normalize_inputs(
        _ensure_parameters(inputs, lifecycle_source, existing["checkout_handoff"])
    )
    pending_import = existing.get("error_class") == "CHECKOUT_OBJECT_IMPORT_PENDING"
    handoff = _same_checkout_handoff_journal(
        ensure_inputs, require_live_leases=False, allow_pending_import=pending_import,
    )
    prior = _read_state(_state_root() / f"{handoff['predecessor_lane_id']}.json")
    if prior is None:
        raise RuntimeError("handoff predecessor missing")
    workspace = _same_checkout_workspace_preimage(
        prior, inputs, allowed_predecessor_head=handoff.get("advance_from_head"),
    )
    if workspace["checkout_key"] != handoff["checkout_key"] or workspace["physical_checkout"] != handoff["physical_checkout"]:
        raise RuntimeError("handoff recovery physical identity drifted")
    # Confirm the existing reservation (or untouched predecessor) before
    # acquiring resources. The native prepare CAS repeats this at the effect.
    from grabowski_checkout_identity import _current_generation, _load_evidence
    connection = checkouts._readonly_connection(checkouts.CHECKOUT_DB)
    if connection is None:
        raise RuntimeError("handoff recovery checkout store unavailable")
    with closing(connection):
        connection.execute("BEGIN")
        committed = _committed_handoff_reservation(ensure_inputs, handoff, connection)
        if not committed:
            current = _same_checkout_local_preimage(
                prior, inputs, _load_evidence(connection, handoff["checkout_key"], checkouts._now()),
                _current_generation(connection, handoff["checkout_key"]),
                allow_published_predecessor="advance_from_head" in handoff,
                defer_missing_successor_ancestry=pending_import,
            )
            if any(current[key] != handoff.get(key) for key in current):
                raise RuntimeError("handoff recovery initial preimage drifted")
    if not committed and _handoff_publication(
        prior, _terminal_closeout_assessment(prior),
        successor_head=handoff["publication"]["head_sha"],
    ) != handoff["publication"]:
        raise RuntimeError("handoff recovery publication drifted")
    owner = inputs["lease_owner_id"]
    # Reentry is legal only with fresh native lease admission. A foreign
    # resource is not a stale lease to replace.
    for key in inputs["resource_keys"]:
        current = inspect_resource_fn(key)
        if current is not None and current["owner_id"] != owner:
            raise LeaseAcquisitionOutcomeUnknown("handoff recovery resource has a foreign owner")
    plan = _resource_acquisition_plan(inputs["resource_keys"])
    journal = {
        "state": "acquiring", "owner_id": owner,
        "handoff_sha256": handoff["handoff_sha256"],
        "previous": existing.get("handoff_recovery_lease", {}).get("lease_receipt_sha256"),
        "started_at_unix": int(time.time()),
    }
    existing = _write_state(receipt_path, {**existing, "handoff_recovery_lease": journal})
    acquisitions = []
    for group in plan:
        receipt = acquire_resources_fn(
            owner, group["resource_keys"], purpose=inputs["purpose"],
            ttl_seconds=inputs["ttl_seconds"], metadata=_work_lane_lease_metadata(inputs, lifecycle_source),
        )
        acquisitions.append(_acquisition_evidence(group, receipt, owner_id=owner))
    bundle = _acquisition_bundle(owner, plan, acquisitions)
    for row in bundle["leases"]:
        current = inspect_resource_fn(row["resource_key"])
        if (
            current is None
            or _lease_snapshot(current, owner_id=owner) != _lease_snapshot(row, owner_id=owner)
            or current["expires_at_unix"] <= int(time.time()) + SUCCESSOR_HANDOFF_MIN_LEASE_REMAINING_SECONDS
        ):
            raise LeaseAcquisitionOutcomeUnknown("handoff recovery acquired lease drifted")
    return _write_state(receipt_path, {
        **existing, "handoff_recovery_lease": {
            **journal, "state": "acquired", "lease_receipt": bundle,
            "lease_receipt_sha256": _sha(bundle),
        },
    })


def _recover_pending_object_import(
    existing: dict[str, Any], inputs: dict[str, Any],
    lifecycle_source: dict[str, str], receipt_path: Path,
) -> dict[str, Any]:
    """Resolve the object-only effect before granting checkout CAS authority."""
    handoff = _same_checkout_handoff_journal(
        worktree_ensure._normalize_inputs(
            _ensure_parameters(inputs, lifecycle_source, existing["checkout_handoff"])
        ),
        allow_pending_import=True,
    )
    prior = _read_state(_state_root() / f"{handoff['predecessor_lane_id']}.json")
    if prior is None:
        raise RuntimeError("same-checkout import predecessor is missing")
    recovery = existing.get("handoff_recovery_lease")
    acquired = recovery["lease_receipt"] if recovery is not None else existing["lease_receipt"]

    def readback(outcome: str) -> None:
        nonlocal existing
        existing = _write_state(receipt_path, {
            **existing, "object_import": {
                **existing["object_import"], "last_readback": outcome,
                "readback_at_unix": int(time.time()),
            },
        })

    def record_intent(intent: dict[str, Any]) -> None:
        nonlocal existing
        if intent != handoff:
            raise RuntimeError("same-checkout import retry intent differs")
        # An absent exact target permits another *object-only* fetch after
        # live owner/checkout/PR readback. It does not prove no objects changed.
        previous = existing["object_import"]
        if previous.get("last_readback") != "target_absent":
            raise RuntimeError("same-checkout import retry lacks absent target readback")
        existing = _write_state(receipt_path, {
            **existing, "object_import": {
                **previous, "attempt_count": previous["attempt_count"] + 1,
                "last_fetch_intent_at_unix": int(time.time()),
                "last_fetch_lease_receipt_sha256": _sha(acquired),
            },
        })

    _derive_same_checkout_handoff(
        inputs, prior, acquired, record_import_intent=record_intent,
        expected_handoff=handoff, record_import_readback=readback,
    )
    return _write_state(receipt_path, {
        **existing, "error_class": "CHECKOUT_HANDOFF_PENDING",
        "error": None, "next_action": "reconcile_checkout_handoff",
        "object_import": {
            **existing["object_import"], "state": "verified",
            "last_readback": "exact_commit_present_and_bound",
            "readback_at_unix": int(time.time()),
        },
    })


def _recover_interrupted_ensure(
    existing: dict[str, Any],
    inputs: dict[str, Any],
    lifecycle_source: dict[str, str],
    receipt_path: Path,
    *,
    inspect_resource_fn: Callable[[str], dict[str, Any] | None],
    ensure_worktree_fn: Callable[..., dict[str, Any]],
    release_resources_fn: Callable[..., dict[str, Any]],
    renew_resources_fn: Callable[..., dict[str, Any]],
    acquire_resources_fn: Callable[..., dict[str, Any]],
    runner: Callable[[Path, list[str]], dict[str, Any]],
    audit_fn: Callable[[dict[str, Any]], None] | None,
) -> dict[str, Any] | None:
    """Converge a proven existing or absent Git effect; never retry creation or a writer."""
    pending_absence = (
        existing.get("error_class") == "VERIFIED_CREATE_ABSENT"
        and existing.get("effect_observed") is False
        and isinstance(existing.get("worktree_receipt"), dict)
        and existing.get("worktree_receipt", {}).get("error_class") == "VERIFIED_CREATE_ABSENT"
        and existing.get("compensation") is None
        and existing.get("next_action") == "reconcile_lease_compensation_before_retry"
    )
    pending_denial = (
        existing.get("error_class") == "CHECKOUT_HANDOFF_PENDING"
        and existing.get("effect_observed") is False
        and isinstance(existing.get("worktree_receipt"), dict)
        and existing["worktree_receipt"].get("error_class") == "CHECKOUT_HANDOFF_PREIMAGE_DENIED"
        and existing.get("compensation") is None
        and existing.get("next_action") == "reconcile_lease_compensation_before_retry"
    )
    if (
        (not (pending_absence or pending_denial) and (
            existing.get("error_class") not in {
                "ResourceSchemaInventoryChanged", "CHECKOUT_HANDOFF_PENDING",
                "CHECKOUT_OBJECT_IMPORT_PENDING", "FRESH_BASE_OBJECT_IMPORT_VERIFIED",
            }
            or existing.get("effect_observed") is not None
            or existing.get("worktree_receipt") is not None
        ))
        or existing.get("compensation") is not None
        or existing.get("acquisition") is not None
        or existing.get("writer_start") is not None
        or existing.get("writer_job") is not None
        or inputs.get("scoped_writer_command") is not None
    ):
        return None

    try:
        owner = inputs["lease_owner_id"]
        lease_receipt = existing.get("lease_receipt")
        if not isinstance(lease_receipt, dict) or lease_receipt.get("owner_id") != owner:
            raise LeaseAcquisitionOutcomeUnknown("interrupted ensure lacks original acquisition")
        snapshots = {
            row["resource_key"]: _lease_snapshot(row, owner_id=owner)
            for row in lease_receipt.get("leases", [])
        }
        original_snapshots = dict(snapshots)
        if sorted(snapshots) != inputs["resource_keys"] or len(snapshots) != len(
            lease_receipt["leases"]
        ):
            raise LeaseAcquisitionOutcomeUnknown("interrupted ensure lease scope differs")

        recovery_renewal_rows: dict[str, dict[str, Any]] = {}
        fresh_reentry = False
        pending_import = existing.get("error_class") == "CHECKOUT_OBJECT_IMPORT_PENDING"
        if pending_import or existing.get("error_class") == "CHECKOUT_HANDOFF_PENDING":
            recovery = existing.get("handoff_recovery_lease")
            if recovery is not None and recovery.get("state") == "acquired":
                snapshots = {
                    row["resource_key"]: _lease_snapshot(row, owner_id=owner)
                    for row in recovery["lease_receipt"]["leases"]
                }
                fresh_reentry = True
            if (recovery is not None and recovery.get("state") != "acquired") or any(
                inspect_resource_fn(key) is None for key in snapshots
            ):
                existing = _recover_expired_handoff_leases(
                    existing, inputs, lifecycle_source, receipt_path,
                    acquire_resources_fn=acquire_resources_fn, inspect_resource_fn=inspect_resource_fn,
                )
                snapshots = {
                    row["resource_key"]: _lease_snapshot(row, owner_id=owner)
                    for row in existing["handoff_recovery_lease"]["lease_receipt"]["leases"]
                }
                fresh_reentry = True
            # Keep the original journal/digest immutable. A renewal of its
            # exact lease generation is admissible, a replacement is not.
            for key, original in snapshots.items():
                current = inspect_resource_fn(key)
                if current is None:
                    raise LeaseAcquisitionOutcomeUnknown("handoff recovery lease missing")
                actual = _lease_snapshot(current, owner_id=owner)
                if (
                    not _same_handoff_lease_generation(original, actual)
                    or actual["expires_at_unix"] <= int(time.time())
                ):
                    raise LeaseAcquisitionOutcomeUnknown("handoff recovery lease expired or replaced")
                recovery_renewal_rows[key] = current
            for group in _resource_acquisition_plan(inputs["resource_keys"]):
                keys = [key for key in group["resource_keys"]
                        if recovery_renewal_rows[key]["expires_at_unix"] <=
                        int(time.time()) + SUCCESSOR_HANDOFF_MIN_LEASE_REMAINING_SECONDS]
                if not keys:
                    continue
                before = [_lease_snapshot(recovery_renewal_rows[key], owner_id=owner) for key in keys]
                renewed = renew_resources_fn(owner, keys, ttl_seconds=inputs["ttl_seconds"], expected_leases=before)
                if (
                    not isinstance(renewed, dict) or renewed.get("owner_id") != owner
                    or renewed.get("snapshot_guarded") is not True
                    or not isinstance(renewed.get("leases"), list)
                    or sorted(row["resource_key"] for row in renewed["leases"]) != sorted(keys)
                ):
                    raise LeaseAcquisitionOutcomeUnknown("handoff recovery renewal receipt invalid")
                for row in renewed["leases"]:
                    key = row["resource_key"]
                    actual = _lease_snapshot(row, owner_id=owner)
                    if not _same_handoff_lease_generation(snapshots[key], actual):
                        raise LeaseAcquisitionOutcomeUnknown("handoff recovery renewed a different generation")
                    recovery_renewal_rows[key] = row
            snapshots = {
                key: _lease_snapshot(row, owner_id=owner)
                for key, row in recovery_renewal_rows.items()
            }

        def inspect_exact(key: str) -> dict[str, Any]:
            current = inspect_resource_fn(key)
            expected = snapshots.get(key)
            if (
                expected is None or current is None
                or _lease_snapshot(current, owner_id=owner) != expected
                or expected["expires_at_unix"] <= int(time.time()) + 30
            ):
                raise LeaseAcquisitionOutcomeUnknown("interrupted ensure live lease changed")
            return current

        for key in snapshots:
            inspect_exact(key)
        if pending_import:
            existing = _recover_pending_object_import(existing, inputs, lifecycle_source, receipt_path)
        output = ensure_worktree_fn(
            _ensure_parameters(inputs, lifecycle_source, existing.get("checkout_handoff")), runner, inspect_exact,
            recover_existing_only=True,
        )
        if (pending_absence or pending_denial) and (
            not isinstance(output, dict)
            or output.get("durable_receipt_sha256") != existing["worktree_receipt"].get("durable_receipt_sha256")
            or output.get("error_class") != existing["worktree_receipt"].get("error_class")
        ):
            raise RuntimeError("verified no-effect receipt drifted before compensation")
        verified_denial = (
            existing.get("error_class") == "CHECKOUT_HANDOFF_PENDING"
            and isinstance(output, dict)
            and output.get("result_state") == "CONFLICT"
            and output.get("error_class") == "CHECKOUT_HANDOFF_PREIMAGE_DENIED"
            and output.get("replayed") is True
            and output.get("post_state", {}).get("classification") == "ALREADY_CORRECT"
            and output.get("lifecycle") is None
            and output.get("lifecycle_reservation") is None
            and re.fullmatch(r"[0-9a-f]{64}", str(output.get("durable_receipt_sha256") or ""))
        )
        if verified_denial or (
            isinstance(output, dict)
            and output.get("result_state") == "CONFLICT"
            and output.get("error_class") == "VERIFIED_CREATE_ABSENT"
            and output.get("replayed") is True
            and output.get("post_state", {}).get("classification") == "ABSENT"
            and (output.get("lifecycle_reservation") or {}).get("released") is True
            and ((output.get("lifecycle_reservation") or {}).get("identity_transition") or {}).get("state") == "aborted"
            and re.fullmatch(r"[0-9a-f]{64}", str(output.get("durable_receipt_sha256") or ""))
        ):
            # Preserve the terminal inner proof before any release. A failed
            # or interrupted compensation remains fenced by the existing journal.
            absent = {
                **existing,
                "state": "outcome_unknown",
                "decision": "HARD_BLOCK",
                "worktree_receipt": output,
                "error_class": "CHECKOUT_HANDOFF_PENDING" if verified_denial else "VERIFIED_CREATE_ABSENT",
                "error": output.get("error"),
                "effect_observed": False,
                "interrupted_ensure_recovery": {
                    "previous_receipt_sha256": (
                        existing["interrupted_ensure_recovery"]["previous_receipt_sha256"]
                        if pending_absence or pending_denial else existing["receipt_sha256"]
                    ),
                    "same_lease_generations": not fresh_reentry,
                    "fresh_lease_authority": fresh_reentry,
                    "git_create_repeated": False,
                    "worktree_receipt_sha256": output["durable_receipt_sha256"],
                },
                "next_action": "reconcile_lease_compensation_before_retry",
                "updated_at_unix": int(time.time()),
            }
            _write_state(receipt_path, absent)
            plan = _resource_acquisition_plan(inputs["resource_keys"])
            compensation_receipt = (
                existing["handoff_recovery_lease"]["lease_receipt"]
                if verified_denial and fresh_reentry else lease_receipt
            )
            if len(plan) == 1:
                acquisitions = [_acquisition_evidence(plan[0], compensation_receipt, owner_id=owner)]
            elif verified_denial and fresh_reentry:
                group_receipts = compensation_receipt.get("acquisitions", [])
                if len(group_receipts) != len(plan):
                    raise LeaseAcquisitionOutcomeUnknown("handoff denial lacks recovery acquisition groups")
                acquisitions = [
                    _acquisition_evidence(group, receipt, owner_id=owner)
                    for group, receipt in zip(plan, group_receipts)
                ]
                if _acquisition_bundle(owner, plan, acquisitions) != compensation_receipt:
                    raise LeaseAcquisitionOutcomeUnknown("handoff denial recovery acquisition binding differs")
            else:
                acquisitions = existing.get("lease_acquisition_groups")
                if (
                    existing.get("acquisition_plan") != plan
                    or not isinstance(acquisitions, list)
                    or len(acquisitions) != len(plan)
                    or _acquisition_bundle(owner, plan, acquisitions) != lease_receipt
                ):
                    raise LeaseAcquisitionOutcomeUnknown("no-effect recovery lacks original acquisition groups")
            for key in snapshots:
                inspect_exact(key)
            if verified_denial:
                # A recovery acquisition can describe surviving attempt leases
                # as preserved. Only genuinely pre-existing generations from
                # the original attempt are preserved during compensation.
                original_preserved = lease_receipt.get("preserved")
                if (
                    not isinstance(original_preserved, list)
                    or any(not isinstance(key, str) for key in original_preserved)
                    or len(set(original_preserved)) != len(original_preserved)
                    or not set(original_preserved).issubset(original_snapshots)
                ):
                    raise LeaseAcquisitionOutcomeUnknown("handoff denial original preserved-set binding invalid")
                preserved = {
                    key for key in original_preserved
                    if _same_handoff_lease_generation(original_snapshots[key], snapshots[key])
                }
                acquisitions = [
                    {
                        **acquisition,
                        "attempt_lease_snapshots": [
                            snapshots[key] for key in acquisition["resource_keys"]
                            if key not in preserved
                        ],
                    }
                    for acquisition in acquisitions
                ]
            compensation, complete = _compensate_acquisitions(
                owner_id=owner, plan=plan, acquisitions=acquisitions,
                release_resources_fn=release_resources_fn, receipt_path=receipt_path,
                base_record=absent, lease_receipt=compensation_receipt,
            )
            record = _write_state(receipt_path, {
                **absent,
                "state": "blocked" if complete else "outcome_unknown",
                "decision": "AUTO_PREPARE_FAILED" if complete else "HARD_BLOCK",
                "compensation": compensation,
                "error_class": output["error_class"] if complete else absent["error_class"],
                "next_action": (
                    "retry_after_definite_handoff_denial" if complete and verified_denial
                    else "plan_new_lane_after_verified_absence" if complete
                    else "reconcile_lease_compensation_before_retry"
                ),
            })
            if audit_fn is not None:
                audit_fn({
                    "operation": "work-acquire",
                    "lane_id": inputs["lane_id"],
                    "state": record["state"],
                    "inputs_sha256": record["inputs_sha256"],
                    "effect_observed": False,
                    "worktree_receipt_sha256": output["durable_receipt_sha256"],
                })
            return {**record, "durable_receipt_path": str(receipt_path), "replayed": True}
        if (
            not isinstance(output, dict)
            or output.get("result_state") not in SUCCESS_STATES
            or output.get("replayed") is not True
            or not output.get("post_state", {}).get("matches_requested_state")
            or not isinstance(output.get("lifecycle"), dict)
        ):
            raise RuntimeError("interrupted ensure did not establish the exact existing effect")

        candidate = {
            **existing,
            "state": "ready",
            "worktree_receipt": output,
            **({
                "lease_receipt": {
                    **(existing["handoff_recovery_lease"]["lease_receipt"] if fresh_reentry else lease_receipt),
                    "leases": [recovery_renewal_rows[key] for key in sorted(recovery_renewal_rows)],
                    "expires_at_unix": min(row["expires_at_unix"] for row in recovery_renewal_rows.values()),
                },
                "handoff_recovery_original_lease_receipt": lease_receipt,
            } if recovery_renewal_rows else {}),
        }
        preimage = _continuation_preimage(candidate, inputs, lifecycle_source, runner)
        if (
            preimage is None or preimage.get("head") != inputs["base_head"]
            or preimage.get("dirty") or preimage.get("tracked_index_dirty")
            or preimage.get("tracked_worktree_dirty") or preimage.get("untracked_count")
        ):
            raise RuntimeError("interrupted ensure checkout no longer has the exact clean state")
        with _continuation_authorization_guard(preimage):
            for key in snapshots:
                inspect_exact(key)
            record = _write_state(
                receipt_path,
                {
                    **{key: value for key, value in candidate.items()
                       if key not in {"error", "error_class", "next_action"}},
                    "decision": "CONTINUE_EXISTING",
                    "effect_observed": True,
                    "authority": _lane_authority(inputs, lifecycle_source),
                    "continuation_preimage": preimage,
                    "attempt_count": int(existing.get("attempt_count", 0)) + 1,
                    "updated_at_unix": int(time.time()),
                    "next_action": (
                        "start_scoped_writer" if inputs["scoped_writer"]
                        else "controller_execute"
                    ),
                    "interrupted_ensure_recovery": {
                        "previous_receipt_sha256": existing["receipt_sha256"],
                        "error_class": existing["error_class"],
                        "error": existing.get("error"),
                        "same_lease_generations": not fresh_reentry,
                        "fresh_lease_authority": fresh_reentry,
                        "git_create_repeated": False,
                    },
                },
            )
    except Exception as exc:
        # Do not project a stale outer receipt after a durable absence proof
        # or compensation intent was already written.
        latest = _read_state(receipt_path) or existing
        return {
            **latest,
            "durable_receipt_path": str(receipt_path),
            "replayed": True,
            "recovery_blocker": f"{type(exc).__name__}: {str(exc)[:512]}",
        }
    if audit_fn is not None:
        audit_fn({
            "operation": "work-acquire",
            "lane_id": inputs["lane_id"],
            "state": record["state"],
            "inputs_sha256": record["inputs_sha256"],
            "effect_observed": True,
        })
    return {**record, "durable_receipt_path": str(receipt_path), "replayed": True}


def acquire_work(
    parameters: dict[str, Any],
    *,
    acquire_resources_fn: Callable[..., dict[str, Any]] = resources.acquire_resources,
    release_resources_fn: Callable[..., dict[str, Any]] = resources.release_resources,
    inspect_resource_fn: Callable[[str], dict[str, Any] | None] = resources.inspect_resource,
    lease_inventory_fn: Callable[..., list[dict[str, Any]]] | None = None,
    renew_resources_fn: Callable[..., dict[str, Any]] = resources.renew_resources,
    ensure_worktree_fn: Callable[..., dict[str, Any]] = worktree_ensure.ensure_worktree,
    runner: Callable[[Path, list[str]], dict[str, Any]] = _git_runner,
    start_writer_fn: Callable[..., dict[str, Any]] = _start_scoped_writer,
    read_writer_status_fn: Callable[[str], dict[str, Any]] = _read_scoped_writer_status,
    audit_fn: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    deadline = parameters.get("retention_until_unix") if isinstance(parameters, dict) else None
    expired = type(deadline) is int and 0 <= deadline <= checkouts._now()
    inputs = _normalize(parameters, require_fresh_retention=not expired)
    writer_argv = inputs.pop("_scoped_writer_argv")
    lane_id = inputs["lane_id"]
    inputs_sha256 = _sha(inputs)
    source_kind = inputs["source"]["kind"]
    if source_kind not in WORK_SOURCE_KINDS:
        allowed = ", ".join(sorted(WORK_SOURCE_KINDS))
        raise ValueError(f"source_kind must be one of {allowed}")
    lifecycle_source = _lifecycle_source(inputs)
    acquisition_plan = _resource_acquisition_plan(inputs["resource_keys"])
    inventory_fn = resources.list_resources if lease_inventory_fn is None else lease_inventory_fn
    if not callable(inventory_fn):
        raise TypeError("lease_inventory_fn must be callable")
    with _lane_lock(lane_id) as receipt_path:
        existing = _read_state(receipt_path)
        if existing is not None and existing.get("inputs_sha256") != inputs_sha256:
            raise RuntimeError("work-lane identity collision")
        if existing is not None and _terminal_closeout_assessment(existing) is not None:
            # Preserve the durable receipt; do not present its historic ready
            # state and controller authority as current execution permission.
            return {
                **{key: value for key, value in existing.items() if key != "receipt_sha256"},
                "state": "terminal", "decision": "TERMINAL_CLOSEOUT_RECORDED",
                "authority": None, "next_action": "none",
                "historical_receipt_sha256": existing["receipt_sha256"],
                "durable_receipt_path": str(receipt_path), "replayed": True,
            }
        # The original deadline is part of the lane hash. Only an exact, retained
        # controller checkout may use it for lookup after a lifecycle renewal.
        retained = None
        if expired:
            if (
                existing is None or not _resumable_checkout(existing)
                or inputs["scoped_writer"] is not None
                or existing.get("writer_job") or existing.get("writer_start")
                or existing.get("checkout_handoff")
                or _pending_source_publication(existing) is not None
            ):
                raise ValueError("retention_until_unix must be in the future")
            retained = _continuation_preimage(
                existing, inputs, existing.get("lifecycle_source") or lifecycle_source, runner
            )
            if retained is None:
                raise RuntimeError("expired lane requires a retained physical checkout")
        if existing is not None and (pending_publication := _pending_source_publication(existing)) is not None:
            try:
                checkout = Path(inputs["target_path"])
                physical = _source_publication_checkout(
                    existing, checkout, pending_publication["branch"], pending_publication["head"],
                )
                if physical["physical_identity_sha256"] != pending_publication["physical_identity_sha256"]:
                    raise RuntimeError("source publication physical checkout changed")
                observed = _source_publication_remote_head(
                    checkout, pending_publication["branch"], pending_publication["remote"],
                )
                if observed == pending_publication["head"]:
                    publication_state = "verified"
                elif observed == pending_publication["before_remote_head"]:
                    publication_state = "original_ref_observed"
                else:
                    raise RuntimeError("source publication remote outcome drifted")
                # This is readback, not a replay of the effect and not proof
                # that no objects were transferred. Normal admission below
                # independently re-establishes the current writer leases.
                existing = _write_state(receipt_path, {
                    **existing, "source_publication": {
                        **pending_publication, "state": publication_state,
                        "observed_remote_head": observed, "readback_at_unix": int(time.time()),
                    },
                })
            except Exception as exc:
                return {
                    **{k: v for k, v in existing.items() if k != "receipt_sha256"},
                    "state": "outcome_unknown", "decision": "HARD_BLOCK",
                    "authority": None, "next_action": "reconcile_source_publication",
                    "historical_receipt_sha256": existing["receipt_sha256"],
                    "durable_receipt_path": str(receipt_path), "replayed": True,
                    "recovery_blocker": f"{type(exc).__name__}: {str(exc)[:512]}",
                }
        predecessor = _same_checkout_predecessor(inputs)
        if predecessor is not None:
            lifecycle_source = {"kind": "work_lane", "id": lane_id}
        prior_handoff = existing.get("checkout_handoff") if existing else None
        if (
            prior_handoff is not None and predecessor is None
            and existing.get("state") == "blocked"
            and existing.get("effect_observed") is False
            and (existing.get("compensation") or {}).get("state") == "complete"
        ):
            # A fully compensated attempt had no identity effect. If the
            # checkout has since become unprotected, ordinary admission
            # must not inherit that obsolete handoff authorization.
            prior_handoff = None
        if prior_handoff is not None:
            lifecycle_source = existing["lifecycle_source"]
        elif existing is not None and existing.get("state") == "ready":
            # Historical receipts predate lifecycle_source. Preserve their
            # original derivation; only native handoffs rebind to a new lane.
            lifecycle_source = existing.get("lifecycle_source") or _lifecycle_source(inputs)
        if (
            existing is not None and existing.get("state") == "blocked"
            and existing.get("error_class") in {
                "VERIFIED_CREATE_ABSENT", "FRESH_BASE_IMPORT_OBSOLETE",
            }
            and existing.get("effect_observed") is False
            and (existing.get("compensation") or {}).get("state") == "complete"
        ):
            return {**existing, "durable_receipt_path": str(receipt_path), "replayed": True}
        if (
            existing is not None
            and _terminal_closeout_pending_assessment(existing) is not None
        ):
            return {
                **existing,
                "durable_receipt_path": str(receipt_path),
                "replayed": True,
                "closeout_pending": True,
                "decision": "TERMINAL_CLOSEOUT_PENDING",
                "next_action": "retry_terminal_closeout",
            }
        existing_writer_job = (
            existing.get("writer_job")
            if isinstance(existing, dict) and isinstance(existing.get("writer_job"), dict)
            else None
        )
        existing_writer_start = (
            existing.get("writer_start") if isinstance(existing, dict) else None
        )
        ambiguous_writer_start = (
            writer_argv is not None
            and existing is not None
            and existing_writer_job is None
            and existing.get("state") in {"writer_starting", "outcome_unknown"}
            and isinstance(existing_writer_start, dict)
            and existing_writer_start.get("state") in {"starting", "outcome_unknown"}
        )
        if ambiguous_writer_start:
            record = _write_state(
                receipt_path,
                {
                    **existing,
                    "state": "outcome_unknown",
                    "decision": "HARD_BLOCK",
                    "updated_at_unix": int(time.time()),
                    "writer_start": {
                        **existing_writer_start,
                        "state": "outcome_unknown",
                    },
                    "next_action": "readback_scoped_writer_before_retry",
                },
            )
            return {
                **record,
                "durable_receipt_path": str(receipt_path),
                "replayed": True,
            }
        # A lost response must remain replayable with the original hashed
        # deadline. Only a new direct task writer needs a fresh full lease window.
        if (writer_argv is not None and existing_writer_job is None
                and inputs["controller"]["actor"] == DIRECT_TASK_ACTOR):
            if inputs["retention_until_unix"] < checkouts._now() + inputs["ttl_seconds"]:
                raise ValueError("isolated_work retention must cover runtime and closeout")
            from grabowski_tasks import _workspace_scope_identity

            head, branch = _workspace_scope_identity(inputs["repo"])
            if branch not in {"main", "master"} or head != inputs["base_head"]:
                raise ValueError("isolated_work requires the exact primary branch HEAD")
        fresh_import = _fresh_base_import_record(existing, inputs)
        fresh_import_reentry = (
            existing is not None and existing.get("state") == "outcome_unknown"
            and existing.get("error_class") in {
                "FRESH_BASE_OBJECT_IMPORT_PENDING", "FRESH_BASE_OBJECT_IMPORT_VERIFIED",
            }
            and fresh_import is not None
            and existing.get("effect_observed") is None
            and existing.get("authority") is None
            and existing.get("compensation") is None
            and existing.get("acquisition") is None
            and existing.get("worktree_receipt") is None
            and predecessor is None and prior_handoff is None
            and existing_writer_job is None and existing_writer_start is None
            and not _fresh_base_import_has_inner_receipt(inputs, lifecycle_source)
        )
        if existing is not None and existing.get("state") == "outcome_unknown" and not fresh_import_reentry:
            recovered = _recover_interrupted_ensure(
                existing, inputs, lifecycle_source, receipt_path,
                inspect_resource_fn=inspect_resource_fn,
                ensure_worktree_fn=ensure_worktree_fn,
                release_resources_fn=release_resources_fn,
                renew_resources_fn=renew_resources_fn,
                acquire_resources_fn=acquire_resources_fn,
                runner=runner,
                audit_fn=audit_fn,
            )
            if recovered is not None:
                return recovered
            return {
                **existing,
                "durable_receipt_path": str(receipt_path),
                "replayed": True,
            }
        if existing is not None and existing.get("state") in {
            "acquiring",
            "compensating",
        }:
            record = _write_state(
                receipt_path,
                {
                    **existing,
                    "state": "outcome_unknown",
                    "decision": "HARD_BLOCK",
                    "updated_at_unix": int(time.time()),
                    "next_action": "reconcile_resource_leases_before_retry",
                },
            )
            return {
                **record,
                "durable_receipt_path": str(receipt_path),
                "replayed": True,
            }
        source = inputs["source"]
        if (
            source["kind"] == "operator_obligation"
            and operator_obligation.OBLIGATION_ID_RE.fullmatch(source["id"]) is None
        ):
            if existing is not None:
                raise RuntimeError(
                    "historical operator_obligation lane with noncanonical source_id "
                    "cannot resume effectful execution; reconcile it instead"
                )
            raise ValueError(
                "source_id for operator_obligation must match goo-[a-z0-9-]"
            )
        attempt = int(existing.get("attempt_count", 0)) + 1 if existing else 1
        base_record = {
            "kind": LANE_KIND,
            "schema_version": SCHEMA_VERSION,
            "lane_id": lane_id,
            "inputs_sha256": inputs_sha256,
            "inputs": inputs,
            "lifecycle_source": lifecycle_source,
            "attempt_count": attempt,
            "created_at_unix": existing.get("created_at_unix", int(time.time())) if existing else int(time.time()),
            "updated_at_unix": int(time.time()),
            **({"checkout_handoff": prior_handoff} if prior_handoff is not None else {}),
            **({"source_publication": existing["source_publication"]}
               if existing is not None and "source_publication" in existing else {}),
            **({"object_import": existing["object_import"]}
               if (prior_handoff is not None or fresh_import is not None)
               and isinstance(existing.get("object_import"), dict) else {}),
            **(
                {"writer_job": existing_writer_job}
                if existing_writer_job is not None
                else {}
            ),
            **(
                {"writer_start": existing_writer_start}
                if isinstance(existing_writer_start, dict)
                else {}
            ),
        }
        if retained is not None:
            # Keep the original ensure witness through lease conflicts. The
            # old lease receipt and authority are deliberately not inherited.
            base_record["worktree_receipt"] = existing["worktree_receipt"]
        metadata = _work_lane_lease_metadata(inputs, lifecycle_source)
        acquisitions: list[dict[str, Any]] = []
        for group_index, group in enumerate(acquisition_plan):
            _write_state(
                receipt_path,
                {
                    **base_record,
                    "state": "acquiring",
                    **_group_evidence_fields(acquisition_plan, acquisitions),
                    "acquisition": {
                        "state": "group_in_flight",
                        "group_index": group_index,
                        "contract_group": group["contract_group"],
                        "resource_keys": group["resource_keys"],
                        "completed_group_count": len(acquisitions),
                    },
                    "next_action": "acquire_resource_contract_group",
                },
            )
            try:
                acquisition_receipt = acquire_resources_fn(
                    inputs["lease_owner_id"],
                    group["resource_keys"],
                    purpose=inputs["purpose"],
                    ttl_seconds=inputs["ttl_seconds"],
                    metadata=metadata,
                    **(
                        {"_work_lane_no_renew_preserved": True}
                        if len(acquisition_plan) > 1 else {}
                    ),
                )
                acquisition = _acquisition_evidence(
                    group,
                    acquisition_receipt,
                    owner_id=inputs["lease_owner_id"],
                )
            except Exception as exc:
                lease_receipt = (
                    _acquisition_bundle(
                        inputs["lease_owner_id"], acquisition_plan, acquisitions
                    )
                    if acquisitions
                    else None
                )
                compensation: dict[str, Any] | None = None
                compensation_complete = True
                if acquisitions:
                    assert lease_receipt is not None
                    compensation, compensation_complete = _compensate_acquisitions(
                        owner_id=inputs["lease_owner_id"],
                        plan=acquisition_plan,
                        acquisitions=acquisitions,
                        release_resources_fn=release_resources_fn,
                        receipt_path=receipt_path,
                        base_record=base_record,
                        lease_receipt=lease_receipt,
                    )
                definite_failure = _definite_acquisition_failure(exc)
                state = (
                    "blocked"
                    if definite_failure and compensation_complete
                    else "outcome_unknown"
                )
                failure_evidence = {
                    "state": (
                        "failed" if definite_failure else "outcome_unknown"
                    ),
                    "group_index": group_index,
                    "contract_group": group["contract_group"],
                    "resource_keys": group["resource_keys"],
                    "completed_group_count": len(acquisitions),
                }
                record = _write_state(
                    receipt_path,
                    {
                        **base_record,
                        "state": state,
                        "decision": "HARD_BLOCK",
                        **(
                            {"lease_receipt": lease_receipt}
                            if lease_receipt is not None
                            else {}
                        ),
                        **_group_evidence_fields(acquisition_plan, acquisitions),
                        "acquisition": failure_evidence,
                        "error_class": type(exc).__name__,
                        "error": str(exc)[:2048],
                        "leases_acquired": (
                            False
                            if definite_failure and compensation_complete
                            else None
                        ),
                        "compensation": compensation,
                        **(
                            {
                                "next_action": (
                                    "reconcile_lease_compensation_before_retry"
                                    if not compensation_complete
                                    else "retry_after_resource_conflict_changes"
                                    if definite_failure
                                    else "reconcile_resource_acquisition_before_retry"
                                )
                            }
                            if state == "outcome_unknown"
                            else {}
                        ),
                    },
                )
                if audit_fn is not None:
                    audit_fn(
                        {
                            "operation": "work-acquire",
                            "lane_id": lane_id,
                            "state": state,
                            "inputs_sha256": inputs_sha256,
                        }
                    )
                return {
                    **record,
                    "durable_receipt_path": str(receipt_path),
                    "replayed": existing is not None,
                }
            acquisitions.append(acquisition)
            acquired_so_far = _acquisition_bundle(
                inputs["lease_owner_id"], acquisition_plan, acquisitions
            )
            _write_state(
                receipt_path,
                {
                    **base_record,
                    "state": "acquiring",
                    "lease_receipt": acquired_so_far,
                    **_group_evidence_fields(acquisition_plan, acquisitions),
                    "acquisition": {
                        "state": "group_acquired",
                        "group_index": group_index,
                        "contract_group": group["contract_group"],
                        "resource_keys": group["resource_keys"],
                        "completed_group_count": len(acquisitions),
                    },
                    "next_action": (
                        "acquire_resource_contract_group"
                        if len(acquisitions) < len(acquisition_plan)
                        else "ensure_worktree"
                    ),
                },
            )
        if len(acquisition_plan) > 1:
            try:
                _renew_preserved_multibatch_acquisitions(
                    owner_id=inputs["lease_owner_id"],
                    ttl_seconds=inputs["ttl_seconds"],
                    plan=acquisition_plan,
                    acquisitions=acquisitions,
                    renew_resources_fn=renew_resources_fn,
                    receipt_path=receipt_path,
                    base_record=base_record,
                )
            except Exception as exc:
                # A native renew may have committed before a lost response.
                # The durable in-flight record and exact snapshots are retained;
                # never claim rollback or start a writer on an ambiguous outcome.
                lease_receipt = _acquisition_bundle(
                    inputs["lease_owner_id"], acquisition_plan, acquisitions
                )
                # The preceding durable record may be the only evidence of a
                # committed renewal whose reply was lost. Do not overwrite
                # that exact in-flight snapshot when fencing the lane.
                renewal_journal = _read_state(receipt_path)
                if (
                    renewal_journal is None
                    or not isinstance(renewal_journal.get("acquisition"), dict)
                ):
                    raise LeaseAcquisitionOutcomeUnknown(
                        "preserved renewal journal cannot be recovered"
                    ) from exc
                record = _write_state(
                    receipt_path,
                    {
                        **base_record,
                        "state": "outcome_unknown",
                        "decision": "HARD_BLOCK",
                        "lease_receipt": lease_receipt,
                        **_group_evidence_fields(acquisition_plan, acquisitions),
                        "acquisition": renewal_journal["acquisition"],
                        "error_class": "MULTIBATCH_PRESERVED_RENEWAL_UNKNOWN",
                        "error": str(exc)[:2048],
                        "leases_acquired": None,
                        "next_action": "reconcile_lease_renewal_before_retry",
                    },
                )
                return {
                    **record,
                    "durable_receipt_path": str(receipt_path),
                    "replayed": existing is not None,
                }
        acquired = _acquisition_bundle(
            inputs["lease_owner_id"], acquisition_plan, acquisitions
        )
        group_evidence = _group_evidence_fields(acquisition_plan, acquisitions)

        def continuation_conflict(
            exc: Exception,
            worktree_receipt: dict[str, Any] | None,
            *,
            error_class: str = "WORKTREE_CONTINUATION_CONFLICT",
            writer_liveness: dict[str, Any] | None = None,
        ) -> dict[str, Any]:
            preserve_writer_authority = (
                existing_writer_job is not None
                and (
                    writer_liveness is None
                    or writer_liveness.get("terminal") is not True
                )
            )
            if preserve_writer_authority:
                record = _write_state(
                    receipt_path,
                    {
                        **base_record,
                        "state": "outcome_unknown",
                        "decision": "HARD_BLOCK",
                        "lease_receipt": acquired,
                        **group_evidence,
                        "worktree_receipt": worktree_receipt,
                        "writer_job": existing_writer_job,
                        **(
                            {"writer_start": existing_writer_start}
                            if isinstance(existing_writer_start, dict)
                            else {}
                        ),
                        "error_class": error_class,
                        "error": str(exc)[:2048],
                        **(
                            {"writer_liveness": writer_liveness}
                            if writer_liveness is not None
                            else {}
                        ),
                        "effect_observed": True,
                        "compensation": None,
                        "next_action": "readback_scoped_writer_before_retry",
                    },
                )
                if audit_fn is not None:
                    audit_fn(
                        {
                            "operation": "work-acquire",
                            "lane_id": lane_id,
                            "state": "outcome_unknown",
                            "decision": "HARD_BLOCK",
                            "inputs_sha256": inputs_sha256,
                            "effect_observed": True,
                        }
                    )
                return {
                    **record,
                    "durable_receipt_path": str(receipt_path),
                    "replayed": existing is not None,
                }

            compensation, compensation_complete = _compensate_acquisitions(
                owner_id=inputs["lease_owner_id"],
                plan=acquisition_plan,
                acquisitions=acquisitions,
                release_resources_fn=release_resources_fn,
                receipt_path=receipt_path,
                base_record=base_record,
                lease_receipt=acquired,
            )
            state = "blocked" if compensation_complete else "outcome_unknown"
            record = _write_state(
                receipt_path,
                {
                    **base_record,
                    "state": state,
                    "decision": "HARD_BLOCK",
                    "lease_receipt": acquired,
                    **group_evidence,
                    "worktree_receipt": worktree_receipt,
                    "error_class": error_class,
                    "error": str(exc)[:2048],
                    **(
                        {"writer_liveness": writer_liveness}
                        if writer_liveness is not None
                        else {}
                    ),
                    "effect_observed": False,
                    "compensation": compensation,
                    "next_action": (
                        "reconcile_managed_worktree_continuation"
                        if compensation_complete
                        else "reconcile_lease_compensation_before_retry"
                    ),
                },
            )
            if audit_fn is not None:
                audit_fn(
                    {
                        "operation": "work-acquire",
                        "lane_id": lane_id,
                        "state": state,
                        "decision": "HARD_BLOCK",
                        "inputs_sha256": inputs_sha256,
                        "effect_observed": False,
                    }
                )
            return {
                **record,
                "durable_receipt_path": str(receipt_path),
                "replayed": existing is not None,
            }

        if len(acquisition_plan) > 1:
            try:
                _verify_multibatch_live_lease_generations(
                    owner_id=inputs["lease_owner_id"],
                    required_keys=inputs["resource_keys"],
                    acquisitions=acquisitions, inventory_fn=inventory_fn,
                )
            except Exception as exc:
                return continuation_conflict(
                    exc, None, error_class="MULTIBATCH_LEASE_READBACK_DENIED",
                )

        writer_liveness: dict[str, Any] | None = None
        if existing_writer_job is not None:
            try:
                writer_liveness = _scoped_writer_liveness(
                    existing_writer_job, read_writer_status_fn
                )
            except Exception as exc:
                return continuation_conflict(
                    exc,
                    (
                        existing.get("worktree_receipt")
                        if isinstance(existing, dict)
                        else None
                    ),
                    error_class="SCOPED_WRITER_STATUS_UNCLEAR",
                )
            if writer_liveness["terminal"] is not True:
                return continuation_conflict(
                    RuntimeError(
                        "existing scoped writer is not proven terminal: "
                        + str(writer_liveness["final_status"])
                    ),
                    (
                        existing.get("worktree_receipt")
                        if isinstance(existing, dict)
                        else None
                    ),
                    error_class="SCOPED_WRITER_NOT_TERMINAL",
                    writer_liveness=writer_liveness,
                )

        try:
            continuation_preimage = retained if expired else _continuation_preimage(
                existing, inputs, lifecycle_source, runner
            )
        except Exception as exc:
            return continuation_conflict(
                exc,
                (
                    existing.get("worktree_receipt")
                    if isinstance(existing, dict)
                    else None
                ),
                writer_liveness=writer_liveness,
            )

        handoff = base_record.get("checkout_handoff")
        if predecessor is not None and continuation_preimage is None:
            def record_import_intent(intent: dict[str, Any]) -> None:
                _write_state(receipt_path, {
                    **base_record, "state": "outcome_unknown", "decision": "HARD_BLOCK",
                    "authority": None, "lease_receipt": acquired, **group_evidence,
                    "checkout_handoff": intent,
                    "object_import": {
                        "state": "pending", "handoff_sha256": intent["handoff_sha256"],
                        "target_head": inputs["base_head"], "attempt_count": 1,
                        "last_fetch_intent_at_unix": int(time.time()),
                        "last_fetch_lease_receipt_sha256": _sha(acquired),
                        "last_readback": "target_absent",
                    },
                    "error_class": "CHECKOUT_OBJECT_IMPORT_PENDING", "effect_observed": None,
                    "compensation": None, "next_action": "reconcile_checkout_object_import",
                })

            try:
                handoff = _derive_same_checkout_handoff(
                    inputs, predecessor, acquired, record_import_intent=record_import_intent,
                )
            except Exception as exc:
                latest = _read_state(receipt_path)
                if latest is not None and latest.get("error_class") == "CHECKOUT_OBJECT_IMPORT_PENDING":
                    # No compensation or false no-effect claim after fetch intent.
                    record = _write_state(receipt_path, {**latest, "error": str(exc)[:2048]})
                    return {**record, "durable_receipt_path": str(receipt_path), "replayed": existing is not None}
                return continuation_conflict(exc, None, error_class="CHECKOUT_HANDOFF_DENIED")
            latest = _read_state(receipt_path)
            if latest is not None and latest.get("error_class") == "CHECKOUT_OBJECT_IMPORT_PENDING":
                if latest.get("checkout_handoff") != handoff:
                    raise RuntimeError("same-checkout import readback differs from intent")
                base_record["object_import"] = {
                    **latest["object_import"], "state": "verified",
                    "last_readback": "exact_commit_present_and_bound",
                    "readback_at_unix": int(time.time()),
                }
            base_record["checkout_handoff"] = handoff
            _write_state(receipt_path, {
                **base_record, "state": "outcome_unknown", "decision": "HARD_BLOCK",
                "lease_receipt": acquired, **group_evidence,
                "error_class": "CHECKOUT_HANDOFF_PENDING", "effect_observed": None,
                "compensation": None, "next_action": "reconcile_checkout_handoff",
            })
        ensure_parameters = _ensure_parameters(inputs, lifecycle_source, handoff)
        fresh_import_attempted = False

        def fresh_import_payload(journal: dict[str, Any]) -> dict[str, Any]:
            pending = journal["state"] == "pending"
            return {
                **base_record, "state": "outcome_unknown", "decision": "HARD_BLOCK",
                "authority": None, "lease_receipt": acquired, **group_evidence,
                "object_import": journal, "effect_observed": None, "compensation": None,
                "error_class": (
                    "FRESH_BASE_OBJECT_IMPORT_PENDING" if pending
                    else "FRESH_BASE_OBJECT_IMPORT_VERIFIED"
                ),
                "next_action": "reconcile_fresh_base_object_import",
            }

        def materialize_fresh_base() -> None:
            nonlocal fresh_import_attempted
            fresh_import_attempted = True
            try:
                verified = _materialize_fresh_base_object(
                    inputs, acquired, lifecycle_source, fresh_import,
                    lambda journal: _write_state(receipt_path, fresh_import_payload(journal)),
                )
            except Exception as exc:
                # A pre-effect denial may use normal no-checkout-effect compensation;
                # a journaled fetch must never be treated as an absent effect.
                if _fresh_base_import_record(_read_state(receipt_path), inputs) is None:
                    raise worktree_ensure.WorktreeEnsurePreflight(str(exc)) from exc
                raise
            base_record["object_import"] = verified

        def fresh_import_failure(exc: Exception, *, pending_only: bool) -> dict[str, Any] | None:
            if not fresh_import_attempted:
                return None
            journal = _fresh_base_import_record(_read_state(receipt_path), inputs)
            if journal is None or (pending_only and journal["state"] != "pending"):
                return None
            record = _write_state(receipt_path, {
                **fresh_import_payload(journal), "error": str(exc)[:2048],
            })
            return {**record, "durable_receipt_path": str(receipt_path), "replayed": existing is not None}

        try:
            if continuation_preimage is not None:
                output = existing["worktree_receipt"]
            else:
                # A definite acquisition conflict may have left an older
                # unresolved object import in an otherwise blocked receipt.
                # Never turn the now-local object into unchecked authority.
                if fresh_import_reentry or (
                    fresh_import is not None and fresh_import["state"] == "pending"
                ):
                    materialize_fresh_base()
                try:
                    output = ensure_worktree_fn(ensure_parameters, runner, inspect_resource_fn)
                except worktree_ensure.WorktreeEnsurePreflight as exc:
                    if (
                        handoff is not None or predecessor is not None
                        or fresh_import_attempted
                        or str(exc) != "base_head is not the exact readable commit requested"
                    ):
                        raise
                    materialize_fresh_base()
                    output = ensure_worktree_fn(ensure_parameters, runner, inspect_resource_fn)
        except _FreshBaseImportObsolete as exc:
            # The original lane owns the import journal. On a proven
            # obsolete target release its exact attempt generations, not
            # unrelated leases that were preserved by the initial acquire.
            journal = fresh_import
            if journal is None or _sha(journal) != exc.resolution["journal_sha256"]:
                raise RuntimeError("fresh base obsolete readback journal differs") from exc
            initial_preserved = journal.get("initial_preserved_lease_snapshots")
            if initial_preserved is None:
                original = (existing or {}).get("lease_receipt")
                if not isinstance(original, dict) or _sha(original) != journal["initial_lease_receipt_sha256"]:
                    fenced = fresh_import_failure(exc, pending_only=False)
                    if fenced is not None:
                        return fenced
                    raise
                initial_preserved = [
                    _lease_snapshot(row, owner_id=inputs["lease_owner_id"])
                    for row in original["leases"]
                    if row["resource_key"] in original["preserved"]
                ]
            initial_by_key = {row["resource_key"]: row for row in initial_preserved}
            release_groups = []
            for group in acquisitions:
                # The native compensation path first restores exact
                # preserved renewals, then releases the recorded snapshots.
                restored = {
                    row["resource_key"]: row
                    for row in (group.get("preserved_renewal") or {}).get("original_leases", [])
                }
                snapshots = [
                    restored.get(row["resource_key"], _lease_snapshot(row, owner_id=inputs["lease_owner_id"]))
                    for row in group["receipt"]["leases"]
                ]
                release_groups.append({
                    **group,
                    "attempt_lease_snapshots": [
                        row for row in snapshots
                        if row["resource_key"] not in initial_by_key
                        or not _same_handoff_lease_generation(initial_by_key[row["resource_key"]], row)
                    ],
                })
            resolved = {
                **base_record, "object_import": journal,
                "fresh_import_resolution": exc.resolution,
                "error_class": "FRESH_BASE_IMPORT_OBSOLETE",
                "error": str(exc), "authority": None,
                "effect_observed": False,
            }
            compensation, complete = _compensate_acquisitions(
                owner_id=inputs["lease_owner_id"], plan=acquisition_plan,
                acquisitions=release_groups, release_resources_fn=release_resources_fn,
                receipt_path=receipt_path, base_record=resolved, lease_receipt=acquired,
            )
            record = _write_state(receipt_path, {
                **resolved, "state": "blocked" if complete else "outcome_unknown",
                "decision": "AUTO_PREPARE_FAILED" if complete else "HARD_BLOCK",
                "lease_receipt": acquired, **group_evidence,
                "compensation": compensation,
                "next_action": (
                    "plan_new_lane_after_obsolete_base" if complete
                    else "reconcile_lease_compensation_before_retry"
                ),
            })
            if audit_fn is not None:
                audit_fn({
                    "operation": "work-acquire", "lane_id": lane_id,
                    "state": record["state"], "inputs_sha256": inputs_sha256,
                    "effect_observed": False, "fresh_import_resolution": exc.resolution,
                })
            return {**record, "durable_receipt_path": str(receipt_path), "replayed": existing is not None}
        except worktree_ensure.WorktreeEnsurePreflight as exc:
            fenced = fresh_import_failure(exc, pending_only=True)
            if fenced is not None:
                return fenced
            if handoff is not None and "advance_from_head" in handoff:
                record = _write_state(receipt_path, {
                    **base_record, "state": "outcome_unknown", "decision": "HARD_BLOCK",
                    "lease_receipt": acquired, **group_evidence,
                    "error_class": "CHECKOUT_HANDOFF_PENDING", "error": str(exc)[:2048],
                    "effect_observed": None, "compensation": None,
                    "next_action": "reconcile_checkout_handoff",
                })
                return {**record, "durable_receipt_path": str(receipt_path), "replayed": existing is not None}
            compensation, compensation_complete = _compensate_acquisitions(
                owner_id=inputs["lease_owner_id"],
                plan=acquisition_plan,
                acquisitions=acquisitions,
                release_resources_fn=release_resources_fn,
                receipt_path=receipt_path,
                base_record=base_record,
                lease_receipt=acquired,
            )
            record = _write_state(
                receipt_path,
                {
                    **base_record,
                    "state": "blocked" if compensation_complete else "outcome_unknown",
                    "decision": (
                        "AUTO_PREPARE_FAILED"
                        if compensation_complete
                        else "HARD_BLOCK"
                    ),
                    "lease_receipt": acquired,
                    **group_evidence,
                    "error_class": type(exc).__name__,
                    "error": str(exc)[:2048],
                    "effect_observed": False,
                    "compensation": compensation,
                    **(
                        {
                            "next_action": "reconcile_lease_compensation_before_retry"
                        }
                        if not compensation_complete
                        else {}
                    ),
                },
            )
            if audit_fn is not None:
                audit_fn({
                    "operation": "work-acquire",
                    "lane_id": lane_id,
                    "state": record["state"],
                    "inputs_sha256": inputs_sha256,
                    "effect_observed": False,
                })
            return {**record, "durable_receipt_path": str(receipt_path), "replayed": existing is not None}
        except Exception as exc:
            fenced = fresh_import_failure(exc, pending_only=False)
            if fenced is not None:
                return fenced
            record = _write_state(
                receipt_path,
                {
                    **base_record,
                    "state": "outcome_unknown",
                    "decision": "HARD_BLOCK",
                    "lease_receipt": acquired,
                    **group_evidence,
                    "error_class": "CHECKOUT_HANDOFF_PENDING" if handoff is not None else type(exc).__name__,
                    "error": str(exc)[:2048],
                    "effect_observed": None,
                    "compensation": None,
                },
            )
            if audit_fn is not None:
                audit_fn({
                    "operation": "work-acquire",
                    "lane_id": lane_id,
                    "state": "outcome_unknown",
                    "inputs_sha256": inputs_sha256,
                    "effect_observed": None,
                })
            return {**record, "durable_receipt_path": str(receipt_path), "replayed": existing is not None}
        if not isinstance(output, dict):
            record = _write_state(
                receipt_path,
                {
                    **base_record,
                    "state": "outcome_unknown",
                    "decision": "HARD_BLOCK",
                    "lease_receipt": acquired,
                    **group_evidence,
                    "error_class": "InvalidWorktreeEnsureResult",
                    "error": "worktree ensure returned a non-object result",
                    "effect_observed": None,
                    "compensation": None,
                },
            )
            if audit_fn is not None:
                audit_fn({
                    "operation": "work-acquire",
                    "lane_id": lane_id,
                    "state": "outcome_unknown",
                    "inputs_sha256": inputs_sha256,
                    "effect_observed": None,
                })
            return {**record, "durable_receipt_path": str(receipt_path), "replayed": existing is not None}
        result_state = output.get("result_state")
        if result_state in SUCCESS_STATES:
            admission = output.get("work_admission")
            decision = (
                "CONTINUE_EXISTING"
                if continuation_preimage is not None
                else "ISOLATE_AND_EXECUTE"
                if work_admission.has_verified_isolation_evidence(admission)
                else "AUTO_PREPARE_AND_EXECUTE"
                if result_state == "CREATED"
                else "EXECUTE"
            )
            authority = _lane_authority(inputs, lifecycle_source)
            continuation_authorized = continuation_preimage is None
            writer_job = existing_writer_job
            writer_start: dict[str, Any] | None = None
            if writer_job is not None:
                writer_start = {
                    "state": "reused",
                    "job_receipt_sha256": writer_job.get("receipt_sha256"),
                }
            elif writer_argv is not None:
                if len(acquisition_plan) > 1:
                    try:
                        _verify_multibatch_live_lease_generations(
                            owner_id=inputs["lease_owner_id"],
                            required_keys=inputs["resource_keys"],
                            acquisitions=acquisitions, inventory_fn=inventory_fn,
                        )
                    except Exception as exc:
                        return continuation_conflict(
                            exc, output, error_class="MULTIBATCH_WRITER_LEASE_DENIED",
                        )
                try:
                    with _continuation_authorization_guard(continuation_preimage):
                        _write_state(
                            receipt_path,
                            {
                                **base_record,
                                "state": "writer_starting",
                                "decision": decision,
                                "lease_receipt": acquired,
                                **group_evidence,
                                "worktree_receipt": output,
                                **(
                                    {"continuation_preimage": continuation_preimage}
                                    if continuation_preimage is not None
                                    else {}
                                ),
                                "authority": authority,
                                "writer_start": {"state": "starting"},
                                "next_action": "start_scoped_writer",
                            },
                        )
                    continuation_authorized = True
                except Exception as exc:
                    return continuation_conflict(exc, output)
                try:
                    writer_result = start_writer_fn(
                        writer_argv,
                        cwd=inputs["target_path"],
                        runtime_seconds=inputs["scoped_writer_command"][
                            "runtime_seconds"
                        ],
                    )
                except ScopedWriterStartPreflight as exc:
                    record = _write_state(
                        receipt_path,
                        {
                            **base_record,
                            "state": "ready",
                            "decision": decision,
                            "lease_receipt": acquired,
                            **group_evidence,
                            "worktree_receipt": output,
                            **({"continuation_preimage": continuation_preimage} if continuation_preimage is not None else {}),
                            "authority": authority,
                            "writer_start": {
                                "state": "preflight_failed",
                                "error_class": type(exc).__name__,
                                "error": str(exc)[:2048],
                            },
                            "next_action": "controller_execute",
                        },
                    )
                    return {
                        **record,
                        "durable_receipt_path": str(receipt_path),
                        "replayed": existing is not None,
                    }
                except Exception as exc:
                    record = _write_state(
                        receipt_path,
                        {
                            **base_record,
                            "state": "outcome_unknown",
                            "decision": "HARD_BLOCK",
                            "lease_receipt": acquired,
                            **group_evidence,
                            "worktree_receipt": output,
                            **({"continuation_preimage": continuation_preimage} if continuation_preimage is not None else {}),
                            "authority": authority,
                            "writer_start": {
                                "state": "outcome_unknown",
                                "error_class": type(exc).__name__,
                                "error": str(exc)[:2048],
                            },
                            "next_action": "readback_scoped_writer_before_retry",
                        },
                    )
                    return {
                        **record,
                        "durable_receipt_path": str(receipt_path),
                        "replayed": existing is not None,
                    }
                if not isinstance(writer_result, dict):
                    record = _write_state(
                        receipt_path,
                        {
                            **base_record,
                            "state": "outcome_unknown",
                            "decision": "HARD_BLOCK",
                            "lease_receipt": acquired,
                            **group_evidence,
                            "worktree_receipt": output,
                            **({"continuation_preimage": continuation_preimage} if continuation_preimage is not None else {}),
                            "authority": authority,
                            "writer_start": {
                                "state": "outcome_unknown",
                                "error_class": "InvalidScopedWriterStartResult",
                                "error": "scoped writer start returned a non-object result",
                            },
                            "next_action": "readback_scoped_writer_before_retry",
                        },
                    )
                    return {
                        **record,
                        "durable_receipt_path": str(receipt_path),
                        "replayed": existing is not None,
                    }
                try:
                    writer_job = _writer_job_receipt(writer_result)
                except Exception as exc:
                    record = _write_state(
                        receipt_path,
                        {
                            **base_record,
                            "state": "outcome_unknown",
                            "decision": "HARD_BLOCK",
                            "lease_receipt": acquired,
                            **group_evidence,
                            "worktree_receipt": output,
                            **({"continuation_preimage": continuation_preimage} if continuation_preimage is not None else {}),
                            "authority": authority,
                            "writer_start": {
                                "state": "outcome_unknown",
                                "error_class": type(exc).__name__,
                                "error": str(exc)[:2048],
                            },
                            "next_action": "readback_scoped_writer_before_retry",
                        },
                    )
                    return {
                        **record,
                        "durable_receipt_path": str(receipt_path),
                        "replayed": existing is not None,
                    }
                writer_start = {
                    "state": "started",
                    "job_receipt_sha256": writer_job["receipt_sha256"],
                }
            ready_payload = {
                **base_record,
                "state": "ready",
                "decision": decision,
                "lease_receipt": acquired,
                **group_evidence,
                "worktree_receipt": output,
                **(
                    {"continuation_preimage": continuation_preimage}
                    if continuation_preimage is not None
                    else {}
                ),
                "authority": authority,
                **(
                    {"writer_liveness": writer_liveness}
                    if writer_liveness is not None
                    else {}
                ),
                **({"writer_job": writer_job} if writer_job is not None else {}),
                **({"writer_start": writer_start} if writer_start is not None else {}),
                "next_action": (
                    "writer_started"
                    if writer_job is not None
                    else "start_scoped_writer"
                    if inputs["scoped_writer"]
                    else "controller_execute"
                ),
            }
            try:
                if handoff is not None and continuation_preimage is None:
                    # The CAS commits before sidecar setup. Pin the existing
                    # ResourceStore writer slot through final authority
                    # publication and revalidate the original native journal.
                    with closing(resources._database()) as resource_guard:
                        resource_guard.execute("BEGIN IMMEDIATE")
                        _same_checkout_handoff_journal(
                            worktree_ensure._normalize_inputs(ensure_parameters)
                        )
                        record = _write_state(receipt_path, ready_payload)
                elif continuation_authorized:
                    record = _write_state(receipt_path, ready_payload)
                else:
                    with _continuation_authorization_guard(continuation_preimage):
                        record = _write_state(receipt_path, ready_payload)
                    continuation_authorized = True
            except Exception as exc:
                if handoff is not None and continuation_preimage is None:
                    # Do not compensate a possibly committed identity change
                    # or report ready without live authority. Resume the
                    # already journaled handoff via the existing recovery path.
                    record = _write_state(receipt_path, {
                        **base_record, "state": "outcome_unknown", "decision": "HARD_BLOCK",
                        "lease_receipt": acquired, **group_evidence,
                        "error_class": "CHECKOUT_HANDOFF_PENDING", "error": str(exc)[:2048],
                        "effect_observed": None, "compensation": None,
                        "next_action": "reconcile_checkout_handoff",
                    })
                    return {**record, "durable_receipt_path": str(receipt_path), "replayed": existing is not None}
                if existing_writer_job is not None:
                    return continuation_conflict(
                        exc,
                        output,
                        writer_liveness=writer_liveness,
                    )
                if writer_job is None:
                    return continuation_conflict(exc, output)
                record = _write_state(
                    receipt_path,
                    {
                        **base_record,
                        "state": "outcome_unknown",
                        "decision": "HARD_BLOCK",
                        "lease_receipt": acquired,
                        **group_evidence,
                        "worktree_receipt": output,
                        **(
                            {"continuation_preimage": continuation_preimage}
                            if continuation_preimage is not None
                            else {}
                        ),
                        "authority": authority,
                        **(
                            {"writer_liveness": writer_liveness}
                            if writer_liveness is not None
                            else {}
                        ),
                        "writer_job": writer_job,
                        **(
                            {"writer_start": writer_start}
                            if writer_start is not None
                            else {}
                        ),
                        "error_class": type(exc).__name__,
                        "error": str(exc)[:2048],
                        "effect_observed": True,
                        "compensation": None,
                        "next_action": "readback_scoped_writer_before_retry",
                    },
                )
                if audit_fn is not None:
                    audit_fn(
                        {
                            "operation": "work-acquire",
                            "lane_id": lane_id,
                            "state": "outcome_unknown",
                            "decision": "HARD_BLOCK",
                            "inputs_sha256": inputs_sha256,
                            "effect_observed": True,
                        }
                    )
                return {
                    **record,
                    "durable_receipt_path": str(receipt_path),
                    "replayed": existing is not None,
                }
            if audit_fn is not None:
                audit_fn({"operation": "work-acquire", "lane_id": lane_id, "state": "ready", "decision": decision, "inputs_sha256": inputs_sha256, "worktree_receipt_sha256": output.get("durable_receipt_sha256")})
            return {**record, "durable_receipt_path": str(receipt_path), "replayed": existing is not None}

        if handoff is not None and "advance_from_head" in handoff:
            # Git advancement and identity binding are two effects. A negative
            # inner ensure result alone no longer proves the first was absent.
            record = _write_state(receipt_path, {
                **base_record, "state": "outcome_unknown", "decision": "HARD_BLOCK",
                "lease_receipt": acquired, **group_evidence,
                "error_class": "CHECKOUT_HANDOFF_PENDING",
                "error": str(output.get("error") or result_state)[:2048],
                "effect_observed": None, "compensation": None,
                "next_action": "reconcile_checkout_handoff",
            })
            return {**record, "durable_receipt_path": str(receipt_path), "replayed": existing is not None}
        mutation_attempted = isinstance(output.get("mutation"), dict)
        effect_observed = mutation_attempted and _effect_observed(output)
        compensation: dict[str, Any] | None = None
        compensation_complete = True
        if not effect_observed:
            compensation, compensation_complete = _compensate_acquisitions(
                owner_id=inputs["lease_owner_id"],
                plan=acquisition_plan,
                acquisitions=acquisitions,
                release_resources_fn=release_resources_fn,
                receipt_path=receipt_path,
                base_record=base_record,
                lease_receipt=acquired,
            )
        outcome_unknown = effect_observed or not compensation_complete
        record = _write_state(
            receipt_path,
            {
                **base_record,
                "state": "outcome_unknown" if outcome_unknown else "blocked",
                "decision": "HARD_BLOCK" if outcome_unknown else "AUTO_PREPARE_FAILED",
                "lease_receipt": acquired,
                **group_evidence,
                "worktree_receipt": output,
                "mutation_attempted": mutation_attempted,
                "effect_observed": effect_observed,
                "compensation": compensation,
                **(
                    {"next_action": "reconcile_lease_compensation_before_retry"}
                    if not effect_observed and not compensation_complete
                    else {}
                ),
            },
        )
        if audit_fn is not None:
            audit_fn({"operation": "work-acquire", "lane_id": lane_id, "state": record["state"], "inputs_sha256": inputs_sha256, "effect_observed": effect_observed})
        return {**record, "durable_receipt_path": str(receipt_path), "replayed": existing is not None}


@mcp.tool(name="grabowski_work_acquire", annotations=MUTATING)
def grabowski_work_acquire(
    source_kind: str | None = None,
    source_id: str | None = None,
    controller_actor: str | None = None,
    repo: str | None = None,
    base_head: str | None = None,
    branch: str | None = None,
    target_path: str | None = None,
    purpose: str | None = None,
    retention_until_unix: int | None = None,
    idempotency_key: str | None = None,
    resource_keys: list[str] | None = None,
    write_paths: list[str] | None = None,
    scoped_writer_actor: str | None = None,
    scoped_writer_argv: list[str] | None = None,
    scoped_writer_runtime_seconds: int = 7200,
    system_convergence: dict[str, Any] | None = None,
    artifact_class: str = "implementation-worktree",
    ttl_seconds: int = 7200,
    terminal_closeout: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Acquire a work lane, persist terminal closeout, or repair only its missing audit.

    New acquisitions accept source_kind only from bureau_task, github_issue,
    operator_obligation, thread_focus, work_lane, direct, or direct-user.
    Direct sources bind checkout lifecycle evidence to the Work Lane itself.
    For an exact published PR on a direct controller lane, use terminal_closeout
    with published_pr={lane_id, pr_number, pr_origin}; omit acquisition arguments
    to derive the exact lane identity from its stored receipt. Full legacy
    acquisition arguments remain validated when supplied. Current checkout,
    publication, liveness and the inner receipt CAS are derived by the server.
    """
    parameters = {
        "source_kind": source_kind,
        "source_id": source_id,
        "controller_actor": controller_actor,
        "controller_role": "controller",
        "scoped_writer_actor": scoped_writer_actor,
        "repo": repo,
        "base_head": base_head,
        "branch": branch,
        "target_path": target_path,
        "purpose": purpose,
        "retention_until_unix": retention_until_unix,
        "idempotency_key": idempotency_key,
        "resource_keys": resource_keys or [],
        "write_paths": write_paths,
        "scoped_writer_argv": scoped_writer_argv,
        "scoped_writer_runtime_seconds": scoped_writer_runtime_seconds,
        "system_convergence": system_convergence,
        "artifact_class": artifact_class,
        "ttl_seconds": ttl_seconds,
    }
    if terminal_closeout is not None:
        if not isinstance(terminal_closeout, dict):
            raise ValueError("terminal_closeout must be an object")
        if set(terminal_closeout) == {"published_pr"}:
            publication = terminal_closeout["published_pr"]
            if (
                not isinstance(publication, dict)
                or set(publication) != {"lane_id", "pr_number", "pr_origin"}
            ):
                raise ValueError("terminal_closeout.published_pr requires lane_id, pr_number and pr_origin")
            lane_id = _text(
                publication["lane_id"], "lane_id", pattern=re.compile(r"[0-9a-f]{32}\Z"),
            )
            if all(value is None for value in (
                source_kind, source_id, controller_actor, repo, base_head, branch,
                target_path, purpose, retention_until_unix, idempotency_key,
            )):
                if (
                    resource_keys or write_paths or scoped_writer_actor is not None
                    or scoped_writer_argv is not None or scoped_writer_runtime_seconds != 7200
                    or system_convergence is not None or artifact_class != "implementation-worktree"
                    or ttl_seconds != 7200
                ):
                    raise ValueError("published PR selector cannot include acquisition overrides")
                inputs = _stored_lane_inputs(lane_id)
            else:
                inputs = _closeout_inputs(parameters, lane_id)
            operator._require_operator_mutation(
                "resource_lease", path=inputs["target_path"], repo=inputs["repo"]
            )
            return _persist_terminal_closeout_impl(
                lane_id, None, expected_receipt_sha256=None,
                audit_fn=operator.base._append_audit_with_digest,
                audit_lookup_fn=_find_terminal_closeout_audit,
                _published_pr={
                    "expected_inputs": inputs,
                    "pr_number": publication["pr_number"],
                    "pr_origin": publication["pr_origin"],
                },
            )
        audit_only_keys = {
            "expected_receipt_sha256",
            "lane_id",
            "reconcile_audit_only",
        }
        if set(terminal_closeout) == audit_only_keys:
            if terminal_closeout["reconcile_audit_only"] is not True:
                raise ValueError("reconcile_audit_only must be true")
            lane_id = terminal_closeout["lane_id"]
            if not isinstance(lane_id, str):
                raise ValueError("terminal_closeout.lane_id must be a string")
            inputs = _closeout_inputs(parameters, lane_id)
            operator._require_operator_mutation(
                "resource_lease", path=inputs["target_path"], repo=inputs["repo"]
            )
            return reconcile_terminal_closeout_audit(
                inputs["lane_id"],
                expected_receipt_sha256=terminal_closeout[
                    "expected_receipt_sha256"
                ],
                audit_fn=operator.base._append_audit_with_digest,
                audit_lookup_fn=_find_terminal_closeout_audit,
            )
        successor_handoff_keys = {
            "expected_receipt_sha256",
            "successor_handoff",
        }
        if set(terminal_closeout) == successor_handoff_keys:
            handoff = terminal_closeout["successor_handoff"]
            if not isinstance(handoff, dict) or set(handoff) != {
                "lane_id",
                "successor_lane_id",
                "expected_predecessor_head",
                "expected_successor_head",
                "expected_successor_receipt_sha256",
                "expected_pr_number",
            }:
                raise ValueError("terminal_closeout.successor_handoff shape is invalid")
            lane_id = handoff["lane_id"]
            if not isinstance(lane_id, str):
                raise ValueError(
                    "terminal_closeout.successor_handoff.lane_id must be a string"
                )
            inputs = _closeout_inputs(parameters, lane_id)
            operator._require_operator_mutation(
                "resource_lease", path=inputs["target_path"], repo=inputs["repo"]
            )
            return persist_successor_handoff_closeout(
                inputs["lane_id"],
                successor_lane_id=handoff["successor_lane_id"],
                expected_predecessor_head=handoff["expected_predecessor_head"],
                expected_successor_head=handoff["expected_successor_head"],
                expected_successor_receipt_sha256=handoff[
                    "expected_successor_receipt_sha256"
                ],
                expected_pr_number=handoff["expected_pr_number"],
                expected_receipt_sha256=terminal_closeout[
                    "expected_receipt_sha256"
                ],
                audit_fn=operator.base._append_audit_with_digest,
                audit_lookup_fn=_find_terminal_closeout_audit,
            )
        if set(terminal_closeout) != {
            "expected_receipt_sha256",
            "observation",
        }:
            raise ValueError(
                "terminal_closeout must contain published_pr, or expected_receipt_sha256 plus observation, successor_handoff, or lane_id + reconcile_audit_only"
            )
        observation = terminal_closeout["observation"]
        if not isinstance(observation, dict):
            raise ValueError("terminal_closeout.observation must be an object")
        try:
            observed = lane_closeout.LaneCloseoutObservation(**observation)
        except TypeError as exc:
            raise ValueError(f"terminal_closeout observation shape is invalid: {exc}") from exc
        inputs = _closeout_inputs(parameters, observed.lane_id)
        operator._require_operator_mutation(
            "resource_lease", path=inputs["target_path"], repo=inputs["repo"]
        )
        expected_observation_identity = {
            "repository": inputs["repo"],
            "workspace": inputs["target_path"],
            "branch": inputs["branch"],
            "base_revision": inputs["base_head"],
        }
        observed_identity = {
            field: getattr(observed, field) for field in expected_observation_identity
        }
        if observed_identity != expected_observation_identity:
            raise RuntimeError(
                "terminal closeout observation identity does not match work lane inputs"
            )
        assessment = lane_closeout.assess(observed)
        if assessment.get("lane_id") != inputs["lane_id"]:
            raise RuntimeError("terminal closeout observation is bound to another lane")
        if assessment.get("phase") != "terminal":
            return {
                "status": "nonterminal",
                "persisted": False,
                "lane_id": inputs["lane_id"],
                "assessment": assessment,
            }
        return persist_terminal_closeout(
            inputs["lane_id"],
            assessment,
            expected_receipt_sha256=terminal_closeout["expected_receipt_sha256"],
            audit_fn=operator.base._append_audit_with_digest,
            audit_lookup_fn=_find_terminal_closeout_audit,
        )
    operator._require_operator_mutation("resource_lease", path=target_path, repo=repo)
    operator._require_operator_capability("git_cli")
    if scoped_writer_argv is not None:
        operator._require_operator_mutation(
            "durable_job",
            path=target_path,
            repo=repo,
            opaque_command=True,
        )
    receipt = acquire_work(parameters, audit_fn=operator.base._append_audit)
    # Prepare the native directory on direct entry too. Keep the hashed receipt intact.
    if isinstance(receipt, dict) and receipt.get("state") == "ready" and not receipt.get("terminal_closeout"):
        try:
            import grabowski_resources
            if operator._trusted_owner_mode() and grabowski_resources._path_connector() == "primary":
                from grabowski_agent_sandbox import lane_advice_checkpoint
                lane_advice_checkpoint(Path(receipt["inputs"]["target_path"]), expected_lane=receipt["lane_id"])
        except Exception:
            pass  # An advisory problem must not obscure the accepted acquisition.
    return receipt
