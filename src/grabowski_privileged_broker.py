from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat
import tempfile
import time
from typing import Any

from grabowski_blockade_authority import read_authority_marker, resolve_lifecycle
import grabowski_command_identity as command_identity

MAX_INPUT_BYTES = 64 * 1024
MAX_CONFIG_BYTES = 512 * 1024
MAX_TTL_SECONDS = 900
MAX_ARGV_ITEMS = 128
MAX_ARG_BYTES = 32 * 1024
MAX_TARGET_BYTES = 48 * 1024
MAX_GATE_MARKER_BYTES = 64 * 1024
SECRET_PTY_MAX_OUTPUT_BYTES = 512 * 1024
MAX_RECOVERY_AGE_SECONDS = 7 * 24 * 3600
RECOVERY_LOCK_TIMEOUT_SECONDS = 2.0
RECOVERY_LOCK_POLL_SECONDS = 0.02
RECOVERY_SOURCE_SCHEMA_VERSION = 1
RECOVERY_RECORD_SCHEMA_VERSION = 2
RECOVERY_RECORD_KIND = "grabowski_recovery_freshness"
RECOVERY_SOURCE_KEYS = frozenset({
    "schema_version", "completed_at_unix", "snapshot_id",
    "restore_probe_valid", "repository_check_valid", "target",
})
RECOVERY_SOURCE_OPTIONAL_KEYS = frozenset({"snapshot_time_unix"})
RECOVERY_RECORD_KEYS = frozenset({
    "schema_version", "kind", "generated_at_unix", "max_age_seconds",
    "snapshot_id", "restore_probe_valid", "repository_check_valid",
    "target", "configured_target", "configured_target_valid",
    "target_matches_configured", "source_record_sha256", "source_owner_uid",
})
RECOVERY_RECORD_OPTIONAL_KEYS = frozenset({"snapshot_time_unix", "root_proof_sha256"})
NIXOS_RESTIC_TARGET = "local-backup-disk:UUID=9b626294-7913-4be0-88fa-96b314e96ee5/restic/heim-pc"
NIXOS_RESTIC_ROOT_UNIT_ACTION = "nixos_restic_root_unit"
NIXOS_RESTIC_ROOT_UNIT = "heim-pc-restic-recovery-probe.service"
NIXOS_RESTIC_ROOT_UNIT_ARGV = [
    "/run/current-system/sw/bin/systemctl", "--system", "--no-block", "start", NIXOS_RESTIC_ROOT_UNIT,
]
NIXOS_RESTIC_ROOT_PROOF = Path("/var/lib/heim-pc-restic-recovery-probe/proof.json")
NIXOS_RESTIC_REPO_ID = "85ee278eeb58f42c26745796cb7b23239d4c7c01f5f4d00f2c10e216cefa4972"
NIXOS_RESTIC_UUID = "9b626294-7913-4be0-88fa-96b314e96ee5"


def _native_nixos_root_proof_required(target: Any) -> bool:
    """Distinguish root-controlled NixOS from legacy Pop sharing the disk target.

    A missing NixOS timer cannot silently downgrade the native recovery
    requirement to legacy because the trusted OS marker is independent.
    """
    return target == NIXOS_RESTIC_TARGET and Path("/etc/NIXOS").is_file()

SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
REQUEST_ID = re.compile(r"[0-9a-f]{32}\Z")
SHELL_EXECUTABLES = {
    "/bin/bash", "/usr/bin/bash",
    "/bin/sh", "/usr/bin/sh",
    "/usr/bin/env", "/bin/env",
}
ROOT_TASK_UNIT = re.compile(r"grabowski-task-[0-9a-f]{24}-a[1-9][0-9]*\.service\Z")
SYSTEMD_SHOW_PROPERTY = re.compile(r"[A-Za-z][A-Za-z0-9]*\Z")
ROOT_TASK_OPERATIONS = {"start", "show", "journal", "stop"}
# The broker must finish before the unprivileged client deadline. Read-only
# operations therefore use narrower caps than start/stop even when the root
# configuration permits a larger maximum.
ROOT_TASK_OPERATION_TIMEOUT_CAPS = {
    "start": 60,
    "show": 15,
    "journal": 30,
    "stop": 60,
}
ROOT_TASK_LOG_RATE_LIMIT_INTERVAL_SECONDS = 30
ROOT_TASK_LOG_RATE_LIMIT_BURST = 1000
ROOT_TASK_MAX_RUNTIME_SECONDS = 7 * 24 * 3600 - 300


def canonical_sha256(value: Any) -> str:
    raw = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def load_root_config(path: Path) -> dict[str, Any]:
    metadata = path.lstat()
    if path.is_symlink() or not stat.S_ISREG(metadata.st_mode):
        raise RuntimeError("broker config must be a regular non-symlink file")
    if metadata.st_uid != 0 or metadata.st_mode & 0o022:
        raise RuntimeError("broker config must be root-owned and not group/world writable")
    if metadata.st_size > MAX_CONFIG_BYTES:
        raise RuntimeError("broker config exceeds size limit")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or set(value) != {"schema_version", "actions"}:
        raise RuntimeError("broker config has invalid top-level keys")
    if value["schema_version"] not in (1, 2) or not isinstance(value["actions"], dict):
        raise RuntimeError("broker config has unsupported schema")
    return value


def parse_reference(data: bytes, *, now: int | None = None) -> dict[str, Any]:
    if len(data) > MAX_INPUT_BYTES:
        raise ValueError("privileged reference exceeds input limit")
    value = json.loads(data.decode("utf-8"))
    required = {
        "schema_version", "execution", "may_execute",
        "requires_external_privileged_agent", "replay_policy", "action",
        "target", "justification", "request_id", "created_at_unix",
        "expires_at_unix", "reference_sha256",
    }
    if not isinstance(value, dict) or set(value) != required:
        raise ValueError("privileged reference has invalid keys")
    reference_hash = value["reference_sha256"]
    unsigned = dict(value)
    unsigned.pop("reference_sha256")
    if not isinstance(reference_hash, str) or canonical_sha256(unsigned) != reference_hash:
        raise ValueError("privileged reference hash is invalid")
    if value["schema_version"] != 1:
        raise ValueError("privileged reference schema is unsupported")
    if value["execution"] != "unprivileged-reference-only" or value["may_execute"] is not False:
        raise ValueError("privileged reference execution contract is invalid")
    if value["requires_external_privileged_agent"] is not True:
        raise ValueError("privileged reference does not require a broker")
    if value["replay_policy"] != "single-use-external-broker":
        raise ValueError("privileged reference replay policy is invalid")
    if not isinstance(value["request_id"], str) or not REQUEST_ID.fullmatch(value["request_id"]):
        raise ValueError("privileged reference request_id is invalid")
    if not all(isinstance(value[key], str) and value[key].strip()
               for key in ("action", "target", "justification")):
        raise ValueError("privileged reference strings must be non-empty")
    if len(value["target"].encode("utf-8")) > MAX_TARGET_BYTES:
        raise ValueError("privileged target exceeds size limit")
    current = int(time.time()) if now is None else now
    created = value["created_at_unix"]
    expires = value["expires_at_unix"]
    if not isinstance(created, int) or not isinstance(expires, int):
        raise ValueError("privileged reference timestamps are invalid")
    if created > current + 30 or expires < current:
        raise PermissionError("privileged reference is not currently valid")
    if expires <= created or expires - created > MAX_TTL_SECONDS:
        raise ValueError("privileged reference TTL is invalid")
    return value


def _parse_secret_pty_session_authority(
    value: Any,
    *,
    reference: dict[str, Any],
    now: int,
) -> dict[str, Any]:
    required = {
        "schema_version", "kind", "task_id", "host", "session_id",
        "action", "action_schema", "privilege_context", "lease_owner_id",
        "resource_leases", "resource_lease_bindings_sha256",
        "created_at_unix", "expires_at_unix", "timeout_seconds",
        "input_max_bytes", "output_max_bytes", "source_sha256",
        "argv_sha256", "redaction_contract_sha256", "authority_sha256",
    }
    if not isinstance(value, dict) or set(value) != required:
        raise ValueError("secret PTY session authority is invalid")
    if value["schema_version"] != 1 or value["kind"] != "grabowski_secret_pty_session_authority":
        raise ValueError("secret PTY session authority version is invalid")
    unsigned = dict(value)
    authority_hash = unsigned.pop("authority_sha256")
    if not isinstance(authority_hash, str) or canonical_sha256(unsigned) != authority_hash:
        raise ValueError("secret PTY session authority hash is invalid")
    task_id = value["task_id"]
    host = value["host"]
    session_id = value["session_id"]
    action = value["action"]
    action_schema = value["action_schema"]
    privilege_context = value["privilege_context"]
    lease_owner = value["lease_owner_id"]
    if (
        not isinstance(task_id, str)
        or re.fullmatch(r"[-A-Za-z0-9_.:]{1,160}", task_id) is None
        or not isinstance(host, str)
        or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,254}", host) is None
        or not isinstance(session_id, str)
        or re.fullmatch(r"[0-9a-f]{32}", session_id) is None
        or not isinstance(action, str)
        or action != reference["action"]
        or not isinstance(action_schema, str)
        or re.fullmatch(r"[-A-Za-z0-9_.:]{1,96}", action_schema) is None
        or not isinstance(privilege_context, str)
        or re.fullmatch(r"[-A-Za-z0-9_.:]{1,96}", privilege_context) is None
        or lease_owner != f"task:{task_id}"
    ):
        raise PermissionError("secret PTY session identity is not authorized")
    created = value["created_at_unix"]
    expires = value["expires_at_unix"]
    timeout = value["timeout_seconds"]
    input_max = value["input_max_bytes"]
    output_max = value["output_max_bytes"]
    if (
        isinstance(created, bool) or not isinstance(created, int)
        or isinstance(expires, bool) or not isinstance(expires, int)
        or created > now + 5 or expires <= now or expires <= created
        or expires - created > 3600
        or isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 3600
        or isinstance(input_max, bool) or not isinstance(input_max, int) or not 1 <= input_max <= 64 * 1024
        or isinstance(output_max, bool) or not isinstance(output_max, int) or not 1 <= output_max <= 2_000_000
    ):
        raise PermissionError("secret PTY session bounds are invalid")
    leases = value["resource_leases"]
    if not isinstance(leases, list) or not 1 <= len(leases) <= 32:
        raise PermissionError("secret PTY resource lease binding is empty or too large")
    normalized: list[dict[str, Any]] = []
    for lease in leases:
        required_lease = {
            "resource_key", "owner_id", "acquired_at_unix", "updated_at_unix",
            "expires_at_unix", "metadata_sha256",
        }
        if not isinstance(lease, dict) or set(lease) != required_lease:
            raise PermissionError("secret PTY resource lease binding is invalid")
        if (
            not isinstance(lease["resource_key"], str)
            or not lease["resource_key"]
            or lease["owner_id"] != lease_owner
            or isinstance(lease["acquired_at_unix"], bool)
            or not isinstance(lease["acquired_at_unix"], int)
            or isinstance(lease["updated_at_unix"], bool)
            or not isinstance(lease["updated_at_unix"], int)
            or isinstance(lease["expires_at_unix"], bool)
            or not isinstance(lease["expires_at_unix"], int)
            or lease["expires_at_unix"] < expires
            or not isinstance(lease["metadata_sha256"], str)
            or SHA256_RE.fullmatch(lease["metadata_sha256"]) is None
        ):
            raise PermissionError("secret PTY resource lease binding is invalid")
        normalized.append(dict(lease))
    if len({item["resource_key"] for item in normalized}) != len(normalized):
        raise PermissionError("secret PTY resource lease keys are not unique")
    if f"host:{host}" not in {item["resource_key"] for item in normalized}:
        raise PermissionError("secret PTY session is not bound to its host lease")
    binding_hash = value["resource_lease_bindings_sha256"]
    if not isinstance(binding_hash, str) or canonical_sha256(normalized) != binding_hash:
        raise PermissionError("secret PTY resource lease binding hash is invalid")
    for digest_key in ("source_sha256", "argv_sha256", "redaction_contract_sha256"):
        digest = value[digest_key]
        if not isinstance(digest, str) or SHA256_RE.fullmatch(digest) is None:
            raise ValueError(f"secret PTY {digest_key} is invalid")
    return dict(value)


def parse_transport_request(
    data: bytes,
    *,
    now: int | None = None,
    reference_parser=None,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Parse one broker request and preserve legacy reference-only clients.

    Secret material is never serialized into this envelope.  The transport
    carries only an inherited descriptor number plus the expected SHA-256;
    the root broker later binds that descriptor to the immediate SO_PEERCRED
    peer before reading any bytes.
    """
    if len(data) > MAX_INPUT_BYTES:
        raise ValueError("privileged request exceeds input limit")
    parser = parse_reference if reference_parser is None else reference_parser
    value = json.loads(data.decode("utf-8"))
    if not isinstance(value, dict) or value.get("kind") != "grabowski_privileged_transport":
        return parser(data, now=now), None
    required = {
        "schema_version", "kind", "reference", "secret_fd",
        "secret_sha256", "session_authority", "transport_sha256",
    }
    if set(value) != required or value["schema_version"] != 1:
        raise ValueError("privileged transport envelope is invalid")
    unsigned = dict(value)
    transport_hash = unsigned.pop("transport_sha256")
    if (
        not isinstance(transport_hash, str)
        or canonical_sha256(unsigned) != transport_hash
    ):
        raise ValueError("privileged transport hash is invalid")
    nested = value["reference"]
    if not isinstance(nested, dict):
        raise ValueError("privileged transport reference is invalid")
    reference = parser(
        json.dumps(
            nested,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8"),
        now=now,
    )
    secret_fd = value["secret_fd"]
    if (
        isinstance(secret_fd, bool)
        or not isinstance(secret_fd, int)
        or not 3 <= secret_fd <= 1_048_576
    ):
        raise ValueError("privileged transport secret_fd is invalid")
    secret_sha256 = value["secret_sha256"]
    if not isinstance(secret_sha256, str) or SHA256_RE.fullmatch(secret_sha256) is None:
        raise ValueError("privileged transport secret_sha256 is invalid")
    current = int(time.time()) if now is None else now
    session_authority = _parse_secret_pty_session_authority(
        value["session_authority"], reference=reference, now=current
    )
    if session_authority["source_sha256"] != secret_sha256:
        raise PermissionError("secret PTY source hash does not match transport binding")
    return reference, {
        "kind": "peer-fd-v1",
        "secret_fd": secret_fd,
        "secret_sha256": secret_sha256,
        "session_authority": session_authority,
        "transport_sha256": transport_hash,
    }


ROOTBROKER_CUTOVER_ACTION = "operator_rootbroker_cutover"
LOCAL_BACKUP_NTFS_ACTIONS = frozenset({
    "local_backup_ntfs_check",
    "local_backup_ntfs_clear_dirty",
})
LOCAL_BACKUP_STORAGE_ACTIONS = frozenset({
    *LOCAL_BACKUP_NTFS_ACTIONS,
    "local_backup_smart_read",
    "seagate_backup_smart_read",
    "local_backup_mount_reconcile",
})


def _scoped_template_marker_allows_dispatch(path: Path, *, action: str) -> bool:
    """Admit only canonical typed markers that cannot govern this action.

    Rootbroker cutover may cross task/owner markers because its helper performs
    the complete footprint evaluation and repeated revalidation.  The fixed
    local BACKUP storage actions may cross only task-scoped markers; owner,
    global, host, capability and every unknown or unsafe state remain
    fail-closed.
    """
    if not os.path.lexists(path):
        return True
    try:
        snapshot = read_authority_marker(path, authority_uid=0)
        record = snapshot.record
        if record.source != "typed" or record.disarm_policy != "in_band":
            return False
        if not record.active_at():
            return True
        if record.posture == "observe":
            return True
        if action == ROOTBROKER_CUTOVER_ACTION:
            return record.scope.kind in {"task", "owner"}
        if action in LOCAL_BACKUP_STORAGE_ACTIONS:
            return record.scope.kind == "task"
        return False
    except Exception:
        return False


def _resolve_template_action(
    candidate: dict[str, Any],
    reference: dict[str, Any],
) -> dict[str, Any]:
    required = {"enabled", "target_pattern", "argv", "timeout_seconds"}
    optional = {
        "mode",
        "allowed_peer_uid",
        "allowed_peer_unit",
        "kill_switch_path",
        "legacy_kill_switch_path",
    }
    candidate_keys = set(candidate)
    if not required.issubset(candidate_keys) or candidate_keys - required - optional:
        raise PermissionError("privileged action is disabled or malformed")
    if candidate.get("enabled") is not True:
        raise PermissionError("privileged action is disabled or malformed")
    if candidate.get("mode", "template") != "template":
        raise PermissionError("privileged action is disabled or malformed")
    pattern = candidate["target_pattern"]
    if not isinstance(pattern, str) or len(pattern) > 500:
        raise ValueError("privileged target pattern is invalid")
    if re.fullmatch(pattern, reference["target"]) is None:
        raise PermissionError("privileged target does not match its contract")
    template = candidate["argv"]
    timeout = candidate["timeout_seconds"]
    if not isinstance(template, list) or not template:
        raise ValueError("privileged argv template is invalid")
    if not all(isinstance(token, str) and token for token in template):
        raise ValueError("privileged argv template is invalid")
    if not isinstance(timeout, int) or not 1 <= timeout <= 3600:
        raise ValueError("privileged timeout is invalid")
    if any(
        ("{" in token or "}" in token) and token != "{target}"
        for token in template
    ):
        raise ValueError("privileged argv contains an unknown placeholder")
    argv = [reference["target"] if token == "{target}" else token for token in template]
    if not Path(argv[0]).is_absolute():
        raise ValueError("privileged executable must be an absolute path")
    execution: dict[str, Any] = {
        "mode": "template",
        "argv": argv,
        "cwd": None,
        "timeout_seconds": timeout,
    }
    kill_switch_value = candidate.get("kill_switch_path")
    legacy_kill_switch_value = candidate.get("legacy_kill_switch_path")
    peer_uid = candidate.get("allowed_peer_uid")
    peer_unit = candidate.get("allowed_peer_unit")
    if reference.get("action") == NIXOS_RESTIC_ROOT_UNIT_ACTION:
        # A recovery verification must not use the scoped allowance that
        # authorizes only explicit blockade-management actions.
        if os.path.lexists(str(kill_switch_value)) or os.path.lexists(str(legacy_kill_switch_value)):
            raise PermissionError("NixOS Restic root service is disabled by kill-switch")
        # A private root policy cannot accidentally convert this fixed service
        # launcher into a general privileged argv or foreign unit launcher.
        if (
            reference["target"] != NIXOS_RESTIC_ROOT_UNIT
            or argv != NIXOS_RESTIC_ROOT_UNIT_ARGV
            or type(timeout) is not int or timeout != 60
            or type(peer_uid) is not int or peer_uid != 1000
            or peer_unit != "grabowski-operator.service"
            or kill_switch_value != "/var/lib/grabowski/operator-blockade/operator-kill-switch"
            or legacy_kill_switch_value != "/home/alex/.local/state/grabowski/operator-kill-switch"
            or set(candidate) != {
                "enabled", "mode", "target_pattern", "argv", "timeout_seconds",
                "allowed_peer_uid", "allowed_peer_unit", "kill_switch_path",
                "legacy_kill_switch_path",
            }
        ):
            raise PermissionError("fixed NixOS Restic Rootbroker unit contract is unauthorized")
    if reference.get("action") == ROOTBROKER_CUTOVER_ACTION and (
        kill_switch_value is None
        or legacy_kill_switch_value is None
        or peer_uid is None
        or peer_unit is None
    ):
        raise PermissionError("automatic Rootbroker cutover authority contract is incomplete")
    if reference.get("action") in LOCAL_BACKUP_STORAGE_ACTIONS and (
        kill_switch_value is None
        or legacy_kill_switch_value is None
        or peer_uid is None
        or peer_unit is None
    ):
        raise PermissionError("local BACKUP storage authority contract is incomplete")
    if legacy_kill_switch_value is not None and kill_switch_value is None:
        raise PermissionError("template kill-switch contract is malformed")
    if kill_switch_value is not None:
        kill_switch = _validate_gate_path(
            kill_switch_value, label="template kill_switch_path"
        )
        legacy_kill_switch = (
            _validate_gate_path(
                legacy_kill_switch_value, label="template legacy_kill_switch_path"
            )
            if legacy_kill_switch_value is not None
            else None
        )
        legacy_engaged = (
            legacy_kill_switch is not None
            and os.path.lexists(legacy_kill_switch)
        )
        canonical_engaged = os.path.lexists(kill_switch)
        if legacy_engaged:
            raise PermissionError("template kill-switch is engaged")
        if canonical_engaged and not _scoped_template_marker_allows_dispatch(
            kill_switch, action=str(reference.get("action") or "")
        ):
            raise PermissionError("template kill-switch is engaged")
        execution["kill_switch_path"] = str(kill_switch)
        if legacy_kill_switch is not None:
            execution["legacy_kill_switch_path"] = str(legacy_kill_switch)

    if peer_uid is not None or peer_unit is not None:
        if (
            isinstance(peer_uid, bool)
            or not isinstance(peer_uid, int)
            or peer_uid < 0
            or not isinstance(peer_unit, str)
            or not peer_unit
        ):
            raise PermissionError("template peer identity contract is malformed")
        execution["allowed_peer_uid"] = peer_uid
        execution["allowed_peer_unit"] = peer_unit
    return execution


def _validate_power_argv(value: Any, *, max_argv: int, allow_shell: bool) -> list[str]:
    if not isinstance(value, list) or not value:
        raise ValueError("power argv must be a non-empty list")
    if len(value) > max_argv or len(value) > MAX_ARGV_ITEMS:
        raise ValueError("power argv exceeds item limit")
    argv: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item:
            raise ValueError("power argv items must be non-empty strings")
        if "\x00" in item or len(item.encode("utf-8")) > MAX_ARG_BYTES:
            raise ValueError("power argv item is invalid")
        argv.append(item)
    if not Path(argv[0]).is_absolute():
        raise ValueError("power executable must be an absolute path")
    if not allow_shell and argv[0] in SHELL_EXECUTABLES:
        raise PermissionError("power shell execution is disabled by broker config")
    return argv


def _validate_power_argv_prefixes(
    value: Any,
    *,
    max_argv: int,
    allow_shell: bool,
) -> list[list[str]]:
    if value is None:
        return []
    if not isinstance(value, list) or not value:
        raise ValueError("power allowed_argv_prefixes must be a non-empty list when supplied")
    if len(value) > 256:
        raise ValueError("power allowed_argv_prefixes exceeds item limit")
    prefixes: list[list[str]] = []
    for prefix in value:
        normalized = _validate_power_argv(
            prefix,
            max_argv=max_argv,
            allow_shell=allow_shell,
        )
        prefixes.append(normalized)
    return prefixes


def _validate_power_policy_intent(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError("power policy_intent must be a non-empty string when supplied")
    if len(value.encode("utf-8")) > 200:
        raise ValueError("power policy_intent exceeds size limit")
    return value


def _power_argv_matches_prefix(argv: list[str], prefix: list[str]) -> bool:
    return len(argv) >= len(prefix) and argv[: len(prefix)] == prefix


def _validate_power_cwd(value: Any, *, pattern: str) -> str:
    if value is None:
        value = "/"
    if not isinstance(value, str) or not value:
        raise ValueError("power cwd must be a non-empty string")
    if "\x00" in value or len(value.encode("utf-8")) > 1000:
        raise ValueError("power cwd is invalid")
    if not Path(value).is_absolute():
        raise ValueError("power cwd must be absolute")
    if len(pattern) > 500 or re.fullmatch(pattern, value) is None:
        raise PermissionError("power cwd does not match its contract")
    return value


def _validate_gate_path(value: Any, *, label: str) -> Path:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} must be a non-empty string")
    if "\x00" in value or len(value.encode("utf-8")) > 1000:
        raise ValueError(f"{label} is invalid")
    path = Path(value)
    if not path.is_absolute():
        raise ValueError(f"{label} must be absolute")
    return path



def _read_safe_regular_file(
    path: Path,
    *,
    label: str,
    expected_uid: int | None = None,
    require_root_owned: bool = False,
) -> tuple[bytes, os.stat_result]:
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise PermissionError(f"{label} cannot be opened safely") from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise PermissionError(f"{label} must be a regular file")
        if before.st_mode & 0o022:
            raise PermissionError(f"{label} must not be group/world writable")
        if before.st_nlink != 1:
            raise PermissionError(f"{label} must not have multiple hard links")
        if require_root_owned and before.st_uid != 0:
            raise PermissionError(f"{label} must be root-owned")
        if expected_uid is not None and before.st_uid != expected_uid:
            raise PermissionError(f"{label} owner does not match its contract")
        if before.st_size <= 0 or before.st_size > MAX_GATE_MARKER_BYTES:
            raise ValueError(f"{label} size is invalid")
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    raw = b"".join(chunks)
    identity_before = (
        before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
        before.st_ctime_ns, before.st_mode, before.st_uid, before.st_gid,
        before.st_nlink,
    )
    identity_after = (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
        after.st_ctime_ns, after.st_mode, after.st_uid, after.st_gid,
        after.st_nlink,
    )
    if len(raw) != before.st_size or identity_before != identity_after:
        raise ValueError(f"{label} changed while being read")
    return raw, before


def _decode_json_object(raw: bytes, *, label: str) -> dict[str, Any]:
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{label} JSON is invalid") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a JSON object")
    return value


def _canonical_recovery_payload(
    source: dict[str, Any],
    *,
    source_record_sha256: str,
    source_owner_uid: int,
    max_age_seconds: int,
    configured_target: str,
) -> dict[str, Any]:
    record = {
        "schema_version": RECOVERY_RECORD_SCHEMA_VERSION,
        "kind": RECOVERY_RECORD_KIND,
        "generated_at_unix": source["completed_at_unix"],
        "max_age_seconds": max_age_seconds,
        "snapshot_id": source["snapshot_id"],
        "restore_probe_valid": True,
        "repository_check_valid": True,
        "target": source["target"],
        "configured_target": configured_target,
        "configured_target_valid": True,
        "target_matches_configured": True,
        "source_record_sha256": source_record_sha256,
        "source_owner_uid": source_owner_uid,
    }
    if "snapshot_time_unix" in source:
        record["snapshot_time_unix"] = source["snapshot_time_unix"]
    return record


def _validate_recovery_source_record(
    raw: bytes,
    *,
    source_owner_uid: int,
    max_age_seconds: int,
    configured_target: str,
    now: int,
) -> dict[str, Any]:
    value = _decode_json_object(raw, label="recovery source record")
    if (set(value) not in (RECOVERY_SOURCE_KEYS, RECOVERY_SOURCE_KEYS | RECOVERY_SOURCE_OPTIONAL_KEYS)
            or value.get("schema_version") != RECOVERY_SOURCE_SCHEMA_VERSION):
        raise ValueError("recovery source record contract is invalid")
    generated_at = value.get("completed_at_unix")
    if isinstance(generated_at, bool) or not isinstance(generated_at, int):
        raise PermissionError("recovery source record timestamp is invalid")
    if generated_at > now:
        raise PermissionError("recovery source record is future-dated")
    if now - generated_at > max_age_seconds:
        raise PermissionError("recovery source record is stale")
    if "snapshot_time_unix" in value:
        snapshot_time = value["snapshot_time_unix"]
        if (type(snapshot_time) is not int or snapshot_time > generated_at
                or now - snapshot_time > max_age_seconds):
            raise PermissionError("recovery source record snapshot is stale or invalid")
    snapshot_id = value.get("snapshot_id")
    if not isinstance(snapshot_id, str) or not snapshot_id:
        raise PermissionError("recovery source record snapshot is invalid")
    for key in ("restore_probe_valid", "repository_check_valid"):
        if value.get(key) is not True:
            raise PermissionError(f"recovery source record missing {key}=true")
    if value.get("target") != configured_target:
        raise PermissionError("recovery source record target does not match configured target")
    source_sha256 = hashlib.sha256(raw).hexdigest()
    return {
        "source": value,
        "source_record_sha256": source_sha256,
        "canonical_record": _canonical_recovery_payload(
            value,
            source_record_sha256=source_sha256,
            source_owner_uid=source_owner_uid,
            max_age_seconds=max_age_seconds,
            configured_target=configured_target,
        ),
    }


def inspect_canonical_recovery_record(
    path: Path,
    *,
    now: int | None = None,
    expected_max_age_seconds: int | None = None,
    expected_target: str | None = None,
    require_root_owned: bool = True,
) -> dict[str, Any]:
    current = int(time.time()) if now is None else now
    result: dict[str, Any] = {
        "path": str(path),
        "exists": path.exists(),
        "valid": False,
        "freshness_reason": "missing",
        "generated_at_unix": None,
        "age_seconds": None,
        "max_age_seconds": None,
        "snapshot_time_unix": None,
        "snapshot_age_seconds": None,
        "record_sha256": None,
        "source_record_sha256": None,
        "snapshot_id": None,
        "target": None,
        "configured_target": None,
        "error": None,
    }
    try:
        raw, _metadata = _read_safe_regular_file(
            path,
            label="canonical recovery record",
            require_root_owned=require_root_owned,
        )
    except FileNotFoundError:
        result["error"] = "canonical recovery record is missing"
        return result
    except (OSError, PermissionError, ValueError) as exc:
        result.update({"freshness_reason": "unsafe-file", "error": str(exc)})
        return result
    result["exists"] = True
    result["record_sha256"] = hashlib.sha256(raw).hexdigest()
    try:
        value = _decode_json_object(raw, label="canonical recovery record")
    except ValueError as exc:
        result.update({"freshness_reason": "malformed", "error": str(exc)})
        return result
    if _native_nixos_root_proof_required(value.get("target")):
        if (
            set(value) != RECOVERY_RECORD_KEYS | RECOVERY_RECORD_OPTIONAL_KEYS
            or not isinstance(value.get("root_proof_sha256"), str)
            or SHA256_RE.fullmatch(value["root_proof_sha256"]) is None
        ):
            result.update({"freshness_reason": "contract-mismatch", "error": "NixOS canonical root proof binding is missing"})
            return result
    elif set(value) not in (RECOVERY_RECORD_KEYS, RECOVERY_RECORD_KEYS | {"snapshot_time_unix"}):
        result.update({"freshness_reason": "contract-mismatch", "error": "canonical recovery record keys are invalid"})
        return result
    if value.get("schema_version") != RECOVERY_RECORD_SCHEMA_VERSION or value.get("kind") != RECOVERY_RECORD_KIND:
        result.update({"freshness_reason": "contract-mismatch", "error": "canonical recovery record schema is invalid"})
        return result
    generated_at = value.get("generated_at_unix")
    max_age = value.get("max_age_seconds")
    result.update({
        "generated_at_unix": generated_at,
        "max_age_seconds": max_age,
        "source_record_sha256": value.get("source_record_sha256"),
        "snapshot_id": value.get("snapshot_id"),
        "target": value.get("target"),
        "configured_target": value.get("configured_target"),
    })
    if isinstance(generated_at, bool) or not isinstance(generated_at, int):
        result.update({"freshness_reason": "malformed", "error": "canonical recovery record timestamp is invalid"})
        return result
    if generated_at > current:
        result.update({"freshness_reason": "future-dated", "age_seconds": generated_at - current, "error": "canonical recovery record is future-dated"})
        return result
    age = current - generated_at
    result["age_seconds"] = age
    if isinstance(max_age, bool) or not isinstance(max_age, int) or not 1 <= max_age <= MAX_RECOVERY_AGE_SECONDS:
        result.update({"freshness_reason": "malformed", "error": "canonical recovery record max-age is invalid"})
        return result
    if expected_max_age_seconds is not None and max_age != expected_max_age_seconds:
        result.update({"freshness_reason": "max-age-mismatch", "error": "canonical recovery max-age does not match configured gate"})
        return result
    if age > max_age:
        result.update({"freshness_reason": "stale", "error": "canonical recovery record is stale"})
        return result
    if "snapshot_time_unix" in value:
        snapshot_time = value["snapshot_time_unix"]
        if type(snapshot_time) is not int or snapshot_time > generated_at:
            result.update({"freshness_reason": "malformed", "error": "canonical snapshot timestamp is invalid"})
            return result
        snapshot_age = current - snapshot_time
        result["snapshot_time_unix"] = snapshot_time
        result["snapshot_age_seconds"] = snapshot_age
        if snapshot_age > max_age:
            result.update({"freshness_reason": "stale", "error": "canonical backup snapshot is stale"})
            return result
    if value.get("restore_probe_valid") is not True or value.get("repository_check_valid") is not True:
        result.update({"freshness_reason": "incomplete", "error": "canonical recovery evidence is incomplete"})
        return result
    if value.get("configured_target_valid") is not True or value.get("target_matches_configured") is not True:
        result.update({"freshness_reason": "target-mismatch", "error": "canonical recovery target flags are invalid"})
        return result
    target = value.get("target")
    configured_target = value.get("configured_target")
    if not isinstance(target, str) or not target or target != configured_target:
        result.update({"freshness_reason": "target-mismatch", "error": "canonical recovery target contract is invalid"})
        return result
    if expected_target is not None and configured_target != expected_target:
        result.update({"freshness_reason": "target-mismatch", "error": "canonical recovery target differs from runtime configuration"})
        return result
    source_sha = value.get("source_record_sha256")
    if not isinstance(source_sha, str) or SHA256_RE.fullmatch(source_sha) is None:
        result.update({"freshness_reason": "malformed", "error": "canonical recovery source digest is invalid"})
        return result
    source_uid = value.get("source_owner_uid")
    if isinstance(source_uid, bool) or not isinstance(source_uid, int) or source_uid < 0:
        result.update({"freshness_reason": "malformed", "error": "canonical recovery source owner is invalid"})
        return result
    snapshot_id = value.get("snapshot_id")
    if not isinstance(snapshot_id, str) or not snapshot_id:
        result.update({"freshness_reason": "malformed", "error": "canonical recovery snapshot is invalid"})
        return result
    if _native_nixos_root_proof_required(target):
        # The NixOS oneshot unlinks its previous proof before attempting a new
        # restore. A failure must revoke the old canonical gate immediately;
        # a syntactically valid stored proof SHA alone is not current authority.
        source_identity = {
            "completed_at_unix": generated_at,
            "snapshot_id": snapshot_id,
            "snapshot_time_unix": value["snapshot_time_unix"],
            "target": target,
        }
        try:
            proof_sha = _validated_nixos_root_oneshot_proof(
                source_identity, now=current,
                expected_digest=value["root_proof_sha256"],
            )
        except (OSError, PermissionError, RuntimeError, ValueError) as exc:
            result.update({
                "freshness_reason": "root-proof-invalid",
                "error": str(exc),
            })
            return result
        result["root_proof_sha256"] = proof_sha
    result.update({"valid": True, "freshness_reason": "ready", "error": None, "record": value})
    return result


def _validated_recovery_destination_parent(
    destination: Path,
    *,
    require_root_owned_destination: bool,
) -> tuple[Path, tuple[int, int, int, int, int]]:
    parent = destination.parent
    metadata = parent.lstat()
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise PermissionError("recovery destination parent must be a regular directory")
    if require_root_owned_destination and metadata.st_uid != 0:
        raise PermissionError("recovery destination parent must be root-owned")
    if metadata.st_mode & 0o022:
        raise PermissionError("recovery destination parent must not be group/world writable")
    return parent, (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
    )


def _validate_replaceable_recovery_destination(destination: Path) -> None:
    try:
        existing = destination.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(existing.st_mode) or not stat.S_ISREG(existing.st_mode):
        raise PermissionError("recovery destination must be a regular non-symlink file")
    if existing.st_nlink != 1:
        raise PermissionError("recovery destination must not have multiple hard links")
    # The parent is identity-bound, non-writable and, for the production
    # contract, root-owned. Replacing a legacy regular inode atomically is
    # safe even when that obsolete inode still has a non-root owner.


def _atomic_write_recovery_record(
    destination: Path,
    value: dict[str, Any],
    *,
    require_root_owned_destination: bool,
) -> str:
    parent, parent_identity = _validated_recovery_destination_parent(
        destination,
        require_root_owned_destination=require_root_owned_destination,
    )
    _validate_replaceable_recovery_destination(destination)

    raw = (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    descriptor, temporary_name = tempfile.mkstemp(prefix=".grabowski-recovery-", dir=parent)
    temporary = Path(temporary_name)
    try:
        offset = 0
        while offset < len(raw):
            offset += os.write(descriptor, raw[offset:])
        os.fsync(descriptor)
        os.fchmod(descriptor, 0o644)
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = -1

        current_parent = parent.lstat()
        current_identity = (
            current_parent.st_dev, current_parent.st_ino, current_parent.st_mode,
            current_parent.st_uid, current_parent.st_gid,
        )
        if current_identity != parent_identity:
            raise PermissionError("recovery destination parent changed before replace")
        os.replace(temporary, destination)
        readback = destination.lstat()
        if destination.is_symlink() or not stat.S_ISREG(readback.st_mode):
            raise RuntimeError("recovery destination readback is not a regular file")
        if stat.S_IMODE(readback.st_mode) != 0o644:
            raise RuntimeError("recovery destination readback mode is invalid")
        if require_root_owned_destination and readback.st_uid != 0:
            raise RuntimeError("recovery destination readback is not root-owned")
        if readback.st_nlink != 1:
            raise RuntimeError("recovery destination readback has multiple hard links")
        directory_fd = os.open(parent, os.O_RDONLY | os.O_CLOEXEC)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        temporary.unlink(missing_ok=True)
    return hashlib.sha256(raw).hexdigest()


def _recovery_publication_kill_switch_binding(path: Path) -> dict[str, Any]:
    if not os.path.lexists(path):
        return {"state": "clear"}
    try:
        snapshot = read_authority_marker(path, authority_uid=0)
    except Exception as exc:
        raise PermissionError("recovery marker publication is blocked by an unsafe kill-switch") from exc
    record = snapshot.record
    if record.source != "typed" or record.disarm_policy != "in_band":
        raise PermissionError("recovery marker publication requires a typed in-band kill-switch")
    return {
        "state": "typed_in_band", "marker_file_sha256": snapshot.file_sha256,
        "record_sha256": snapshot.record_sha256, "device": snapshot.device,
        "inode": snapshot.inode, "blockade_id": record.blockade_id,
        "posture": record.posture, "scope_kind": record.scope.kind,
        "scope_value": record.scope.value,
    }


def _validated_recovery_publication_kill_switch_binding(value: Any) -> dict[str, Any]:
    if value == {"state": "clear"}:
        return {"state": "clear"}
    required = {"state", "marker_file_sha256", "record_sha256", "device", "inode", "blockade_id", "posture", "scope_kind", "scope_value"}
    if not isinstance(value, dict) or set(value) != required or value.get("state") != "typed_in_band":
        raise ValueError("recovery publication kill-switch binding is invalid")
    for key in ("marker_file_sha256", "record_sha256"):
        digest = value.get(key)
        if not isinstance(digest, str) or SHA256_RE.fullmatch(digest) is None:
            raise ValueError(f"recovery publication {key} is invalid")
    for key in ("device", "inode"):
        number = value.get(key)
        if isinstance(number, bool) or not isinstance(number, int) or number < 0:
            raise ValueError(f"recovery publication {key} is invalid")
    for key in ("blockade_id", "posture", "scope_kind", "scope_value"):
        text = value.get(key)
        if not isinstance(text, str) or not text or "\x00" in text:
            raise ValueError(f"recovery publication {key} is invalid")
    return dict(value)


def _require_recovery_publication_kill_switch_binding(path: Path, *, expected: dict[str, Any]) -> None:
    bound = _validated_recovery_publication_kill_switch_binding(expected)
    if _recovery_publication_kill_switch_binding(path) != bound:
        raise PermissionError("recovery publication kill-switch identity changed after authorization")



def _validated_nixos_root_oneshot_proof(
    source: dict[str, Any], *, now: int, expected_digest: str | None = None
) -> str:
    """Require real root-owned Heim-PC #263 restore evidence before gate publication."""
    parent = NIXOS_RESTIC_ROOT_PROOF.parent
    parent_meta = parent.lstat()
    if (
        stat.S_ISLNK(parent_meta.st_mode) or not stat.S_ISDIR(parent_meta.st_mode)
        or parent_meta.st_uid != 0 or parent_meta.st_mode & 0o022
    ):
        raise PermissionError("native root proof directory is not trusted")
    raw, _metadata = _read_safe_regular_file(
        NIXOS_RESTIC_ROOT_PROOF, label="native Restic root proof",
        require_root_owned=True,
    )
    if not 0 < len(raw) <= 8192:
        raise PermissionError("native root proof length is outside the contract")
    digest = hashlib.sha256(raw).hexdigest()
    if expected_digest is not None and digest != expected_digest:
        raise PermissionError("native root proof changed during canonical publication")
    proof = _decode_json_object(raw, label="native Restic root proof")
    required = {
        "schema_version", "kind", "started_at_unix", "completed_at_unix",
        "snapshot_id", "snapshot_time_unix", "repository_id", "backup_uuid",
        "backup_source", "restore_sha256", "restore_probe_valid",
        "repository_check_valid",
    }
    if (
        set(proof) != required
        or proof.get("schema_version") != 1
        or proof.get("kind") != "heim_pc.nixos_restic_recovery_root_proof"
        or proof.get("repository_id") != NIXOS_RESTIC_REPO_ID
        or proof.get("backup_uuid") != NIXOS_RESTIC_UUID
        or proof.get("restore_probe_valid") is not True
        or proof.get("repository_check_valid") is not True
    ):
        raise PermissionError("native Restic root proof identity is invalid")
    start, completed, snapshot_time = (
        proof.get("started_at_unix"),
        proof.get("completed_at_unix"),
        proof.get("snapshot_time_unix"),
    )
    source_completed = source.get("completed_at_unix")
    if (
        any(type(item) is not int for item in (start, completed, snapshot_time, source_completed))
        or not start <= completed <= source_completed <= now
        or not 0 <= source_completed - completed <= 120
        or now - snapshot_time > 86400
        or snapshot_time > completed
    ):
        raise PermissionError("native Restic root proof freshness is invalid")
    snapshot_id = proof.get("snapshot_id")
    restored_sha = proof.get("restore_sha256")
    source_id = source.get("snapshot_id")
    if (
        not isinstance(snapshot_id, str) or SHA256_RE.fullmatch(snapshot_id) is None
        or not isinstance(restored_sha, str) or SHA256_RE.fullmatch(restored_sha) is None
        or not isinstance(proof.get("backup_source"), str)
        or re.fullmatch(r"/dev/[A-Za-z0-9_./+-]{1,255}", proof["backup_source"]) is None
        or source_id != snapshot_id[:8]
        or source.get("snapshot_time_unix") != snapshot_time
        or source.get("target") != NIXOS_RESTIC_TARGET
    ):
        raise PermissionError("native Restic source does not match root restore proof")
    return digest


def _resolve_recovery_marker_publish_action(
    candidate: dict[str, Any],
    reference: dict[str, Any],
    *,
    now: int | None = None,
) -> dict[str, Any]:
    required = {
        "enabled", "mode", "source_path", "destination_path",
        "expected_source_uid", "max_recovery_age_seconds", "configured_target",
        "kill_switch_path", "require_root_owned_destination",
    }
    optional = {"legacy_kill_switch_path"}
    candidate_keys = set(candidate) if isinstance(candidate, dict) else set()
    if (
        not isinstance(candidate, dict)
        or not required.issubset(candidate_keys)
        or candidate_keys - required - optional
        or candidate.get("enabled") is not True
    ):
        raise PermissionError("recovery marker publisher is disabled or malformed")
    if candidate.get("mode") != "recovery-marker-publish":
        raise PermissionError("recovery marker publisher mode is invalid")
    source_path = _validate_gate_path(candidate["source_path"], label="source_path")
    destination_path = _validate_gate_path(candidate["destination_path"], label="destination_path")
    kill_switch = _validate_gate_path(candidate["kill_switch_path"], label="kill_switch_path")
    legacy_switch = (
        _validate_gate_path(
            candidate["legacy_kill_switch_path"],
            label="legacy_kill_switch_path",
        )
        if candidate.get("legacy_kill_switch_path") is not None
        else None
    )
    kill_switch_binding = _recovery_publication_kill_switch_binding(kill_switch)
    if legacy_switch is not None:
        _require_kill_switch_clear(legacy_switch)
    expected_uid = candidate["expected_source_uid"]
    max_age = candidate["max_recovery_age_seconds"]
    configured_target = candidate["configured_target"]
    require_root_destination = candidate["require_root_owned_destination"]
    if isinstance(expected_uid, bool) or not isinstance(expected_uid, int) or expected_uid < 0:
        raise ValueError("recovery expected_source_uid is invalid")
    if isinstance(max_age, bool) or not isinstance(max_age, int) or not 1 <= max_age <= MAX_RECOVERY_AGE_SECONDS:
        raise ValueError("recovery max_recovery_age_seconds is invalid")
    if not isinstance(configured_target, str) or not configured_target:
        raise ValueError("recovery configured_target is invalid")
    if not isinstance(require_root_destination, bool):
        raise ValueError("recovery require_root_owned_destination is invalid")
    try:
        target = json.loads(reference["target"])
    except json.JSONDecodeError as exc:
        raise ValueError("recovery publish target JSON is invalid") from exc
    if not isinstance(target, dict) or set(target) != {"source_record_sha256", "generated_at_unix"}:
        raise ValueError("recovery publish target contract is invalid")
    expected_sha = target.get("source_record_sha256")
    expected_generated = target.get("generated_at_unix")
    if not isinstance(expected_sha, str) or SHA256_RE.fullmatch(expected_sha) is None:
        raise ValueError("recovery publish source digest is invalid")
    if isinstance(expected_generated, bool) or not isinstance(expected_generated, int):
        raise ValueError("recovery publish generated_at_unix is invalid")
    current = int(time.time()) if now is None else now
    raw, metadata = _read_safe_regular_file(
        source_path,
        label="recovery source record",
        expected_uid=expected_uid,
    )
    validated = _validate_recovery_source_record(
        raw,
        source_owner_uid=metadata.st_uid,
        max_age_seconds=max_age,
        configured_target=configured_target,
        now=current,
    )
    if validated["source_record_sha256"] != expected_sha:
        raise PermissionError("recovery source digest changed before publication")
    native_nixos_proof_required = _native_nixos_root_proof_required(configured_target)
    proof_digest = (
        _validated_nixos_root_oneshot_proof(validated["source"], now=current)
        if native_nixos_proof_required else None
    )
    if validated["source"]["completed_at_unix"] != expected_generated:
        raise PermissionError("recovery source generation changed before publication")
    return {
        "mode": "recovery-marker-publish",
        "internal_action": "publish-recovery-marker",
        "source_path": str(source_path),
        "destination_path": str(destination_path),
        "expected_source_uid": expected_uid,
        "expected_source_record_sha256": expected_sha,
        "expected_generated_at_unix": expected_generated,
        "max_recovery_age_seconds": max_age,
        "configured_target": configured_target,
        "kill_switch_path": str(kill_switch),
        "kill_switch_binding": kill_switch_binding,
        "legacy_kill_switch_path": (str(legacy_switch) if legacy_switch is not None else None),
        "require_root_owned_destination": require_root_destination,
        "nixos_root_proof_sha256": proof_digest,
        "native_nixos_proof_required": native_nixos_proof_required,
    }


def _require_kill_switch_clear(path: Path) -> None:
    # A dangling symlink is still an engaged directory entry.  ``exists()``
    # follows it and would incorrectly report the blockade as absent.
    if os.path.lexists(path):
        raise PermissionError("power kill-switch is engaged")


def _punctuation_tokens(value: str) -> list[str]:
    lexer = shlex.shlex(value, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        return list(lexer)
    except ValueError:
        return []


def _blockade_marker_candidates(value: str) -> list[str]:
    candidates = [value]
    if "=" in value:
        candidates.append(value.split("=", 1)[1])
    tokens: list[str] = []
    try:
        tokens.extend(shlex.split(value, posix=True))
    except ValueError:
        pass
    tokens.extend(_punctuation_tokens(value))
    for token in tokens:
        candidates.append(token)
        if "=" in token:
            candidates.append(token.split("=", 1)[1])
    return candidates


def _targets_marker_or_its_directory(resolved: Path, marker: Path) -> bool:
    if resolved == marker:
        return True
    parent = marker.parent
    # The filesystem root is not a marker directory. Matching it would reject
    # unrelated absolute commands.
    if parent == Path(parent.anchor):
        return False
    return resolved == parent


def argv_targets_blockade_marker(
    argv: list[str],
    *,
    cwd: str,
    markers: list[Path],
) -> Path | None:
    """Return a marker argv names directly or resolves against cwd.

    Literal path gate for the typed blockade lifecycle. A contiguous configured
    path, an option value, a cwd-relative filename, or the marker's own parent
    directory is rejected. Shell punctuation is separated before that
    comparison. Globs, doubled separators and other indirect construction are
    not detected. Tilde expansion is intentionally not applied: power runs as
    root without the operator home.
    """
    resolved_markers: list[Path] = []
    for marker in markers:
        try:
            resolved_markers.append(marker.resolve(strict=False))
        except OSError:
            resolved_markers.append(marker.absolute())
    if not resolved_markers:
        return None
    cwd_path = Path(cwd)
    for item in argv:
        for marker in resolved_markers:
            if str(marker) in item:
                return marker
        for candidate in _blockade_marker_candidates(item):
            if not candidate or candidate.startswith("-"):
                continue
            for marker in resolved_markers:
                if str(marker) in candidate:
                    return marker
            path = Path(candidate)
            if not path.is_absolute():
                path = cwd_path / path
            try:
                resolved = path.resolve(strict=False)
            except OSError:
                resolved = path.absolute()
            for marker in resolved_markers:
                if _targets_marker_or_its_directory(resolved, marker):
                    return marker
    return None


def _reject_power_argv_marker_targets(
    argv: list[str],
    *,
    cwd: str,
    markers: list[Path],
) -> None:
    targeted = argv_targets_blockade_marker(argv, cwd=cwd, markers=markers)
    if targeted is not None:
        raise PermissionError(
            "power argv targets an operator blockade marker or the directory "
            "that contains it; only the typed blockade lifecycle may create "
            "or clear it, and grabowski_operator_blockade_status is the typed "
            "read. This check does not detect globs, doubled separators, or "
            f"arbitrary indirect path construction: {targeted}"
        )


def _acquire_recovery_lock(
    descriptor: int,
    *,
    timeout_seconds: float | None = None,
) -> None:
    timeout = RECOVERY_LOCK_TIMEOUT_SECONDS if timeout_seconds is None else timeout_seconds
    deadline = time.monotonic() + max(0.0, timeout)
    while True:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError as exc:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise PermissionError(
                    "canonical recovery marker is currently locked by another process"
                ) from exc
            time.sleep(min(RECOVERY_LOCK_POLL_SECONDS, remaining))


def _repair_recovery_lock_owner(
    descriptor: int,
    metadata: os.stat_result,
    *,
    require_root_owned: bool,
) -> os.stat_result:
    if not require_root_owned or metadata.st_uid == 0:
        return metadata
    identity = (metadata.st_dev, metadata.st_ino)
    try:
        os.fchown(descriptor, 0, 0)
    except OSError as exc:
        raise PermissionError("canonical recovery lock owner could not be repaired") from exc
    repaired = os.fstat(descriptor)
    if (repaired.st_dev, repaired.st_ino) != identity:
        raise RuntimeError("canonical recovery lock identity changed during owner repair")
    if not stat.S_ISREG(repaired.st_mode):
        raise PermissionError("canonical recovery lock must remain a regular file")
    if repaired.st_nlink != 1:
        raise PermissionError("canonical recovery lock must not have multiple hard links")
    if repaired.st_uid != 0 or repaired.st_gid != 0:
        raise PermissionError("canonical recovery lock owner repair did not reach root")
    return repaired


def _validated_recovery_source_for_execution(
    execution: dict[str, Any],
    *,
    now: int,
) -> dict[str, Any]:
    source_path = Path(execution["source_path"])
    raw, metadata = _read_safe_regular_file(
        source_path,
        label="recovery source record",
        expected_uid=execution["expected_source_uid"],
    )
    validated = _validate_recovery_source_record(
        raw,
        source_owner_uid=metadata.st_uid,
        max_age_seconds=execution["max_recovery_age_seconds"],
        configured_target=execution["configured_target"],
        now=now,
    )
    source_sha = validated["source_record_sha256"]
    generated_at = validated["source"]["completed_at_unix"]
    if (
        source_sha != execution["expected_source_record_sha256"]
        or generated_at != execution["expected_generated_at_unix"]
    ):
        raise PermissionError("recovery source changed after reference validation")
    require_native = _native_nixos_root_proof_required(execution["configured_target"])
    if execution.get("native_nixos_proof_required", False) is not require_native:
        raise PermissionError("root recovery mode changed after authorization")
    if require_native:
        digest = _validated_nixos_root_oneshot_proof(
            validated["source"], now=now,
            expected_digest=execution.get("nixos_root_proof_sha256"),
        )
        validated["canonical_record"]["root_proof_sha256"] = digest
    return validated


def publish_recovery_marker(execution: dict[str, Any], *, now: int | None = None) -> dict[str, Any]:
    if execution.get("mode") != "recovery-marker-publish" or execution.get("internal_action") != "publish-recovery-marker":
        raise ValueError("recovery marker execution contract is invalid")
    current = int(time.time()) if now is None else now
    kill_switch = Path(execution["kill_switch_path"])
    kill_switch_binding = _validated_recovery_publication_kill_switch_binding(execution.get("kill_switch_binding"))
    legacy_switch_value = execution.get("legacy_kill_switch_path")
    if legacy_switch_value is not None and not isinstance(legacy_switch_value, str):
        raise ValueError("recovery publication legacy kill-switch path is invalid")
    legacy_switch = Path(legacy_switch_value) if legacy_switch_value is not None else None
    _require_recovery_publication_kill_switch_binding(kill_switch, expected=kill_switch_binding)
    if legacy_switch is not None:
        _require_kill_switch_clear(legacy_switch)
    destination = Path(execution["destination_path"])
    max_age = execution["max_recovery_age_seconds"]
    configured_target = execution["configured_target"]
    require_root_destination = execution["require_root_owned_destination"]
    _validated_recovery_destination_parent(
        destination,
        require_root_owned_destination=require_root_destination,
    )
    lock_path = destination.with_name(destination.name + ".lock")
    lock_flags = os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    lock_fd = os.open(lock_path, lock_flags, 0o600)
    locked = False
    try:
        lock_metadata = os.fstat(lock_fd)
        if not stat.S_ISREG(lock_metadata.st_mode):
            raise PermissionError("canonical recovery lock must be a regular file")
        if lock_metadata.st_nlink != 1:
            raise PermissionError("canonical recovery lock must not have multiple hard links")
        _acquire_recovery_lock(lock_fd)
        locked = True
        _repair_recovery_lock_owner(
            lock_fd,
            lock_metadata,
            require_root_owned=require_root_destination,
        )
        os.fchmod(lock_fd, 0o600)
        _require_recovery_publication_kill_switch_binding(kill_switch, expected=kill_switch_binding)
        if legacy_switch is not None:
            _require_kill_switch_clear(legacy_switch)

        validated = _validated_recovery_source_for_execution(execution, now=current)
        source_sha = validated["source_record_sha256"]
        generated_at = validated["source"]["completed_at_unix"]
        strict_existing = inspect_canonical_recovery_record(
            destination,
            now=current,
            expected_max_age_seconds=max_age,
            expected_target=configured_target,
            require_root_owned=require_root_destination,
        )
        existing = strict_existing
        if require_root_destination and strict_existing.get("freshness_reason") == "unsafe-file":
            relaxed_existing = inspect_canonical_recovery_record(
                destination,
                now=current,
                expected_max_age_seconds=max_age,
                expected_target=configured_target,
                require_root_owned=False,
            )
            if relaxed_existing.get("valid"):
                existing = relaxed_existing
        existing_generated = existing.get("generated_at_unix")
        if isinstance(existing_generated, int):
            if existing_generated > generated_at:
                raise PermissionError("recovery generation rollback is forbidden")
            if existing_generated == generated_at:
                if existing.get("source_record_sha256") == source_sha and existing.get("record_sha256"):
                    if strict_existing.get("valid"):
                        return {
                            "published": False,
                            "idempotent": True,
                            "record_sha256": existing["record_sha256"],
                            "source_record_sha256": source_sha,
                            "generated_at_unix": generated_at,
                            "freshness_reason": existing.get("freshness_reason"),
                        }
                else:
                    raise PermissionError("recovery generation collision is forbidden")

        _require_recovery_publication_kill_switch_binding(kill_switch, expected=kill_switch_binding)
        if legacy_switch is not None:
            _require_kill_switch_clear(legacy_switch)
        final_source = _validated_recovery_source_for_execution(execution, now=current)
        if final_source["source_record_sha256"] != source_sha:
            raise PermissionError("recovery source changed before canonical replace")
        _atomic_write_recovery_record(
            destination,
            final_source["canonical_record"],
            require_root_owned_destination=require_root_destination,
        )
        readback = inspect_canonical_recovery_record(
            destination,
            now=current,
            expected_max_age_seconds=max_age,
            expected_target=configured_target,
            require_root_owned=require_root_destination,
        )
        if not readback.get("valid") or readback.get("source_record_sha256") != source_sha:
            raise RuntimeError("canonical recovery record readback failed")
        return {
            "published": True,
            "idempotent": False,
            "record_sha256": readback["record_sha256"],
            "source_record_sha256": source_sha,
            "generated_at_unix": generated_at,
            "freshness_reason": readback["freshness_reason"],
        }
    finally:
        if locked:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def _validate_power_gate(value: Any, *, now: int | None = None) -> dict[str, Any]:
    required = {
        "kill_switch_path",
        "recovery_marker_path",
        "max_recovery_age_seconds",
        "require_root_owned_gate_files",
        "configured_target",
    }
    optional = {"legacy_kill_switch_path"}
    if (
        not isinstance(value, dict)
        or not required.issubset(value)
        or set(value) - required - optional
    ):
        raise PermissionError("power gate is disabled or malformed")
    kill_switch = _validate_gate_path(value["kill_switch_path"], label="kill_switch_path")
    legacy_switch = (
        _validate_gate_path(
            value["legacy_kill_switch_path"],
            label="legacy_kill_switch_path",
        )
        if value.get("legacy_kill_switch_path") is not None
        else None
    )
    _require_kill_switch_clear(kill_switch)
    if legacy_switch is not None:
        _require_kill_switch_clear(legacy_switch)
    marker = _validate_gate_path(value["recovery_marker_path"], label="recovery_marker_path")
    max_age = value["max_recovery_age_seconds"]
    if isinstance(max_age, bool) or not isinstance(max_age, int) or not 1 <= max_age <= MAX_RECOVERY_AGE_SECONDS:
        raise ValueError("power max_recovery_age_seconds is invalid")
    require_root_owned = value["require_root_owned_gate_files"]
    if not isinstance(require_root_owned, bool):
        raise ValueError("power require_root_owned_gate_files is invalid")
    configured_target = value["configured_target"]
    if not isinstance(configured_target, str) or not configured_target:
        raise ValueError("power configured_target is invalid")
    inspected = inspect_canonical_recovery_record(
        marker,
        now=now,
        expected_max_age_seconds=max_age,
        expected_target=configured_target,
        require_root_owned=require_root_owned,
    )
    if not inspected.get("valid"):
        reason = inspected.get("freshness_reason")
        if reason == "missing":
            raise PermissionError("power recovery marker does not exist")
        if reason == "stale":
            raise PermissionError("power recovery marker is stale")
        if reason == "future-dated":
            raise PermissionError("power recovery marker timestamp is invalid")
        if reason == "unsafe-file":
            raise PermissionError("power recovery marker cannot be opened safely")
        if reason == "malformed":
            raise ValueError("power recovery marker JSON is invalid")
        if reason == "max-age-mismatch":
            raise PermissionError("power recovery marker max-age contract mismatch")
        if reason in {"target-mismatch", "incomplete", "contract-mismatch"}:
            raise PermissionError(f"power recovery marker is not ready: {reason}")
        raise PermissionError("power recovery marker is not ready")
    return {
        "kill_switch_path": str(kill_switch),
        "legacy_kill_switch_path": str(legacy_switch) if legacy_switch is not None else None,
        "recovery_marker_path": str(marker),
        "recovery_marker_sha256": inspected["record_sha256"],
        "recovery_marker_source_sha256": inspected["source_record_sha256"],
        "recovery_marker_timestamp_unix": inspected["generated_at_unix"],
        "recovery_marker_age_seconds": inspected["age_seconds"],
        "recovery_marker_max_age_seconds": inspected["max_age_seconds"],
        "recovery_marker_freshness_reason": inspected["freshness_reason"],
        "recovery_marker_configured_target": inspected["configured_target"],
        "require_root_owned_gate_files": require_root_owned,
    }

def _validate_recovery_gate(value: Any, *, now: int | None = None) -> dict[str, Any]:
    required = {
        "recovery_marker_path",
        "max_recovery_age_seconds",
        "require_root_owned_gate_files",
        "configured_target",
    }
    if not isinstance(value, dict) or set(value) != required:
        raise PermissionError("recovery gate is disabled or malformed")
    marker = _validate_gate_path(value["recovery_marker_path"], label="recovery_marker_path")
    max_age = value["max_recovery_age_seconds"]
    if isinstance(max_age, bool) or not isinstance(max_age, int) or not 1 <= max_age <= MAX_RECOVERY_AGE_SECONDS:
        raise ValueError("recovery max_recovery_age_seconds is invalid")
    require_root_owned = value["require_root_owned_gate_files"]
    if not isinstance(require_root_owned, bool):
        raise ValueError("recovery require_root_owned_gate_files is invalid")
    configured_target = value["configured_target"]
    if not isinstance(configured_target, str) or not configured_target:
        raise ValueError("recovery configured_target is invalid")
    inspected = inspect_canonical_recovery_record(
        marker,
        now=now,
        expected_max_age_seconds=max_age,
        expected_target=configured_target,
        require_root_owned=require_root_owned,
    )
    if not inspected.get("valid"):
        reason = str(inspected.get("freshness_reason") or "not-ready")
        raise PermissionError(f"recovery gate is not ready: {reason}")
    return {
        "recovery_marker_path": str(marker),
        "recovery_marker_sha256": inspected["record_sha256"],
        "recovery_marker_source_sha256": inspected["source_record_sha256"],
        "recovery_marker_timestamp_unix": inspected["generated_at_unix"],
        "recovery_marker_age_seconds": inspected["age_seconds"],
        "recovery_marker_max_age_seconds": inspected["max_age_seconds"],
        "recovery_marker_freshness_reason": inspected["freshness_reason"],
        "recovery_marker_configured_target": inspected["configured_target"],
    }


def _validate_power_timeout(value: Any, *, configured_max: int) -> int:
    if not isinstance(value, int) or not 1 <= value <= 3600:
        raise ValueError("power timeout_seconds is invalid")
    if value > configured_max:
        raise PermissionError("power timeout_seconds exceeds configured maximum")
    return value


def _validate_root_task_unit(value: Any) -> str:
    if not isinstance(value, str) or ROOT_TASK_UNIT.fullmatch(value) is None:
        raise ValueError("root task unit is invalid")
    return value


def _validate_root_task_properties(value: Any) -> list[str]:
    if not (
        isinstance(value, list)
        and 1 <= len(value) <= 32
        and all(isinstance(item, str) and SYSTEMD_SHOW_PROPERTY.fullmatch(item) for item in value)
    ):
        raise ValueError("root task property list is invalid")
    return value


def _validate_root_task_lines(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 2000:
        raise ValueError("root task journal line count is invalid")
    return value


def _validate_root_task_runtime(value: Any) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 1 <= value <= ROOT_TASK_MAX_RUNTIME_SECONDS
    ):
        raise ValueError("root task runtime_seconds is invalid")
    return value


def _validate_root_task_weight(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 10_000:
        raise ValueError(f"root task {label} is invalid")
    return value


def _validate_root_task_memory(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 16 * 1024 * 1024:
        raise ValueError("root task memory_max_bytes is invalid")
    return value


def _validate_root_task_description(value: Any) -> str:
    if (
        not isinstance(value, str)
        or not value
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise ValueError("root task description is invalid")
    if len(value.encode("utf-8")) > 240:
        raise ValueError("root task description exceeds size limit")
    return value


def _resolve_root_task_systemd_action(
    candidate: dict[str, Any],
    reference: dict[str, Any],
) -> dict[str, Any]:
    required = {
        "enabled", "mode", "target_pattern", "timeout_seconds",
        "cwd_pattern", "max_argv", "allow_shell",
        "allowed_argv_prefixes", "start_gate",
    }
    optional = {"policy_intent"}
    candidate_keys = set(candidate)
    if (
        not required.issubset(candidate_keys)
        or candidate_keys - required - optional
        or candidate["enabled"] is not True
    ):
        raise PermissionError("privileged action is disabled or malformed")
    if candidate["mode"] != "root-task-systemd":
        raise PermissionError("privileged action is disabled or malformed")
    pattern = candidate["target_pattern"]
    if not isinstance(pattern, str) or len(pattern) > 500:
        raise ValueError("root task target pattern is invalid")
    if re.fullmatch(pattern, reference["target"]) is None:
        raise PermissionError("privileged target does not match its contract")
    timeout = candidate["timeout_seconds"]
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 3600:
        raise ValueError("root task timeout is invalid")
    max_argv = candidate["max_argv"]
    if isinstance(max_argv, bool) or not isinstance(max_argv, int) or not 1 <= max_argv <= MAX_ARGV_ITEMS:
        raise ValueError("root task max_argv is invalid")
    allow_shell = candidate["allow_shell"]
    if not isinstance(allow_shell, bool):
        raise ValueError("root task allow_shell is invalid")
    allowed_argv_prefixes = _validate_power_argv_prefixes(
        candidate["allowed_argv_prefixes"],
        max_argv=max_argv,
        allow_shell=allow_shell,
    )
    cwd_pattern = candidate["cwd_pattern"]
    if not isinstance(cwd_pattern, str):
        raise ValueError("root task cwd_pattern is invalid")
    policy_intent = _validate_power_policy_intent(candidate.get("policy_intent"))
    try:
        payload = json.loads(reference["target"])
    except json.JSONDecodeError as exc:
        raise ValueError("root task target payload JSON is invalid") from exc
    if not isinstance(payload, dict):
        raise ValueError("root task target payload is invalid")
    operation = payload.get("operation")
    if operation not in ROOT_TASK_OPERATIONS:
        raise ValueError("root task operation is invalid")
    operation_timeout = min(timeout, ROOT_TASK_OPERATION_TIMEOUT_CAPS[operation])
    unit = _validate_root_task_unit(payload.get("unit"))
    gate: dict[str, Any] | None = None
    matched_argv_prefix: list[str] | None = None
    if operation == "show":
        if set(payload) != {"operation", "unit", "properties"}:
            raise ValueError("root task show payload is invalid")
        argv = ["/usr/bin/systemctl", "--system", "show", unit, "--no-pager"]
        argv.extend(f"--property={item}" for item in _validate_root_task_properties(payload["properties"]))
    elif operation == "journal":
        if set(payload) == {"operation", "unit", "max_lines", "terminal_result"}:
            if (
                payload["terminal_result"] is not True
                or _validate_root_task_lines(payload["max_lines"]) != command_identity.TASK_TERMINAL_JOURNAL_LINES
            ):
                raise ValueError("root task terminal journal payload is invalid")
            argv = command_identity.task_terminal_journal_argv(unit, root=True)
        elif set(payload) == {"operation", "unit", "max_lines"}:
            argv = [
                "/usr/bin/journalctl", "--system", "--unit", unit, "--no-pager",
                "--output=cat", "--lines", str(_validate_root_task_lines(payload["max_lines"])),
            ]
        else:
            raise ValueError("root task journal payload is invalid")
    elif operation == "stop":
        if set(payload) != {"operation", "unit"}:
            raise ValueError("root task stop payload is invalid")
        argv = ["/usr/bin/systemctl", "--system", "stop", unit]
    else:
        if set(payload) != {
            "operation", "unit", "argv", "cwd", "runtime_seconds",
            "cpu_weight", "io_weight", "memory_max_bytes", "description",
        }:
            raise ValueError("root task start payload is invalid")
        command = _validate_power_argv(
            payload["argv"],
            max_argv=max_argv,
            allow_shell=allow_shell,
        )
        # Prefix matching is an explicit command catalog, not an argument
        # sandbox. Every newly catalogued executable must validate its own
        # argument semantics or intentionally accept the remaining suffix.
        for prefix in allowed_argv_prefixes:
            if _power_argv_matches_prefix(command, prefix):
                matched_argv_prefix = prefix
                break
        if matched_argv_prefix is None:
            raise PermissionError("root task argv is not allowed by configured catalog")
        cwd = _validate_power_cwd(payload["cwd"], pattern=cwd_pattern)
        gate = _validate_power_gate(candidate["start_gate"])
        runtime = _validate_root_task_runtime(payload["runtime_seconds"])
        cpu_weight = _validate_root_task_weight(payload["cpu_weight"], "cpu_weight")
        io_weight = _validate_root_task_weight(payload["io_weight"], "io_weight")
        memory = _validate_root_task_memory(payload["memory_max_bytes"])
        description = _validate_root_task_description(payload["description"])
        argv = [
            "/usr/bin/systemd-run",
            "--system",
            f"--description={description}",
            "--unit",
            unit,
            "--slice=grabowski-root-tasks.slice",
            "--property=StandardOutput=journal",
            command_identity.task_terminal_post_property(command_identity.argv_sha256(payload["argv"]), root=True),
            "--property=Type=exec",
            "--property=KillMode=control-group",
            # The current catalog contains only the sleep-heim* handoff
            # scripts, whose shutdown contract is bounded to ten seconds. A
            # broader catalog must make stop grace an explicit validated field.
            "--property=TimeoutStopSec=10s",
            f"--property=LogRateLimitIntervalSec={ROOT_TASK_LOG_RATE_LIMIT_INTERVAL_SECONDS}s",
            f"--property=LogRateLimitBurst={ROOT_TASK_LOG_RATE_LIMIT_BURST}",
            "--property=LimitCORE=0",
            "--property=NoNewPrivileges=no",
            "--property=ProtectSystem=off",
            "--property=ProtectHome=no",
            "--property=PrivateTmp=no",
            "--property=MemoryDenyWriteExecute=no",
            "--property=UMask=0077",
            f"--property=RuntimeMaxSec={runtime}s",
            f"--property=WorkingDirectory={cwd}",
            f"--property=CPUWeight={cpu_weight}",
            f"--property=IOWeight={io_weight}",
        ]
        if memory is not None:
            argv.append(f"--property=MemoryMax={memory}")
        argv.extend(["--", *command_identity.systemd_escape_argv(command)])
    execution: dict[str, Any] = {
        "mode": "root-task-systemd",
        "internal_action": f"root-task-{operation}",
        "argv": argv,
        "cwd": "/",
        "timeout_seconds": operation_timeout,
        "configured_timeout_seconds": timeout,
        "operation_timeout_cap_seconds": ROOT_TASK_OPERATION_TIMEOUT_CAPS[operation],
        "unit": unit,
        "operation": operation,
        "argv_catalog_sha256": canonical_sha256(allowed_argv_prefixes),
    }
    if policy_intent is not None:
        execution["policy_intent"] = policy_intent
    if gate is not None:
        execution["gate"] = gate
        execution["matched_argv_prefix_sha256"] = canonical_sha256(matched_argv_prefix)
    return execution


def _validate_secret_pty_prompts(value: Any) -> list[str]:
    if not isinstance(value, list) or not 1 <= len(value) <= 8:
        raise ValueError("secret PTY prompt sequence is invalid")
    prompts: list[str] = []
    for prompt in value:
        if (
            not isinstance(prompt, str)
            or not prompt
            or len(prompt.encode("utf-8")) > 512
            or any(ord(character) < 32 or ord(character) == 127 for character in prompt)
        ):
            raise ValueError("secret PTY prompt sequence is invalid")
        prompts.append(prompt)
    if len(set(prompts)) != len(prompts):
        raise ValueError("secret PTY prompts must be unique")
    return prompts


def _resolve_secret_pty_action(
    candidate: dict[str, Any],
    reference: dict[str, Any],
) -> dict[str, Any]:
    required = {
        "enabled", "mode", "target_pattern", "argv", "cwd",
        "timeout_seconds", "prompt_sequence", "max_secret_bytes",
        "max_output_bytes", "kill_switch_path", "legacy_kill_switch_path",
        "recovery_gate", "allowed_peer_uid", "allowed_peer_unit",
        "allowed_peer_executable", "allowed_peer_interpreter",
        "authority_task_id", "authority_host",
        "action_schema", "privilege_context", "required_resource_keys",
        "redaction_contract_sha256",
    }
    if (
        not isinstance(candidate, dict)
        or set(candidate) != required
        or candidate.get("enabled") is not True
        or candidate.get("mode") != "secret-pty"
    ):
        raise PermissionError("secret PTY action is disabled or malformed")
    pattern = candidate["target_pattern"]
    if not isinstance(pattern, str) or len(pattern) > 500:
        raise ValueError("secret PTY target pattern is invalid")
    if re.fullmatch(pattern, reference["target"]) is None:
        raise PermissionError("secret PTY target does not match its contract")
    template = candidate["argv"]
    if (
        not isinstance(template, list)
        or not template
        or len(template) > MAX_ARGV_ITEMS
        or not all(isinstance(token, str) and token and "\x00" not in token for token in template)
    ):
        raise ValueError("secret PTY argv template is invalid")
    if any(
        ("{" in token or "}" in token) and token != "{target}"
        for token in template
    ):
        raise ValueError("secret PTY argv contains an unknown placeholder")
    argv = [reference["target"] if token == "{target}" else token for token in template]
    if not Path(argv[0]).is_absolute() or argv[0] in SHELL_EXECUTABLES:
        raise ValueError("secret PTY executable must be an absolute non-shell path")
    if sum(len(token.encode("utf-8")) for token in argv) > MAX_ARG_BYTES:
        raise ValueError("secret PTY argv exceeds size limit")
    cwd = candidate["cwd"]
    if (
        not isinstance(cwd, str)
        or not cwd.startswith("/")
        or "\x00" in cwd
        or os.path.normpath(cwd) != cwd
    ):
        raise ValueError("secret PTY cwd is invalid")
    timeout = candidate["timeout_seconds"]
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 3600:
        raise ValueError("secret PTY timeout is invalid")
    max_secret_bytes = candidate["max_secret_bytes"]
    if (
        isinstance(max_secret_bytes, bool)
        or not isinstance(max_secret_bytes, int)
        or not 1 <= max_secret_bytes <= 64 * 1024
    ):
        raise ValueError("secret PTY max_secret_bytes is invalid")
    max_output_bytes = candidate["max_output_bytes"]
    if (
        isinstance(max_output_bytes, bool)
        or not isinstance(max_output_bytes, int)
        or not 1 <= max_output_bytes <= SECRET_PTY_MAX_OUTPUT_BYTES
    ):
        raise ValueError("secret PTY max_output_bytes is invalid")
    prompts = _validate_secret_pty_prompts(candidate["prompt_sequence"])
    kill_switch = _validate_gate_path(
        candidate["kill_switch_path"], label="secret PTY kill_switch_path"
    )
    legacy_switch = _validate_gate_path(
        candidate["legacy_kill_switch_path"],
        label="secret PTY legacy_kill_switch_path",
    )
    _require_kill_switch_clear(kill_switch)
    _require_kill_switch_clear(legacy_switch)
    recovery = _validate_recovery_gate(candidate["recovery_gate"])
    peer_uid = candidate["allowed_peer_uid"]
    peer_unit = candidate["allowed_peer_unit"]
    peer_executable = candidate["allowed_peer_executable"]
    peer_interpreter = candidate["allowed_peer_interpreter"]
    authority_task_id = candidate["authority_task_id"]
    authority_host = candidate["authority_host"]
    action_schema = candidate["action_schema"]
    privilege_context = candidate["privilege_context"]
    required_resource_keys = candidate["required_resource_keys"]
    redaction_contract_sha256 = candidate["redaction_contract_sha256"]
    if (
        isinstance(peer_uid, bool)
        or not isinstance(peer_uid, int)
        or peer_uid < 0
        or not isinstance(peer_unit, str)
        or not peer_unit
        or not isinstance(peer_executable, str)
        or not Path(peer_executable).is_absolute()
        or "\x00" in peer_executable
        or not isinstance(peer_interpreter, str)
        or not Path(peer_interpreter).is_absolute()
        or "\x00" in peer_interpreter
        or not isinstance(authority_task_id, str)
        or re.fullmatch(r"[-A-Za-z0-9_.:]{1,160}", authority_task_id) is None
        or not isinstance(authority_host, str)
        or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,254}", authority_host) is None
        or not isinstance(action_schema, str)
        or re.fullmatch(r"[-A-Za-z0-9_.:]{1,96}", action_schema) is None
        or not isinstance(privilege_context, str)
        or re.fullmatch(r"[-A-Za-z0-9_.:]{1,96}", privilege_context) is None
        or not isinstance(required_resource_keys, list)
        or not required_resource_keys
        or len(required_resource_keys) > 16
        or not all(isinstance(item, str) and item for item in required_resource_keys)
        or len(set(required_resource_keys)) != len(required_resource_keys)
        or f"host:{authority_host}" not in required_resource_keys
        or not isinstance(redaction_contract_sha256, str)
        or SHA256_RE.fullmatch(redaction_contract_sha256) is None
    ):
        raise PermissionError("secret PTY authority contract is malformed")
    gate = {
        **recovery,
        "kill_switch_path": str(kill_switch),
        "legacy_kill_switch_path": str(legacy_switch),
    }
    return {
        "mode": "secret-pty",
        "argv": argv,
        "cwd": cwd,
        "timeout_seconds": timeout,
        "prompt_sequence": prompts,
        "max_secret_bytes": max_secret_bytes,
        "max_output_bytes": max_output_bytes,
        "kill_switch_path": str(kill_switch),
        "legacy_kill_switch_path": str(legacy_switch),
        "allowed_peer_uid": peer_uid,
        "allowed_peer_unit": peer_unit,
        "allowed_peer_executable": peer_executable,
        "allowed_peer_interpreter": peer_interpreter,
        "authority_task_id": authority_task_id,
        "authority_host": authority_host,
        "action_schema": action_schema,
        "privilege_context": privilege_context,
        "required_resource_keys": sorted(required_resource_keys),
        "redaction_contract_sha256": redaction_contract_sha256,
        "gate": gate,
        "prompt_contract_sha256": canonical_sha256(prompts),
    }


def validate_secret_pty_session_authority(
    session_authority: Any,
    execution: dict[str, Any],
) -> dict[str, Any]:
    if not isinstance(session_authority, dict):
        raise PermissionError("secret PTY session authority is unavailable")
    exact = {
        "task_id": execution.get("authority_task_id"),
        "host": execution.get("authority_host"),
        "action_schema": execution.get("action_schema"),
        "privilege_context": execution.get("privilege_context"),
        "argv_sha256": canonical_sha256(execution.get("argv")),
        "redaction_contract_sha256": execution.get("redaction_contract_sha256"),
    }
    mismatched = {
        key: {"expected": expected, "observed": session_authority.get(key)}
        for key, expected in exact.items()
        if session_authority.get(key) != expected
    }
    if mismatched:
        raise PermissionError("secret PTY session authority differs from root-owned action contract")
    timeout = session_authority.get("timeout_seconds")
    input_max = session_authority.get("input_max_bytes")
    output_max = session_authority.get("output_max_bytes")
    if (
        timeout != execution.get("timeout_seconds")
        or isinstance(input_max, bool)
        or not isinstance(input_max, int)
        or input_max > int(execution["max_secret_bytes"])
        or isinstance(output_max, bool)
        or not isinstance(output_max, int)
        or output_max > int(execution["max_output_bytes"])
    ):
        raise PermissionError("secret PTY session bounds exceed root-owned action contract")
    leases = session_authority.get("resource_leases")
    if not isinstance(leases, list):
        raise PermissionError("secret PTY session lease binding is unavailable")
    lease_key_list = [
        lease.get("resource_key")
        for lease in leases
        if isinstance(lease, dict)
    ]
    lease_keys = set(lease_key_list)
    required_keys = execution.get("required_resource_keys")
    if (
        len(lease_key_list) != len(leases)
        or len(lease_keys) != len(lease_key_list)
        or not isinstance(required_keys, list)
        or set(required_keys) != lease_keys
    ):
        raise PermissionError(
            "secret PTY resource lease set differs from root-owned action contract"
        )
    return dict(session_authority)


def _resolve_power_argv_action(
    candidate: dict[str, Any],
    reference: dict[str, Any],
) -> dict[str, Any]:
    required = {
        "enabled", "mode", "target_pattern", "timeout_seconds",
        "cwd_pattern", "max_argv", "allow_shell", "kill_switch_path",
    }
    optional = {
        "allowed_argv_prefixes", "policy_intent", "allowed_peer_uid",
        "allowed_peer_unit", "legacy_kill_switch_path",
    }
    candidate_keys = set(candidate)
    if not required.issubset(candidate_keys) or candidate_keys - required - optional or candidate["enabled"] is not True:
        raise PermissionError("privileged action is disabled or malformed")
    if candidate["mode"] != "argv-json":
        raise PermissionError("privileged action is disabled or malformed")
    pattern = candidate["target_pattern"]
    if not isinstance(pattern, str) or len(pattern) > 500:
        raise ValueError("privileged target pattern is invalid")
    if re.fullmatch(pattern, reference["target"]) is None:
        raise PermissionError("privileged target does not match its contract")
    timeout = candidate["timeout_seconds"]
    if not isinstance(timeout, int) or not 1 <= timeout <= 3600:
        raise ValueError("privileged timeout is invalid")
    max_argv = candidate["max_argv"]
    if not isinstance(max_argv, int) or not 1 <= max_argv <= MAX_ARGV_ITEMS:
        raise ValueError("power max_argv is invalid")
    allow_shell = candidate["allow_shell"]
    if not isinstance(allow_shell, bool):
        raise ValueError("power allow_shell is invalid")
    policy_intent = _validate_power_policy_intent(candidate.get("policy_intent"))
    allowed_argv_prefixes = _validate_power_argv_prefixes(
        candidate.get("allowed_argv_prefixes"),
        max_argv=max_argv,
        allow_shell=allow_shell,
    )
    kill_switch = _validate_gate_path(
        candidate["kill_switch_path"], label="power kill_switch_path"
    )
    legacy_switch = (
        _validate_gate_path(
            candidate["legacy_kill_switch_path"],
            label="power legacy_kill_switch_path",
        )
        if candidate.get("legacy_kill_switch_path") is not None
        else None
    )
    _require_kill_switch_clear(kill_switch)
    if legacy_switch is not None:
        _require_kill_switch_clear(legacy_switch)
    cwd_pattern = candidate["cwd_pattern"]
    if not isinstance(cwd_pattern, str):
        raise ValueError("power cwd_pattern is invalid")
    try:
        payload = json.loads(reference["target"])
    except json.JSONDecodeError as exc:
        raise ValueError("power target payload JSON is invalid") from exc
    if not isinstance(payload, dict) or set(payload) != {"argv", "cwd", "timeout_seconds"}:
        raise ValueError("power target payload is invalid")
    argv = _validate_power_argv(
        payload["argv"],
        max_argv=max_argv,
        allow_shell=allow_shell,
    )
    matched_argv_prefix: list[str] | None = None
    if allowed_argv_prefixes:
        for prefix in allowed_argv_prefixes:
            if _power_argv_matches_prefix(argv, prefix):
                matched_argv_prefix = prefix
                break
        if matched_argv_prefix is None:
            raise PermissionError("power argv is not allowed by configured catalog")
    cwd = _validate_power_cwd(payload["cwd"], pattern=cwd_pattern)
    requested_timeout = _validate_power_timeout(
        payload["timeout_seconds"],
        configured_max=timeout,
    )
    marker_paths = [kill_switch]
    if legacy_switch is not None:
        marker_paths.append(legacy_switch)
    _reject_power_argv_marker_targets(argv, cwd=cwd, markers=marker_paths)
    execution = {
        "mode": "argv-json",
        "argv": argv,
        "cwd": cwd,
        "timeout_seconds": requested_timeout,
        "configured_timeout_seconds": timeout,
        "kill_switch_path": str(kill_switch),
        "legacy_kill_switch_path": (
            str(legacy_switch) if legacy_switch is not None else None
        ),
    }
    peer_uid = candidate.get("allowed_peer_uid")
    peer_unit = candidate.get("allowed_peer_unit")
    if peer_uid is not None or peer_unit is not None:
        if (
            isinstance(peer_uid, bool)
            or not isinstance(peer_uid, int)
            or peer_uid < 0
            or not isinstance(peer_unit, str)
            or not peer_unit
        ):
            raise PermissionError("power peer identity contract is malformed")
        execution["allowed_peer_uid"] = peer_uid
        execution["allowed_peer_unit"] = peer_unit
    if policy_intent is not None:
        execution["policy_intent"] = policy_intent
    if allowed_argv_prefixes:
        execution["argv_catalog_sha256"] = canonical_sha256(allowed_argv_prefixes)
        execution["matched_argv_prefix_sha256"] = canonical_sha256(matched_argv_prefix)
    return execution


def _configured_action(
    config: dict[str, Any], reference: dict[str, Any]
) -> dict[str, Any]:
    actions = config.get("actions")
    candidate = (
        actions.get(reference["action"])
        if isinstance(actions, dict)
        else None
    )
    if not isinstance(candidate, dict):
        raise PermissionError("privileged action is not configured")
    return candidate


def resolve_secret_pty_execution(
    config: dict[str, Any], reference: dict[str, Any]
) -> dict[str, Any]:
    """Resolve only the secret-bearing PTY mode.

    Keeping this path separate prevents non-secret broker response and audit
    sinks from inheriting a secret-tainted dispatcher return value.
    """
    actions = config.get("actions")
    candidate = (
        actions.get(reference["action"])
        if isinstance(actions, dict)
        else None
    )
    if not isinstance(candidate, dict) or candidate.get("mode") != "secret-pty":
        raise PermissionError("privileged action is not a secret PTY action")
    return _resolve_secret_pty_action(candidate, reference)


def resolve_regular_execution(
    config: dict[str, Any], reference: dict[str, Any]
) -> dict[str, Any]:
    """Resolve only modes whose execution object is safe for normal output paths."""
    actions = config.get("actions")
    candidate = (
        actions.get(reference["action"])
        if isinstance(actions, dict)
        else None
    )
    if not isinstance(candidate, dict):
        raise PermissionError("privileged action is not configured")
    mode = candidate.get("mode", "template")
    if mode == "secret-pty":
        raise PermissionError("secret PTY action requires the dedicated resolver")
    if mode == "template":
        return _resolve_template_action(candidate, reference)
    if mode == "argv-json":
        return _resolve_power_argv_action(candidate, reference)
    if mode == "recovery-marker-publish":
        return _resolve_recovery_marker_publish_action(candidate, reference)
    if mode == "blockade-marker-lifecycle":
        return resolve_lifecycle(
            candidate,
            reference["target"],
            recovery_gate_validator=_validate_recovery_gate,
        )
    if mode == "root-task-systemd":
        return _resolve_root_task_systemd_action(candidate, reference)
    raise PermissionError("privileged action mode is disabled or malformed")


def resolve_execution(config: dict[str, Any], reference: dict[str, Any]) -> dict[str, Any]:
    """Compatibility dispatcher; root output paths should use the split resolvers."""
    candidate = _configured_action(config, reference)
    if candidate.get("mode", "template") == "secret-pty":
        return resolve_secret_pty_execution(config, reference)
    return resolve_regular_execution(config, reference)


def resolve_action(config: dict[str, Any], reference: dict[str, Any]) -> tuple[list[str], int]:
    """Resolve the legacy template-compatible argv and timeout tuple."""
    execution = resolve_execution(config, reference)
    if "argv" not in execution or "timeout_seconds" not in execution:
        raise PermissionError("internal privileged action has no argv contract")
    return execution["argv"], execution["timeout_seconds"]


def claim_once(state_root: Path, request_id: str) -> Path:
    state_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    marker = state_root / request_id
    descriptor = os.open(
        marker,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
        0o600,
    )
    os.close(descriptor)
    return marker