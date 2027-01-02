from __future__ import annotations

from contextlib import closing, contextmanager
import fcntl
import hashlib
import inspect
import json
import os
from pathlib import Path
import re
import stat
import time
import uuid
from typing import Any, Callable, Iterator

import grabowski_checkout_identity as checkout_identity
import grabowski_physical_checkout as physical_checkout
import grabowski_work_admission as work_admission

CommandRunner = Callable[[Path, list[str]], dict[str, Any]]
LeaseInspector = Callable[[str], dict[str, Any] | None]
FrictionRecorder = Callable[..., dict[str, Any]]
FrictionResolver = Callable[..., dict[str, Any]]

SCHEMA_VERSION = 1
RECEIPT_KIND = "grabowski.worktree_ensure_receipt"
ADLER_SIDECAR_PROVENANCE_KIND = "grabowski.adler_sidecar_provenance"
ADLER_SIDECAR_PROVENANCE_MAX_TARGETS = 8
IDEMPOTENCY_KEY_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z_.:-]{0,127}$")
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SUCCESS_STATES = frozenset({"CREATED", "ALREADY_CORRECT"})
TERMINAL_STATES = frozenset({"CREATED", "ALREADY_CORRECT", "CONFLICT", "REJECTED_BY_LEASE", "NOT_ACCEPTED"})
MAX_RECEIPT_BYTES = 1_048_576
LEASE_STATUS_OK = "ok"
LEASE_STATUS_MISSING = "missing"
LEASE_STATUS_EXPIRED = "expired"
LEASE_STATUS_FOREIGN_OWNER = "foreign_owner"
LEASE_STATUS_UNREADABLE = "unreadable"
LEASE_BLOCKING_STATUSES = (
    LEASE_STATUS_MISSING,
    LEASE_STATUS_EXPIRED,
    LEASE_STATUS_FOREIGN_OWNER,
    LEASE_STATUS_UNREADABLE,
)
LEASE_REMEDIATION_MAX_KEYS = 16
LEASE_ACQUIRING_GRIP = "work-acquire"
CHECKOUT_CAPACITY_LIMIT_ERROR_PREFIX = "Per-repository active checkout limit reached:"


class WorktreeEnsurePreflight(ValueError):
    pass


class WorktreeEnsureAction(RuntimeError):
    pass


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _bounded_text(value: Any, limit: int = 2048) -> str:
    text = str(value or "")
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= limit:
        return text
    return encoded[:limit].decode("utf-8", errors="ignore") + "…"


def _accepts_keyword_argument(function: Callable[..., Any], name: str) -> bool:
    try:
        signature = inspect.signature(function)
    except (TypeError, ValueError):
        return False
    parameter = signature.parameters.get(name)
    if parameter is not None and parameter.kind in {
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
        inspect.Parameter.KEYWORD_ONLY,
    }:
        return True
    return any(
        candidate.kind is inspect.Parameter.VAR_KEYWORD
        for candidate in signature.parameters.values()
    )


def _receipt_root() -> Path:
    configured = os.environ.get("GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT")
    if configured:
        return Path(configured).expanduser()
    state_home = Path(os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local/state"))).expanduser()
    return state_home / "grabowski" / "grip-receipts" / "worktree-ensure"


def _receipt_paths(idempotency_key: str) -> tuple[Path, Path]:
    digest = hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest()
    root = _receipt_root()
    return root / f"{digest}.json", root / f"{digest}.lock"


def _ensure_private_directory(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        info = path.lstat()
    except OSError as exc:
        raise WorktreeEnsureAction(f"receipt directory cannot be inspected: {path}") from exc
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        raise WorktreeEnsureAction(f"receipt directory must be an owner-controlled directory: {path}")
    try:
        os.chmod(path, 0o700)
    except OSError as exc:
        raise WorktreeEnsureAction(f"receipt directory permissions cannot be secured: {path}") from exc


def _open_regular_nofollow(path: Path, flags: int, mode: int | None = None) -> int:
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags | os.O_CLOEXEC | nofollow, 0o600 if mode is None else mode)
    except OSError as exc:
        raise WorktreeEnsureAction(f"secure receipt file open failed: {path}: {_bounded_text(exc, 512)}") from exc
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            raise WorktreeEnsureAction(f"receipt file must be an owner-controlled regular file: {path}")
        os.fchmod(descriptor, 0o600)
    except Exception:
        os.close(descriptor)
        raise
    return descriptor


@contextmanager
def _locked_receipt(idempotency_key: str) -> Iterator[tuple[Path, Any]]:
    receipt_path, lock_path = _receipt_paths(idempotency_key)
    _ensure_private_directory(receipt_path.parent)
    descriptor = _open_regular_nofollow(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    with os.fdopen(descriptor, "a+", encoding="utf-8") as lock_handle:
        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
        yield receipt_path, lock_handle


def _regular_lane_cleanup_policy(inputs: dict[str, Any], key_sha256: str) -> bool:
    """Prospective opt-in only for a newly created ordinary direct Work Lane.

    A non-default artifact class (e.g. retained-worktree) keeps manual retention.
    This policy is not terminal evidence or permission to delete a checkout.
    """
    lane_id = inputs.get("source_id")
    return (
        inputs.get("source_kind") == "work_lane"
        and isinstance(lane_id, str)
        and re.fullmatch(r"[0-9a-f]{32}", lane_id) is not None
        and inputs.get("lease_owner_id") == f"lane:{lane_id}"
        and inputs.get("artifact_class") == "implementation-worktree"
        and key_sha256 == hashlib.sha256(f"work-acquire:{lane_id}".encode()).hexdigest()
    )


def _validate_receipt_shape(value: dict[str, Any], path: Path) -> None:
    if value.get("kind") != RECEIPT_KIND or value.get("schema_version") != SCHEMA_VERSION:
        raise WorktreeEnsureAction(f"durable receipt kind or schema mismatch: {path}")
    state = value.get("state")
    result_state = value.get("result_state")
    if state not in {"intent", "complete"}:
        raise WorktreeEnsureAction(f"durable receipt state is invalid: {path}")
    if state == "intent" and result_state is not None:
        raise WorktreeEnsureAction(f"intent receipt must not carry a terminal result: {path}")
    if state == "complete" and result_state not in TERMINAL_STATES:
        raise WorktreeEnsureAction(f"complete receipt has an invalid result state: {path}")
    for field in ("parameters_sha256", "idempotency_key_sha256"):
        if not isinstance(value.get(field), str) or SHA256_RE.fullmatch(value[field]) is None:
            raise WorktreeEnsureAction(f"durable receipt field {field} is invalid: {path}")
    if not isinstance(value.get("inputs"), dict):
        raise WorktreeEnsureAction(f"durable receipt inputs are invalid: {path}")
    if value.get("post_state") is not None and not isinstance(value.get("post_state"), dict):
        raise WorktreeEnsureAction(f"durable receipt post_state is invalid: {path}")
    if not isinstance(value.get("lease"), dict):
        raise WorktreeEnsureAction(f"durable receipt lease evidence is missing: {path}")
    lifecycle = value.get("lifecycle")
    if lifecycle is not None:
        if not isinstance(lifecycle, dict):
            raise WorktreeEnsureAction(f"durable receipt lifecycle evidence is invalid: {path}")
        cleanup_authority = lifecycle.get("automatic_cleanup_authorized")
        if not isinstance(cleanup_authority, bool) or (
            cleanup_authority and (
                result_state != "CREATED"
                or not _regular_lane_cleanup_policy(
                    value["inputs"], value["idempotency_key_sha256"]
                )
                or lifecycle.get("source") != {
                    "kind": "work_lane", "id": value["inputs"]["source_id"]
                }
                or lifecycle.get("owner_id") != value["inputs"]["lease_owner_id"]
                or lifecycle.get("artifact_class") != value["inputs"]["artifact_class"]
                or lifecycle.get("checkout_path") != value["inputs"].get("target_path")
                or lifecycle.get("expected_branch") != value["inputs"].get("branch")
                or not isinstance(lifecycle.get("physical_checkout"), dict)
            )
        ):
            raise WorktreeEnsureAction(f"durable receipt lifecycle cleanup authority is invalid: {path}")
        if lifecycle.get("terminal_decision") != "retain":
            raise WorktreeEnsureAction(f"durable receipt lifecycle decision is invalid: {path}")
    for field in ("created_at_unix", "updated_at_unix"):
        timestamp = value.get(field)
        if not isinstance(timestamp, int) or isinstance(timestamp, bool) or timestamp < 0:
            raise WorktreeEnsureAction(f"durable receipt field {field} is invalid: {path}")


def _read_receipt(path: Path) -> dict[str, Any] | None:
    try:
        descriptor = _open_regular_nofollow(path, os.O_RDONLY)
    except WorktreeEnsureAction as exc:
        if not os.path.lexists(path):
            return None
        raise exc
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if info.st_size > MAX_RECEIPT_BYTES:
            raise WorktreeEnsureAction(f"durable receipt exceeds size limit: {path}")
        raw_bytes = handle.read(MAX_RECEIPT_BYTES + 1)
    if len(raw_bytes) > MAX_RECEIPT_BYTES:
        raise WorktreeEnsureAction(f"durable receipt exceeds size limit: {path}")
    try:
        raw = raw_bytes.decode("utf-8")
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorktreeEnsureAction(f"durable receipt is invalid JSON: {path}") from exc
    if not isinstance(value, dict):
        raise WorktreeEnsureAction(f"durable receipt must be a JSON object: {path}")
    supplied = value.get("receipt_sha256")
    material = {key: item for key, item in value.items() if key != "receipt_sha256"}
    if not isinstance(supplied, str) or supplied != _sha256_json(material):
        raise WorktreeEnsureAction(f"durable receipt integrity mismatch: {path}")
    _validate_receipt_shape(value, path)
    return value


def _write_receipt(path: Path, value: dict[str, Any]) -> dict[str, Any]:
    material = {key: item for key, item in value.items() if key != "receipt_sha256"}
    material["receipt_sha256"] = _sha256_json(material)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    data = (json.dumps(material, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    if len(data) > MAX_RECEIPT_BYTES:
        raise WorktreeEnsureAction("durable receipt exceeds size limit before write")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    descriptor = _open_regular_nofollow(temporary, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
    return material


def _adler_sidecar_provenance_path(receipt_path: Path) -> Path:
    return receipt_path.with_suffix(".adler-sidecar-provenance")


def _read_adler_sidecar_provenance(
    path: Path, parameters_sha256: str
) -> dict[str, Any] | None:
    try:
        descriptor = _open_regular_nofollow(path, os.O_RDONLY)
    except WorktreeEnsureAction as exc:
        if not os.path.lexists(path):
            return None
        raise exc
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if info.st_size > MAX_RECEIPT_BYTES:
            raise WorktreeEnsureAction(f"Adler provenance journal exceeds size limit: {path}")
        raw_bytes = handle.read(MAX_RECEIPT_BYTES + 1)
    if len(raw_bytes) > MAX_RECEIPT_BYTES:
        raise WorktreeEnsureAction(f"Adler provenance journal exceeds size limit: {path}")
    try:
        value = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorktreeEnsureAction(f"Adler provenance journal is invalid JSON: {path}") from exc
    if not isinstance(value, dict):
        raise WorktreeEnsureAction(f"Adler provenance journal must be a JSON object: {path}")
    if (
        value.get("kind") != ADLER_SIDECAR_PROVENANCE_KIND
        or value.get("schema_version") != 1
        or value.get("parameters_sha256") != parameters_sha256
    ):
        raise WorktreeEnsureAction(f"Adler provenance journal binding is invalid: {path}")
    supplied = value.get("provenance_sha256")
    material = {key: item for key, item in value.items() if key != "provenance_sha256"}
    if not isinstance(supplied, str) or supplied != _sha256_json(material):
        raise WorktreeEnsureAction(f"Adler provenance journal integrity mismatch: {path}")
    evidence = value.get("evidence")
    if not isinstance(evidence, dict):
        raise WorktreeEnsureAction(f"Adler provenance journal evidence is invalid: {path}")
    targets = evidence.get("trusted_targets")
    if (
        evidence.get("state") != "journaled"
        or not isinstance(evidence.get("lane_id"), str)
        or not isinstance(evidence.get("path"), str)
        or evidence.get("ownership") != "grabowski_metadata_only"
        or evidence.get("absence_semantics") != "unknown_not_no_findings"
        or not isinstance(targets, list)
        or not targets
        or len(targets) > ADLER_SIDECAR_PROVENANCE_MAX_TARGETS
        or any(not isinstance(target, str) or not target for target in targets)
    ):
        raise WorktreeEnsureAction(f"Adler provenance journal evidence shape is invalid: {path}")
    return evidence


def _write_adler_sidecar_provenance(
    path: Path, parameters_sha256: str, evidence: dict[str, Any]
) -> dict[str, Any]:
    material: dict[str, Any] = {
        "kind": ADLER_SIDECAR_PROVENANCE_KIND,
        "schema_version": 1,
        "parameters_sha256": parameters_sha256,
        "evidence": evidence,
        "updated_at_unix": int(time.time()),
    }
    material["provenance_sha256"] = _sha256_json(material)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    data = (json.dumps(material, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    if len(data) > MAX_RECEIPT_BYTES:
        raise WorktreeEnsureAction("Adler provenance journal exceeds size limit before write")
    descriptor = _open_regular_nofollow(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
    return material


def _required_integer(parameters: dict[str, Any], name: str) -> int:
    value = parameters.get(name)
    if not isinstance(value, int) or isinstance(value, bool):
        raise WorktreeEnsurePreflight(f"{name} must be an integer")
    return value


def _required_string(parameters: dict[str, Any], name: str) -> str:
    value = parameters.get(name)
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise WorktreeEnsurePreflight(f"{name} must be a non-empty trimmed string")
    return value


def _normalize_inputs(parameters: dict[str, Any]) -> dict[str, Any]:
    repo_raw = _required_string(parameters, "repo")
    target_raw = _required_string(parameters, "target_path")
    branch = _required_string(parameters, "branch")
    base_head = _required_string(parameters, "base_head").lower()
    owner = _required_string(parameters, "lease_owner_id")
    purpose = _required_string(parameters, "purpose")
    source_kind = _required_string(parameters, "source_kind")
    source_id = _required_string(parameters, "source_id")
    artifact_class = _required_string(parameters, "artifact_class")
    retention_until_unix = _required_integer(parameters, "retention_until_unix")
    idempotency_key = _required_string(parameters, "idempotency_key")
    system_convergence = parameters.get("system_convergence")
    if system_convergence is not None and not isinstance(system_convergence, dict):
        raise WorktreeEnsurePreflight("system_convergence must be an object or null")
    system_convergence_plan_sha256 = parameters.get(
        "system_convergence_plan_sha256"
    )
    if system_convergence_plan_sha256 is not None:
        if (
            not isinstance(system_convergence_plan_sha256, str)
            or SHA256_RE.fullmatch(system_convergence_plan_sha256) is None
        ):
            raise WorktreeEnsurePreflight(
                "system_convergence_plan_sha256 must be a lowercase SHA-256"
            )
    if IDEMPOTENCY_KEY_RE.fullmatch(idempotency_key) is None:
        raise WorktreeEnsurePreflight("idempotency_key contains unsupported characters or is too long")
    if SHA40_RE.fullmatch(base_head) is None:
        raise WorktreeEnsurePreflight("base_head must be an exact 40-character lowercase commit SHA")
    try:
        import grabowski_checkouts as checkouts

        purpose = checkouts._purpose(purpose)
        source_kind, source_id = checkouts._source_binding(source_kind, source_id)
        if source_kind not in checkouts.TERMINAL_EVIDENCE_SOURCE_KINDS:
            raise WorktreeEnsurePreflight(
                f"source_kind={source_kind} has no immutable terminal evidence observer; "
                "bind a supported evidence-bearing source before creating the checkout"
            )
        artifact_class = checkouts._artifact_class(artifact_class)
        retention_until_unix = checkouts._retention_until(retention_until_unix)
        identity_supersession = checkout_identity.normalize_supersession(
            parameters.get("identity_supersession")
        )
    except ValueError as exc:
        raise WorktreeEnsurePreflight(str(exc)) from exc

    repo = Path(repo_raw).expanduser().resolve(strict=True)
    if not repo.is_dir():
        raise WorktreeEnsurePreflight("repo must resolve to an existing directory")
    target = Path(target_raw).expanduser()
    if not target.is_absolute():
        raise WorktreeEnsurePreflight("target_path must be absolute")
    target = target.resolve(strict=False)
    repo_parent = repo.parent.resolve(strict=True)
    if target == repo or not target.is_relative_to(repo_parent):
        raise WorktreeEnsurePreflight("target_path must be below the repository parent and differ from repo")
    if not target.parent.exists() or not target.parent.is_dir():
        raise WorktreeEnsurePreflight("target_path parent must already exist")

    normalized = {
        "repo": str(repo),
        "target_path": str(target),
        "branch": branch,
        "base_head": base_head,
        "lease_owner_id": owner,
        "purpose": purpose,
        "source_kind": source_kind,
        "source_id": source_id,
        "artifact_class": artifact_class,
        "retention_until_unix": retention_until_unix,
        "idempotency_key": idempotency_key,
        "required_resource_keys": [
            f"path:{target}",
            f"repo:{repo}:branch:{branch}",
        ],
    }
    if system_convergence is not None:
        normalized["system_convergence"] = dict(system_convergence)
    if system_convergence_plan_sha256 is not None:
        normalized["system_convergence_plan_sha256"] = system_convergence_plan_sha256
    if identity_supersession is not None:
        normalized["identity_supersession"] = identity_supersession
    return normalized


def _command(runner: CommandRunner, repo: Path, argv: list[str]) -> dict[str, Any]:
    result = runner(repo, argv)
    if not isinstance(result, dict):
        raise WorktreeEnsureAction("command runner returned a non-object result")
    return result


def _returncode(result: dict[str, Any]) -> int:
    try:
        return int(result.get("returncode", 1))
    except (TypeError, ValueError):
        return 1


def _stdout(result: dict[str, Any]) -> str:
    value = result.get("stdout", "")
    return value if isinstance(value, str) else ""


def _command_error(result: dict[str, Any]) -> str:
    return _bounded_text(result.get("stderr") or result.get("stdout") or "git command failed")


def _parse_worktrees(value: str) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in value.splitlines():
        if not line:
            continue
        if line.startswith("worktree "):
            if current is not None:
                entries.append(current)
            current = {"path": line.removeprefix("worktree ")}
        elif current is None:
            continue
        elif line.startswith("HEAD "):
            current["head"] = line.removeprefix("HEAD ")
        elif line.startswith("branch "):
            current["branch"] = line.removeprefix("branch refs/heads/")
        elif line == "detached":
            current["detached"] = True
        elif line == "bare":
            current["bare"] = True
        elif line == "locked" or line.startswith("locked "):
            current["locked"] = True
        elif line == "prunable" or line.startswith("prunable "):
            current["prunable"] = True
        else:
            current.setdefault("unknown_fields", []).append(line)
    if current is not None:
        entries.append(current)
    return entries


def _same_path(left: str, right: Path) -> bool:
    try:
        return Path(left).expanduser().resolve(strict=False) == right
    except OSError:
        return False


def _observe(inputs: dict[str, Any], runner: CommandRunner) -> dict[str, Any]:
    repo = Path(inputs["repo"])
    target = Path(inputs["target_path"])
    branch = inputs["branch"]
    base_head = inputs["base_head"]

    root_result = _command(runner, repo, ["rev-parse", "--show-toplevel"])
    if _returncode(root_result) != 0:
        raise WorktreeEnsurePreflight(f"repo is not a readable Git checkout: {_command_error(root_result)}")
    root_output = _stdout(root_result).strip()
    if not root_output:
        raise WorktreeEnsurePreflight("Git root could not be resolved")
    try:
        actual_root = Path(root_output).resolve(strict=True)
    except (FileNotFoundError, OSError) as exc:
        raise WorktreeEnsurePreflight("Git root could not be resolved") from exc
    if actual_root != repo:
        raise WorktreeEnsurePreflight(f"repo must be the Git top-level checkout: actual={actual_root}")

    branch_valid = _command(runner, repo, ["check-ref-format", "--branch", branch])
    if _returncode(branch_valid) != 0:
        raise WorktreeEnsurePreflight(f"branch is invalid: {_command_error(branch_valid)}")

    commit_result = _command(runner, repo, ["rev-parse", "--verify", f"{base_head}^{{commit}}"])
    if _returncode(commit_result) != 0 or _stdout(commit_result).strip().lower() != base_head:
        raise WorktreeEnsurePreflight("base_head is not the exact readable commit requested")

    list_result = _command(runner, repo, ["worktree", "list", "--porcelain"])
    if _returncode(list_result) != 0:
        raise WorktreeEnsureAction(f"worktree inventory failed: {_command_error(list_result)}")
    entries = _parse_worktrees(_stdout(list_result))
    target_entry = next((entry for entry in entries if _same_path(str(entry.get("path", "")), target)), None)
    branch_entries = [entry for entry in entries if entry.get("branch") == branch]

    ref_result = _command(runner, repo, ["show-ref", "--verify", "--hash", f"refs/heads/{branch}"])
    branch_ref_head = _stdout(ref_result).strip() if _returncode(ref_result) == 0 else None
    target_lexists = os.path.lexists(target)

    post_state: dict[str, Any] = {
        "repo": str(repo),
        "target_path": str(target),
        "requested_branch": branch,
        "requested_head": base_head,
        "target_path_exists": target_lexists,
        "target_registered": target_entry is not None,
        "branch_ref_head": branch_ref_head,
        "branch_registered_paths": [str(entry.get("path", "")) for entry in branch_entries],
        "matches_requested_state": False,
        "dirty": None,
        "actual_branch": target_entry.get("branch") if target_entry else None,
        "actual_head": target_entry.get("head") if target_entry else None,
    }

    if target_entry is not None:
        status_result = _command(runner, target, ["status", "--short", "--branch", "--untracked-files=normal"])
        status_available = _returncode(status_result) == 0
        lines = [line for line in _stdout(status_result).splitlines() if line] if status_available else []
        entries_body = lines[1:] if lines else []
        post_state["status_available"] = status_available
        post_state["status_header"] = lines[0] if lines else ""
        post_state["status_entries"] = entries_body[:100]
        post_state["dirty"] = bool(entries_body) if status_available else None
        post_state["status_error"] = "" if status_available else _command_error(status_result)
        post_state["matches_requested_state"] = bool(
            status_available
            and not entries_body
            and target_entry.get("branch") == branch
            and target_entry.get("head") == base_head
            and branch_ref_head == base_head
            and not target_entry.get("detached")
            and not target_entry.get("bare")
            and not target_entry.get("prunable")
        )
    else:
        post_state["status_available"] = False
        post_state["status_header"] = ""
        post_state["status_entries"] = []
        post_state["status_error"] = "target is not a registered worktree"

    if post_state["matches_requested_state"]:
        post_state["classification"] = "ALREADY_CORRECT"
    elif target_entry is not None or target_lexists or branch_ref_head is not None or branch_entries:
        post_state["classification"] = "CONFLICT"
    else:
        post_state["classification"] = "ABSENT"
    return post_state


def _observe_after_possible_effect(
    inputs: dict[str, Any], runner: CommandRunner, *, phase: str
) -> dict[str, Any]:
    try:
        return _observe(inputs, runner)
    except WorktreeEnsurePreflight as exc:
        raise WorktreeEnsureAction(
            f"{phase} observation failed after a durable intent or worktree effect may exist: "
            f"{_bounded_text(exc)}"
        ) from exc


def _lease_remediation(owner_id: str, checked: list[dict[str, Any]]) -> dict[str, Any]:
    """Turn a failed lease precondition into one typed, actionable next step.

    The gate itself is correct; without this the caller only learns *that* it was
    rejected and repeats the same unacquired call.
    """
    buckets = {
        status: [
            str(entry.get("resource_key"))
            for entry in checked
            if entry.get("status") == status
        ][:LEASE_REMEDIATION_MAX_KEYS]
        for status in LEASE_BLOCKING_STATUSES
    }
    blocking = [status for status in LEASE_BLOCKING_STATUSES if buckets[status]]
    remediation: dict[str, Any] = {
        "schema_version": 1,
        "lease_owner_id": owner_id,
        "satisfied": not blocking,
        "blocking_statuses": blocking,
        "missing_resource_keys": buckets[LEASE_STATUS_MISSING],
        "expired_resource_keys": buckets[LEASE_STATUS_EXPIRED],
        "foreign_owner_resource_keys": buckets[LEASE_STATUS_FOREIGN_OWNER],
        "unreadable_resource_keys": buckets[LEASE_STATUS_UNREADABLE],
        "acquiring_grip": None,
        "retry_safe_after_remediation": False,
        "does_not_establish": [
            "lease acquisition authority",
            "permission to override a live foreign lease",
            "absence of a later lease change before mutation",
        ],
    }
    if not blocking:
        remediation["retry_safe_after_remediation"] = True
        remediation["recommended_next_action"] = (
            "lease precondition is satisfied; no remediation is required"
        )
        return remediation

    if buckets[LEASE_STATUS_UNREADABLE]:
        remediation["recommended_next_action"] = (
            "do not retry: the lease store could not be read for "
            f"{', '.join(buckets[LEASE_STATUS_UNREADABLE])}; repair lease-store access first, "
            "because an unreadable lease is not evidence of an acquirable resource"
        )
        return remediation

    if buckets[LEASE_STATUS_FOREIGN_OWNER]:
        remediation["recommended_next_action"] = (
            "do not retry unchanged: a live lease owned by another owner holds "
            f"{', '.join(buckets[LEASE_STATUS_FOREIGN_OWNER])}; coordinate with that owner or wait "
            "for expiry, then re-read the lease before any retry"
        )
        return remediation

    # Missing and expired keys are both *acquired*, never renewed: a lease that has
    # already expired is rejected by grabowski_resource_renew, and acquisition only
    # conflicts with a live lease held by another owner.
    acquirable = buckets[LEASE_STATUS_MISSING] + buckets[LEASE_STATUS_EXPIRED]
    remediation["acquiring_grip"] = LEASE_ACQUIRING_GRIP
    remediation["retry_safe_after_remediation"] = True
    remediation["recommended_next_action"] = (
        f"acquire the leases for {', '.join(acquirable)} — run the {LEASE_ACQUIRING_GRIP} grip "
        "with the same repo, branch and target_path to bind lane, leases and worktree atomically "
        "in one call, or acquire the exact resource keys with grabowski_resource_acquire (an "
        "expired lease is re-acquired, not renewed: grabowski_resource_renew rejects a lease that "
        "has already expired); then retry with a new idempotency_key, because this rejection is "
        "durable evidence and the current key replays it unchanged without re-reading the leases"
    )
    return remediation


def _lease_state(inputs: dict[str, Any], inspect_lease: LeaseInspector) -> dict[str, Any]:
    now = int(time.time())
    owner = inputs["lease_owner_id"]
    checked: list[dict[str, Any]] = []
    reasons: list[str] = []
    for resource_key in inputs["required_resource_keys"]:
        unreadable = False
        try:
            lease = inspect_lease(resource_key)
        except Exception as exc:
            lease = None
            unreadable = True
            reasons.append(f"lease read failed for {resource_key}: {_bounded_text(exc, 512)}")
        if not isinstance(lease, dict):
            reasons.append(f"missing lease: {resource_key}")
            checked.append(
                {
                    "resource_key": resource_key,
                    "owned": False,
                    "live": False,
                    "status": (
                        LEASE_STATUS_UNREADABLE if unreadable else LEASE_STATUS_MISSING
                    ),
                }
            )
            continue
        actual_owner = lease.get("owner_id")
        expires = lease.get("expires_at_unix")
        live = isinstance(expires, int) and not isinstance(expires, bool) and expires > now
        owned = actual_owner == owner
        if not owned:
            reasons.append(f"lease owner mismatch: {resource_key}")
        if not live:
            reasons.append(f"lease expired or invalid: {resource_key}")
        if not live:
            # A dead lease is acquirable regardless of who last owned it; only a live
            # foreign lease genuinely blocks this caller.
            status = LEASE_STATUS_EXPIRED
        elif not owned:
            status = LEASE_STATUS_FOREIGN_OWNER
        else:
            status = LEASE_STATUS_OK
        checked.append(
            {
                "resource_key": resource_key,
                "owner_id": actual_owner if isinstance(actual_owner, str) else None,
                "expires_at_unix": expires if isinstance(expires, int) else None,
                "owned": owned,
                "live": live,
                "status": status,
            }
        )
    return {
        "valid": not reasons,
        "owner_id": owner,
        "checked": checked,
        "reasons": reasons,
        "remediation": _lease_remediation(owner, checked),
    }


def _lease_friction_notes(lease_state: dict[str, Any]) -> list[str]:
    remediation = lease_state.get("remediation")
    action = ""
    if isinstance(remediation, dict):
        action = str(remediation.get("recommended_next_action") or "")
    reasons = [str(reason) for reason in lease_state.get("reasons") or []]
    # The action goes first so it survives the bounded note truncation.
    return ([f"remediation: {action}"] if action else []) + reasons


def _record_friction(
    recorder: FrictionRecorder | None,
    *,
    result_state: str,
    symptom: str,
    notes: list[str],
) -> dict[str, Any] | None:
    if recorder is None:
        return None
    kind = "fail_closed_gate" if result_state in {"CONFLICT", "REJECTED_BY_LEASE"} else "execution_context"
    try:
        return recorder(
            kind=kind,
            surface="runtime",
            operation="repo.worktree.ensure",
            symptom=_bounded_text(symptom),
            suspected_trigger="typed worktree ensure precondition or execution outcome",
            fallback="inspect the durable receipt and post-state before using a new idempotency key",
            resolved=False,
            notes=[_bounded_text(note, 1024) for note in notes[:8]],
        )
    except Exception as exc:
        return {"recorded": False, "error": _bounded_text(exc, 1024)}


def _resolve_friction(
    resolver: FrictionResolver | None,
    event_id: str,
    receipt_path: Path,
    parameters_sha256: str,
) -> dict[str, Any] | None:
    if resolver is None or not event_id:
        return None
    try:
        return resolver(
            status="resolved",
            decision="idempotent replay recovered the requested worktree state",
            evidence_ref=f"file:{receipt_path}#parameters_sha256={parameters_sha256}",
            resolved_by="worktree-ensure-grip",
            event_id=event_id,
            reason="",
            bureau_task_id="",
        )
    except Exception as exc:
        return {"resolved": False, "error": _bounded_text(exc, 1024)}


def _durable_record(
    *,
    inputs: dict[str, Any],
    parameters_sha256: str,
    state: str,
    result_state: str | None,
    post_state: dict[str, Any] | None,
    error_class: str | None,
    error: str,
    friction: dict[str, Any] | None = None,
    friction_closeout: dict[str, Any] | None = None,
    created_at_unix: int | None = None,
) -> dict[str, Any]:
    now = int(time.time())
    return {
        "kind": RECEIPT_KIND,
        "schema_version": SCHEMA_VERSION,
        "state": state,
        "result_state": result_state,
        "parameters_sha256": parameters_sha256,
        "idempotency_key_sha256": hashlib.sha256(inputs["idempotency_key"].encode("utf-8")).hexdigest(),
        "inputs": {key: value for key, value in inputs.items() if key != "idempotency_key"},
        "post_state": post_state,
        "error_class": error_class,
        "error": _bounded_text(error),
        "friction": friction,
        "friction_closeout": friction_closeout,
        "created_at_unix": created_at_unix or now,
        "updated_at_unix": now,
    }


def _public_output(
    record: dict[str, Any],
    receipt_path: Path,
    *,
    replayed: bool,
    recovered: bool,
    lifecycle_override: dict[str, Any] | None = None,
    adler_sidecar_override: dict[str, Any] | None = None,
) -> dict[str, Any]:
    result_state = record.get("result_state")
    receipt_status = "passed" if result_state in SUCCESS_STATES else ("blocked" if result_state in {"CONFLICT", "REJECTED_BY_LEASE"} else "failed")
    # The pre-mutation recheck is the authoritative lease state whenever it ran and
    # rejected; otherwise the admission check is.
    effective_lease = record.get("pre_mutation_lease") or record.get("lease")
    lease_remediation = (
        effective_lease.get("remediation") if isinstance(effective_lease, dict) else None
    )
    stored_lifecycle = record.get("lifecycle")
    lifecycle = lifecycle_override or stored_lifecycle
    lifecycle_bound = isinstance(stored_lifecycle, dict) and lifecycle_override is None
    return {
        "receipt_status": receipt_status,
        "result_state": result_state,
        "error_class": record.get("error_class"),
        "error": record.get("error", ""),
        "parameters_sha256": record.get("parameters_sha256"),
        "idempotency_key_sha256": record.get("idempotency_key_sha256"),
        "durable_receipt_path": str(receipt_path),
        "durable_receipt_sha256": record.get("receipt_sha256"),
        "replayed": replayed,
        "recovered_after_interruption": recovered,
        "post_state": record.get("post_state"),
        "lifecycle": lifecycle,
        "lifecycle_reservation": record.get("lifecycle_reservation"),
        "work_admission": record.get("work_admission"),
        "adler_sidecar": (
            adler_sidecar_override
            if adler_sidecar_override is not None
            else record.get("adler_sidecar")
        ),
        **(
            {"checkout_capacity": record["checkout_capacity"]}
            if isinstance(record.get("checkout_capacity"), dict)
            else {}
        ),
        "lifecycle_integrity": {
            "sha256": _sha256_json(lifecycle) if isinstance(lifecycle, dict) else None,
            "source": (
                "durable_receipt"
                if lifecycle_bound
                else "checkout_retention_db"
                if isinstance(lifecycle, dict)
                else None
            ),
            "bound_to_durable_receipt": lifecycle_bound,
        },
        "lease": effective_lease,
        "lease_remediation": lease_remediation,
        "friction": record.get("friction"),
        "friction_closeout": record.get("friction_closeout"),
        "non_claims": [
            "does not provide exactly-once execution",
            "does not create or renew leases",
            "does not clean up conflicting worktrees or branches",
            "does not prove connector delivery of the response",
            "a legacy lifecycle projection is not bound by the original receipt hash",
        ],
    }


def _checkout_capacity_saturation_evidence(
    repo: str | Path, exc: BaseException
) -> dict[str, Any] | None:
    if not str(exc).startswith(CHECKOUT_CAPACITY_LIMIT_ERROR_PREFIX):
        return None

    import grabowski_checkouts as checkouts

    try:
        projection = checkouts.active_capacity_projection(Path(repo))
        if not isinstance(projection, dict):
            return None
        configured_limit = projection.get("configured_limit")
        effective_capacity = projection.get("effective_capacity")
        limiting_reason = projection.get("limiting_reason")
        used = projection.get("used")
        free = projection.get("free")
        semantics = projection.get("capacity_semantics")
    except Exception:
        return None
    if (
        projection.get("available") is not True
        or projection.get("saturated") is not True
        or not isinstance(configured_limit, int)
        or isinstance(configured_limit, bool)
        or configured_limit < 1
        or not isinstance(effective_capacity, int)
        or isinstance(effective_capacity, bool)
        or effective_capacity != configured_limit
        or not isinstance(limiting_reason, str)
        or not limiting_reason
        or not isinstance(used, int)
        or isinstance(used, bool)
        or used < configured_limit
        or not isinstance(free, int)
        or isinstance(free, bool)
        or free != 0
        or not isinstance(semantics, str)
        or not semantics
    ):
        return None
    return {
        "schema_version": 1,
        "available": True,
        "configured_limit": configured_limit,
        "effective_capacity": effective_capacity,
        "used": used,
        "free": 0,
        "saturated": True,
        "limiting_reason": limiting_reason,
        "capacity_semantics": semantics,
        "does_not_establish": [
            "checkout_terminality",
            "checkout_cleanup_eligibility",
            "execution_resource_pressure",
        ],
    }


def _reserve_input_lifecycle(inputs: dict[str, Any]) -> dict[str, Any]:
    import grabowski_checkouts as checkouts

    identity_reservation = checkout_identity.prepare(inputs)
    repo = Path(inputs["repo"])
    checkout = Path(inputs["target_path"])
    top_level = checkouts._git_top_level(repo)
    common_dir = checkouts._git_common_dir(repo)
    try:
        lifecycle = checkouts._reserve_checkout_lifecycle(
            repo_common_dir=common_dir,
            repo_path=top_level,
            checkout_path=checkout,
            owner_id=str(inputs["lease_owner_id"]),
            purpose=str(inputs["purpose"]),
            source_kind=str(inputs["source_kind"]),
            source_id=str(inputs["source_id"]),
            artifact_class=str(inputs["artifact_class"]),
            retention_until_unix=int(inputs["retention_until_unix"]),
            expected_head=str(inputs["base_head"]),
            expected_branch=str(inputs["branch"]),
        )
    except Exception as exc:
        try:
            checkout_identity.abort(
                identity_reservation,
                reason=f"checkout lifecycle reservation rejected: {_bounded_text(exc)}",
            )
        except Exception as rollback_exc:
            raise WorktreeEnsureAction(
                "checkout lifecycle reservation failed and identity rollback "
                f"could not be completed: {_bounded_text(rollback_exc)}"
            ) from exc
        raise
    return {**lifecycle, "identity_reservation": identity_reservation}


def _bind_checkout_lifecycle(
    inputs: dict[str, Any],
    post_state: dict[str, Any],
    lease: dict[str, Any],
    *,
    newly_created: bool = False,
    reserved_lifecycle: dict[str, Any] | None = None,
    expected_physical: dict[str, Any] | None = None,
) -> dict[str, Any]:
    import grabowski_checkouts as checkouts

    checked = lease.get("checked")
    if not isinstance(checked, list) or not checked:
        raise WorktreeEnsureAction("worktree lifecycle requires live lease evidence")
    retention_until_unix = int(inputs["retention_until_unix"])
    repo = Path(inputs["repo"])
    checkout = Path(inputs["target_path"])
    top_level, common_dir, record = checkouts._worktree_for_path(repo, checkout)
    checkouts._require_linked(record)
    checkouts._require_expected(
        record,
        str(post_state["actual_head"]),
        str(inputs["branch"]),
    )
    try:
        physical = (
            physical_checkout.capture_physical_checkout_identity(
                checkout, include_stable_witness=True
            )
            if expected_physical is None
            else physical_checkout.verify_physical_checkout_identity(expected_physical)
        )
    except Exception as exc:
        raise WorktreeEnsureAction(
            "worktree lifecycle physical checkout identity could not be captured"
        ) from exc
    try:
        registered_git_dir = (
            physical_checkout.capture_registered_linked_worktree_git_dir(
                common_dir, checkout
            )
        )
    except Exception as exc:
        raise WorktreeEnsureAction(
            "worktree lifecycle registered git directory could not be resolved"
        ) from exc
    if (
        physical.get("root", {}).get("path") != str(checkout)
        or physical.get("common_dir", {}).get("path") != str(common_dir)
        or physical.get("git_dir") != registered_git_dir
    ):
        raise WorktreeEnsureAction(
            "worktree lifecycle physical checkout identity disagrees with registered checkout"
        )
    owner_id = checkouts._owner(str(inputs["lease_owner_id"]))
    task_id = f"worktree-ensure:{inputs['idempotency_key']}"
    purpose = str(inputs["purpose"])
    # Git creation already had an exact, serialized lifecycle reservation.
    # Finalizing its verified post-state is not admission of another writer.
    # Do not repeat the fleet-wide capacity observation or abort that identity
    # if an unrelated resource-store snapshot changes after Git has succeeded.
    lifecycle_binding = (
        reserved_lifecycle
        if reserved_lifecycle is not None
        else _reserve_input_lifecycle(inputs)
    )
    identity_reservation = lifecycle_binding.get("identity_reservation")
    if not isinstance(identity_reservation, dict):
        raise WorktreeEnsureAction("worktree lifecycle identity reservation is missing")
    retention_fields = {
        "checkout_key": str(record["checkout_key"]),
        "repo_common_dir": common_dir,
        "repo_path": top_level,
        "checkout_path": checkout,
        "owner_id": owner_id,
        "purpose": purpose,
        "retention_until_unix": retention_until_unix,
        "expected_head": str(post_state["actual_head"]),
        "expected_branch": str(inputs["branch"]),
    }
    expected_binding = {
        key: value
        for key, value in lifecycle_binding.items()
        if key not in {"identity_reservation", "limit"}
    }
    if (
        expected_binding.get("phase") != "active"
        or any(
            expected_binding.get(key) != (str(value) if isinstance(value, Path) else value)
            for key, value in retention_fields.items()
        )
    ):
        raise WorktreeEnsureAction("worktree lifecycle reservation changed before finalization")
    # Compare the complete reserved row under the same checkout transaction as
    # the retention write. Never overwrite a new owner or a drifted reservation.
    with closing(checkouts._database()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            "SELECT * FROM lifecycle_bindings WHERE checkout_key=?",
            (retention_fields["checkout_key"],),
        ).fetchone()
        if row is None or checkouts._lifecycle_public(row) != expected_binding:
            raise WorktreeEnsureAction("worktree lifecycle reservation changed before finalization")
        if expected_physical is not None:
            # The recorded reservation may since have been aborted or superseded.
            # Reject before changing retention, in the existing checkout transaction.
            identity_row = connection.execute(
                "SELECT * FROM checkout_identity_reservations WHERE intent_key=?",
                (identity_reservation["intent_key"],),
            ).fetchone()
            generation = checkout_identity._current_generation(
                connection, retention_fields["checkout_key"]
            )
            if (
                identity_row is None
                or identity_row["state"] not in {"reserved", "active"}
                or any(
                    identity_row[field] != identity_reservation[field]
                    for field in ("checkout_key", "generation_id", "requested_identity_sha256")
                )
                or generation is None
                or generation["generation_id"] != identity_reservation["generation_id"]
                or generation["state"] not in {"reserved", "active"}
            ):
                raise WorktreeEnsureAction("worktree identity reservation changed before finalization")
        retention = checkouts._upsert_retention_in_connection(connection, **retention_fields)
        connection.commit()
    identity = checkout_identity.finalize(identity_reservation)
    return {
        "schema_version": 1,
        "state": "retained",
        "checkout_key": retention["checkout_key"],
        "checkout_path": retention["checkout_path"],
        "owner_id": retention["owner_id"],
        "task": {"kind": "worktree_ensure", "id": task_id},
        "source": lifecycle_binding["source"],
        "artifact_class": lifecycle_binding["artifact_class"],
        "limit": lifecycle_binding["limit"],
        "purpose": retention["purpose"],
        "created_at_unix": retention["created_at_unix"],
        "updated_at_unix": retention["updated_at_unix"],
        "expires_at_unix": retention["retention_until_unix"],
        "expected_head": retention["expected_head"],
        "expected_branch": retention["expected_branch"],
        "identity": identity,
        "physical_checkout": physical,
        "terminal_decision": "retain",
        "terminal_reason": "external GitHub and Bureau truth require later reconciliation",
        "automatic_cleanup_authorized": (
            newly_created
            and _regular_lane_cleanup_policy(
                inputs, hashlib.sha256(inputs["idempotency_key"].encode()).hexdigest()
            )
        ),
        "does_not_establish": [
            "permission_to_delete_checkout",
            "pull_request_integration_truth",
            "bureau_task_completion",
        ],
    }


LANE_OWNER_RE = re.compile(r"^lane:([0-9a-f]{32})$")


def _resolve_adler_state_root(path: Path) -> Path:
    """Resolve existing prefixes strictly while allowing a not-yet-created state root."""
    candidate = path.expanduser()
    if not candidate.is_absolute():
        candidate = Path.cwd() / candidate
    missing: list[str] = []
    cursor = candidate
    while not os.path.lexists(cursor):
        parent = cursor.parent
        if parent == cursor:
            raise WorktreeEnsureAction("Adler state root has no resolvable directory prefix")
        missing.append(cursor.name)
        cursor = parent
    resolved = cursor.resolve(strict=True)
    if not resolved.is_dir():
        raise WorktreeEnsureAction("Adler state root prefix is not a directory")
    for name in reversed(missing):
        resolved = resolved / name
    return resolved


def _grosser_adler_inbox_root() -> Path:
    configured = os.environ.get("GROSSER_ADLER_STATE_ROOT")
    if configured:
        state_root = _resolve_adler_state_root(Path(configured))
    else:
        state_home = Path(
            os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local/state"))
        )
        state_root = _resolve_adler_state_root(state_home / "grosser-adler")
    return state_root / "worktree-inboxes"


def _adler_inbox_target(inputs: dict[str, Any], lane_id: str) -> Path:
    """Keep live legacy lanes; new lanes have one shared, Adler-writable directory."""
    root = _grosser_adler_inbox_root()
    legacy = root / f"{lane_id}.json"
    pointer = Path(str(inputs["target_path"])) / ".adler" / "inbox.json"
    try:
        # The existing same-lane legacy pointer is not retargeted mid-admission.
        if os.readlink(pointer) == str(legacy):
            return legacy
    except OSError:
        pass
    return root / f"{lane_id}.advice" / "adler.json"


def _prepare_shared_advice_target(target: Path) -> None:
    if target.name != "adler.json":
        return
    root = target.parent.parent
    root.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    root.mkdir(mode=0o700, exist_ok=True)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    root_fd = os.open(root, flags)
    try:
        info = os.fstat(root_fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise WorktreeEnsureAction("shared advice root must be owner-private")
        try:
            os.mkdir(target.parent.name, mode=0o700, dir_fd=root_fd)
        except FileExistsError:
            pass
        fd = os.open(target.parent.name, flags, dir_fd=root_fd)
        try:
            info = os.fstat(fd)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
                raise WorktreeEnsureAction("shared advice directory must be owner-private")
        finally:
            os.close(fd)
        os.fsync(root_fd)
    finally:
        os.close(root_fd)


def _adler_lane_id(inputs: dict[str, Any]) -> str | None:
    owner = str(inputs.get("lease_owner_id") or "")
    match = LANE_OWNER_RE.fullmatch(owner)
    if match is None:
        return None
    lane_id = match.group(1)
    # Work-acquire preserves the original lifecycle source for non-direct work
    # (Bureau task, issue, obligation, thread focus), while lease ownership is
    # always rebound to the server-derived lane id.  A source explicitly named
    # work_lane must still match that owner exactly; other validated lifecycle
    # sources do not replace the lane identity carried by the owner.
    if inputs.get("source_kind") == "work_lane" and inputs.get("source_id") != lane_id:
        return None
    return lane_id


def _adler_sidecar_plan(inputs: dict[str, Any]) -> dict[str, Any] | None:
    lane_id = _adler_lane_id(inputs)
    if lane_id is None:
        return None
    try:
        target = _adler_inbox_target(inputs, lane_id)
    except Exception:
        # Planning remains advisory. The configuration path reports the concrete
        # failure later without turning Adler delivery into a worktree blocker.
        return None
    pointer = Path(str(inputs["target_path"])) / ".adler" / "inbox.json"
    return {
        "state": "planned",
        "lane_id": lane_id,
        "path": str(pointer),
        "target": str(target),
        "ownership": "grabowski_metadata_only",
        "absence_semantics": "unknown_not_no_findings",
    }


def _adler_sidecar_evidence_targets(evidence: dict[str, Any] | None) -> list[str]:
    if not isinstance(evidence, dict):
        return []
    state = evidence.get("state")
    if state in {"configured", "planned"}:
        target = evidence.get("target")
        return [target] if isinstance(target, str) and target else []
    if state == "journaled":
        targets = evidence.get("trusted_targets")
        if isinstance(targets, list):
            return [target for target in targets if isinstance(target, str) and target]
    return []


def _adler_sidecar_provenance_evidence(
    previous: dict[str, Any] | None,
    planned: dict[str, Any] | None,
) -> dict[str, Any] | None:
    if not isinstance(planned, dict):
        return None
    lane_id = planned.get("lane_id")
    path = planned.get("path")
    if not isinstance(lane_id, str) or not isinstance(path, str):
        return None
    targets: list[str] = []
    if (
        isinstance(previous, dict)
        and previous.get("lane_id") == lane_id
        and previous.get("path") == path
        and previous.get("ownership") == "grabowski_metadata_only"
        and previous.get("absence_semantics") == "unknown_not_no_findings"
    ):
        for target in _adler_sidecar_evidence_targets(previous):
            if target not in targets:
                targets.append(target)
    planned_target = planned.get("target")
    if isinstance(planned_target, str) and planned_target and planned_target not in targets:
        targets.append(planned_target)
    if not targets:
        return None
    return {
        "state": "journaled",
        "lane_id": lane_id,
        "path": path,
        "trusted_targets": targets[-ADLER_SIDECAR_PROVENANCE_MAX_TARGETS:],
        "ownership": "grabowski_metadata_only",
        "absence_semantics": "unknown_not_no_findings",
    }


def _replay_identity_current(lifecycle: dict[str, Any]) -> bool:
    """A historical receipt is not authority over a successor generation."""
    import grabowski_checkouts as checkouts

    identity = lifecycle.get("identity")
    if not isinstance(identity, dict):
        # Legacy receipts without a generation cannot authorize effects on
        # a checkout for which a current identity generation now exists.
        expected_generation = None
    else:
        expected_generation = identity.get("generation_id")
        if not isinstance(expected_generation, str) or not expected_generation:
            return False
    key = lifecycle.get("checkout_key")
    if not isinstance(key, str) or not key:
        return False
    connection = checkouts._readonly_connection(checkouts.CHECKOUT_DB)
    if connection is None:
        return False
    with closing(connection):
        connection.execute("BEGIN")
        row = connection.execute(
            "SELECT owner_id, checkout_path, expected_branch, phase FROM lifecycle_bindings WHERE checkout_key=?",
            (key,),
        ).fetchone()
        if row is None or row["phase"] != "active" or any(
            row[field] != lifecycle.get(field)
            for field in ("owner_id", "checkout_path", "expected_branch")
        ):
            return False
        has_generation_table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='checkout_identity_generations'"
        ).fetchone()
        generation = (
            checkout_identity._current_generation(connection, key)
            if has_generation_table else None
        )
        if generation is None:
            return expected_generation is None
        return (
            generation["state"] == "active"
            and generation["generation_id"] == expected_generation
        )


def _replay_physical_identity_current(lifecycle: dict[str, Any]) -> bool:
    expected = lifecycle.get("physical_checkout")
    if not isinstance(expected, dict):
        return False
    try:
        physical_checkout.verify_physical_checkout_identity(expected)
    except (physical_checkout.PhysicalCheckoutIdentityError, OSError, ValueError):
        return False
    return True


def _legacy_success_lifecycle_projection(inputs: dict[str, Any]) -> dict[str, Any] | None:
    """Read only the matching current lifecycle; never re-admit old receipts."""
    import grabowski_checkouts as checkouts

    common = checkouts._git_common_dir(Path(inputs["repo"]))
    key = checkouts._checkout_key(common, Path(inputs["target_path"]))
    connection = checkouts._readonly_connection(checkouts.CHECKOUT_DB)
    if connection is None:
        return None
    with closing(connection):
        connection.execute("BEGIN")
        row = connection.execute(
            "SELECT * FROM lifecycle_bindings WHERE checkout_key=?", (key,)
        ).fetchone()
        if row is None or row["phase"] != "active" or any(
            row[field] != expected for field, expected in {
                "checkout_path": inputs["target_path"], "repo_common_dir": str(common),
                "owner_id": inputs["lease_owner_id"], "expected_head": inputs["base_head"],
                "expected_branch": inputs["branch"], "source_kind": inputs["source_kind"],
                "source_id": inputs["source_id"], "purpose": inputs["purpose"],
                "artifact_class": inputs["artifact_class"],
            }.items()
        ):
            return None
        return {
            **checkouts._lifecycle_public(row), "state": "retained",
            "terminal_decision": "retain", "automatic_cleanup_authorized": False,
        }


@contextmanager
def _native_handoff_lifecycle_guard(handoff: Any) -> Iterator[None]:
    if handoff is None:
        yield
        return
    import grabowski_checkouts as checkouts

    with checkouts._operation_lock():
        yield


@contextmanager
def _replay_identity_effect_guard(lifecycle: Any) -> Iterator[None]:
    """Serialize modern replay authorization with checkout identity mutations.

    Receipt locking alone excludes only replays of the same idempotency key.
    A successor uses a different key; the checkout DB writer transaction
    prevents its identity CAS from crossing the authorization/effect boundary.
    Legacy receipts without lifecycle evidence retain the existing recovery path.
    """
    if not isinstance(lifecycle, dict):
        yield
        return
    import grabowski_checkouts as checkouts

    with checkouts._operation_lock(), closing(checkouts._database()) as connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            yield
        finally:
            connection.rollback()


def _previous_adler_sidecar_evidence(
    record: dict[str, Any],
    provenance: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    if isinstance(provenance, dict):
        return provenance
    sidecar = record.get("adler_sidecar")
    if isinstance(sidecar, dict) and sidecar.get("state") == "configured":
        return sidecar
    plan = record.get("adler_sidecar_plan")
    if isinstance(plan, dict):
        return plan
    return sidecar if isinstance(sidecar, dict) else None


def _handoff_adler_predecessor_evidence(
    handoff: dict[str, Any], inputs: dict[str, Any],
) -> dict[str, Any] | None:
    """Transfer only the actual predecessor pointer proven by its own receipt.

    Do not copy findings, arbitrary files, or all historic inbox targets.
    This is advisory: unknown provenance must leave foreign metadata intact.
    """
    import grabowski_work_acquire as work_acquire

    predecessor = handoff["predecessor_lane_id"]
    try:
        prior = work_acquire._read_state(work_acquire._state_root() / f"{predecessor}.json")
        if prior is None or prior.get("receipt_sha256") != handoff["predecessor_receipt_sha256"]:
            return None
        receipt_path, _ = _receipt_paths(work_acquire._ensure_idempotency_key(
            predecessor, prior.get("checkout_handoff"),
        ))
        receipt = _read_receipt(receipt_path)
        if (
            receipt is None or receipt.get("state") != "complete"
            or receipt.get("result_state") not in SUCCESS_STATES
            or receipt.get("receipt_sha256") != (prior.get("worktree_receipt") or {}).get("durable_receipt_sha256")
            or receipt["inputs"].get("lease_owner_id") != f"lane:{predecessor}"
            or receipt["inputs"].get("target_path") != inputs["target_path"]
        ):
            return None
        evidence = _previous_adler_sidecar_evidence(
            receipt, _read_adler_sidecar_provenance(
                _adler_sidecar_provenance_path(receipt_path), receipt["parameters_sha256"]
            ),
        )
        pointer = Path(inputs["target_path"]) / ".adler" / "inbox.json"
        observed = os.readlink(pointer)
        _validate_adler_sidecar(pointer.parent, Path(observed))
        if not _trusted_previous_adler_pointer(
            evidence, lane_id=predecessor, pointer=pointer, observed_target=observed,
        ):
            return None
        return {
            "state": "journaled", "lane_id": _adler_lane_id(inputs),
            "path": str(pointer), "trusted_targets": [observed],
            "ownership": "grabowski_metadata_only",
            "absence_semantics": "unknown_not_no_findings",
        }
    except (OSError, ValueError, RuntimeError, KeyError, TypeError):
        return None


def _validate_adler_sidecar_directory(sidecar: Path) -> None:
    info = sidecar.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid != os.geteuid():
        raise WorktreeEnsureAction(".adler must be an owner-controlled directory")
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise WorktreeEnsureAction(".adler permissions are broader than 0700")


def _validate_adler_sidecar_entries(sidecar: Path) -> None:
    unexpected = {entry.name for entry in sidecar.iterdir()} - {".gitignore", "inbox.json"}
    if unexpected:
        raise WorktreeEnsureAction(".adler contains entries outside the minimal sidecar contract")


def _validate_adler_sidecar_static(sidecar: Path) -> None:
    _validate_adler_sidecar_directory(sidecar)
    _validate_adler_sidecar_entries(sidecar)
    gitignore = sidecar / ".gitignore"
    gi = gitignore.lstat()
    if not stat.S_ISREG(gi.st_mode) or stat.S_ISLNK(gi.st_mode) or gi.st_uid != os.geteuid() or gi.st_nlink != 1:
        raise WorktreeEnsureAction(".adler/.gitignore is not an owner-controlled regular file")
    if stat.S_IMODE(gi.st_mode) & 0o077 or gitignore.read_bytes() != b"*\n":
        raise WorktreeEnsureAction(".adler/.gitignore does not match the minimal ignore contract")


def _validate_adler_sidecar(sidecar: Path, expected_target: Path) -> None:
    _validate_adler_sidecar_static(sidecar)
    pointer = sidecar / "inbox.json"
    pi = pointer.lstat()
    if not stat.S_ISLNK(pi.st_mode) or pi.st_uid != os.geteuid() or pi.st_nlink != 1:
        raise WorktreeEnsureAction(".adler/inbox.json is not the expected owner-controlled symlink")
    if os.readlink(pointer) != str(expected_target):
        raise WorktreeEnsureAction(".adler/inbox.json targets a different Adler inbox")


def _trusted_previous_adler_pointer(
    previous_sidecar: dict[str, Any] | None,
    *,
    lane_id: str,
    pointer: Path,
    observed_target: str,
) -> bool:
    return bool(
        isinstance(previous_sidecar, dict)
        and previous_sidecar.get("state") in {"configured", "planned", "journaled"}
        and previous_sidecar.get("lane_id") == lane_id
        and previous_sidecar.get("path") == str(pointer)
        and observed_target in _adler_sidecar_evidence_targets(previous_sidecar)
        and previous_sidecar.get("ownership") == "grabowski_metadata_only"
        and previous_sidecar.get("absence_semantics") == "unknown_not_no_findings"
    )


def _configure_adler_sidecar_pointer(
    inputs: dict[str, Any],
    *,
    previous_sidecar: dict[str, Any] | None = None,
) -> dict[str, Any]:
    lane_id = _adler_lane_id(inputs)
    if lane_id is None:
        return {"state": "not_applicable", "reason": "checkout_is_not_exact_work_lane_owned"}
    worktree = Path(str(inputs["target_path"]))
    sidecar = worktree / ".adler"
    created_dir = False
    created_gitignore = False
    created_pointer = False
    replaced_pointer_target: str | None = None
    temporary_pointer: Path | None = None
    try:
        expected_target = _adler_inbox_target(inputs, lane_id)
        try:
            sidecar.mkdir(mode=0o700)
            created_dir = True
        except FileExistsError:
            pass
        _validate_adler_sidecar_directory(sidecar)
        _validate_adler_sidecar_entries(sidecar)
        pointer = sidecar / "inbox.json"
        observed_target: str | None = None
        if os.path.lexists(pointer):
            pi = pointer.lstat()
            if not stat.S_ISLNK(pi.st_mode) or pi.st_uid != os.geteuid() or pi.st_nlink != 1:
                raise WorktreeEnsureAction(".adler/inbox.json is not the expected owner-controlled symlink")
            observed_target = os.readlink(pointer)
            if observed_target != str(expected_target) and not _trusted_previous_adler_pointer(
                previous_sidecar,
                lane_id=lane_id,
                pointer=pointer,
                observed_target=observed_target,
            ):
                raise WorktreeEnsureAction(".adler/inbox.json targets unrecognized metadata")
        if not os.path.lexists(sidecar / ".gitignore"):
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(sidecar / ".gitignore", flags, 0o600)
            try:
                os.write(fd, b"*\n")
                os.fsync(fd)
            finally:
                os.close(fd)
            created_gitignore = True
        _validate_adler_sidecar_static(sidecar)
        _prepare_shared_advice_target(expected_target)
        if observed_target is None:
            pointer.symlink_to(expected_target)
            created_pointer = True
        elif observed_target != str(expected_target):
            temporary_pointer = sidecar / f".inbox.json.{os.getpid()}.{uuid.uuid4().hex}.tmp"
            temporary_pointer.symlink_to(expected_target)
            os.replace(temporary_pointer, pointer)
            temporary_pointer = None
            replaced_pointer_target = observed_target
        _validate_adler_sidecar(sidecar, expected_target)
        directory_fd = os.open(sidecar, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        return {
            "state": "configured",
            "lane_id": lane_id,
            "path": str(pointer),
            "target": str(expected_target),
            "ownership": "grabowski_metadata_only",
            "absence_semantics": "unknown_not_no_findings",
        }
    except Exception as exc:
        try:
            if temporary_pointer is not None:
                temporary_pointer.unlink(missing_ok=True)
            if replaced_pointer_target is not None:
                restore_pointer = sidecar / f".inbox.json.{os.getpid()}.{uuid.uuid4().hex}.restore"
                try:
                    restore_pointer.symlink_to(replaced_pointer_target)
                    os.replace(restore_pointer, sidecar / "inbox.json")
                finally:
                    restore_pointer.unlink(missing_ok=True)
            elif created_pointer:
                (sidecar / "inbox.json").unlink(missing_ok=True)
            if created_gitignore:
                (sidecar / ".gitignore").unlink(missing_ok=True)
            if created_dir:
                sidecar.rmdir()
        except OSError:
            pass
        return {
            "state": "unavailable",
            "lane_id": lane_id,
            "error": _bounded_text(exc, 1024),
            "blocking": False,
            "absence_semantics": "unknown_not_no_findings",
        }


def _configure_adler_sidecar_pointer_with_live_lease(
    inputs: dict[str, Any],
    inspect_lease: LeaseInspector,
    *,
    previous_sidecar: dict[str, Any] | None = None,
    before_mutation: Callable[[], None] | None = None,
) -> dict[str, Any]:
    lane_id = _adler_lane_id(inputs)
    if lane_id is None:
        return {"state": "not_applicable", "reason": "checkout_is_not_exact_work_lane_owned"}
    lease = _lease_state(inputs, inspect_lease)
    if not lease["valid"]:
        return {
            "state": "unavailable",
            "lane_id": lane_id,
            "error": "Adler sidecar mutation skipped because the required lease is not live and owner-bound",
            "lease_reasons": list(lease.get("reasons", [])),
            "blocking": False,
            "absence_semantics": "unknown_not_no_findings",
        }
    if before_mutation is not None:
        try:
            before_mutation()
        except Exception as exc:
            return {
                "state": "unavailable",
                "lane_id": lane_id,
                "error": "Adler sidecar provenance could not be journaled before mutation: "
                + _bounded_text(exc, 768),
                "blocking": False,
                "absence_semantics": "unknown_not_no_findings",
            }
    return _configure_adler_sidecar_pointer(
        inputs, previous_sidecar=previous_sidecar
    )


def _after_worktree_mutation() -> None:
    """Fault-injection seam used by tests; production behavior is intentionally empty."""


def ensure_worktree(
    parameters: dict[str, Any],
    runner: CommandRunner,
    inspect_lease: LeaseInspector,
    *,
    record_friction: FrictionRecorder | None = None,
    resolve_friction: FrictionResolver | None = None,
    assess_admission: Callable[..., dict[str, Any]] | None = None,
    recover_existing_only: bool = False,
) -> dict[str, Any]:
    if (
        parameters.get("system_convergence") is not None
        and assess_admission is not None
        and not _accepts_keyword_argument(assess_admission, "system_convergence")
    ):
        raise WorktreeEnsurePreflight(
            "assess_admission must accept system_convergence when convergence context is bound"
        )
    inputs = _normalize_inputs(parameters)
    import grabowski_work_acquire as work_acquire

    supersession = inputs.get("identity_supersession")
    native_handoff = (
        isinstance(supersession, dict)
        and supersession.get("reason") == work_acquire.SAME_CHECKOUT_HANDOFF_REASON
    )
    if supersession is not None and not native_handoff:
        raise WorktreeEnsurePreflight(
            "identity supersession requires a server-verified native Work Lane handoff"
        )
    parameters_sha256 = _sha256_json(inputs)
    idempotency_key = inputs["idempotency_key"]

    with _locked_receipt(idempotency_key) as (receipt_path, _lock_handle):
        existing = _read_receipt(receipt_path)
        if existing is not None and existing.get("parameters_sha256") != parameters_sha256:
            return {
                "receipt_status": "blocked",
                "result_state": "CONFLICT",
                "error_class": "IDEMPOTENCY_KEY_REUSE",
                "error": "idempotency key is already bound to different normalized inputs",
                "parameters_sha256": parameters_sha256,
                "idempotency_key_sha256": hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest(),
                "durable_receipt_path": str(receipt_path),
                "durable_receipt_sha256": existing.get("receipt_sha256"),
                "replayed": True,
                "recovered_after_interruption": False,
                "post_state": existing.get("post_state"),
                "friction": None,
                "friction_closeout": None,
                "non_claims": ["the existing durable receipt was not overwritten"],
            }

        handoff = None
        if native_handoff and (existing is None or existing.get("state") == "intent"):
            handoff = work_acquire._same_checkout_handoff_journal(inputs)
            prior = work_acquire._read_state(
                work_acquire._state_root() / f"{handoff['predecessor_lane_id']}.json"
            )
            if prior is None or prior.get("receipt_sha256") != handoff["predecessor_receipt_sha256"]:
                raise WorktreeEnsureAction("same-checkout handoff predecessor receipt drifted")
            work_acquire._check_handoff_publication_before_reservation(inputs, handoff, prior)
            # Old native journals do not authorize a Git effect. A new
            # descendant journal may converge its exact retained checkout
            # before the existing identity reservation.
            work_acquire._advance_same_checkout_handoff(inputs, handoff, runner)

        if not native_handoff and (existing is None or existing.get("state") == "intent"):
            owner = str(inputs["lease_owner_id"])
            match = LANE_OWNER_RE.fullmatch(owner)
            if match is not None:
                lane = work_acquire._read_state(work_acquire._state_root() / f"{match.group(1)}.json")
                if isinstance(lane, dict) and work_acquire._terminal_closeout_assessment(lane) is not None:
                    raise WorktreeEnsurePreflight("terminal Work Lane cannot reopen checkout authority")

        # A completed native CAS denial is an exact terminal no-effect
        # receipt, not an interrupted mutation. Bind it to the original
        # journal before returning it for the outer guarded compensation.
        if (
            recover_existing_only and native_handoff and existing is not None
            and existing.get("state") == "complete"
            and existing.get("result_state") == "CONFLICT"
            and existing.get("error_class") == "CHECKOUT_HANDOFF_PREIMAGE_DENIED"
            and existing.get("post_state", {}).get("classification") == "ALREADY_CORRECT"
            and existing.get("mutation") is None
            and existing.get("lifecycle") is None
            and existing.get("lifecycle_reservation") is None
        ):
            work_acquire._same_checkout_handoff_journal(inputs, require_live_leases=False)
            return _public_output(existing, receipt_path, replayed=True, recovered=False)

        # A verified native handoff can resume even before an inner intent was
        # written. It is an existing-checkout-only transition, never Git create.
        if recover_existing_only and (
            (existing is None and handoff is None)
            or (
                existing is not None and existing.get("state") == "intent"
                and not isinstance(existing.get("verified_post_create"), dict)
                and handoff is None
            )
            or (
                existing is not None and existing.get("state") == "complete"
                and existing.get("result_state") not in SUCCESS_STATES
                and existing.get("error_class") != "VERIFIED_CREATE_ABSENT"
            )
        ):
            raise WorktreeEnsureAction("no verified existing worktree effect to recover")

        adler_provenance_path = _adler_sidecar_provenance_path(receipt_path)
        adler_provenance: dict[str, Any] | None = None
        if _adler_lane_id(inputs) is not None:
            try:
                adler_provenance = _read_adler_sidecar_provenance(
                    adler_provenance_path, parameters_sha256
                )
            except WorktreeEnsureAction:
                # Adler remains advisory: unreadable provenance prevents pointer
                # replacement but must not block otherwise valid local work.
                adler_provenance = None

        if existing is not None and existing.get("state") == "complete":
            result_state = existing.get("result_state")
            if recover_existing_only and existing.get("error_class") == "VERIFIED_CREATE_ABSENT":
                # A crash after the inner abort but before outer lane closeout
                # must not discard the terminal evidence or repeat the abort.
                reservation = existing.get("lifecycle_reservation") or {}
                transition = reservation.get("identity_transition") or {}
                if (
                    result_state != "CONFLICT"
                    or not isinstance(existing.get("verified_post_create"), dict)
                    or reservation.get("released") is not True
                    or transition.get("state") != "aborted"
                    or existing.get("post_state", {}).get("classification") != "ABSENT"
                ):
                    raise WorktreeEnsureAction("absent creation lacks terminal reservation evidence")
                import grabowski_checkouts as checkouts

                with checkouts._operation_lock():
                    observation = _observe_after_possible_effect(
                        inputs, runner, phase="durable absent creation replay"
                    )
                    if observation["classification"] != "ABSENT" or not _lease_state(
                        inputs, inspect_lease
                    )["valid"]:
                        raise WorktreeEnsureAction("absent creation observation or lease changed")
                return _public_output(existing, receipt_path, replayed=True, recovered=False)
            if result_state in SUCCESS_STATES:
                observation = _observe_after_possible_effect(
                    inputs, runner, phase="durable success replay"
                )
                if not observation.get("matches_requested_state"):
                    return {
                        "receipt_status": "blocked",
                        "result_state": "CONFLICT",
                        "error_class": "POST_STATE_DRIFT",
                        "error": "durable success receipt exists but current post-state has drifted",
                        "parameters_sha256": parameters_sha256,
                        "idempotency_key_sha256": existing.get("idempotency_key_sha256"),
                        "durable_receipt_path": str(receipt_path),
                        "durable_receipt_sha256": existing.get("receipt_sha256"),
                        "replayed": True,
                        "recovered_after_interruption": False,
                        "post_state": observation,
                        "friction": existing.get("friction"),
                        "friction_closeout": existing.get("friction_closeout"),
                        "non_claims": ["the prior durable receipt remains immutable evidence of the earlier result"],
                    }
            lifecycle = existing.get("lifecycle")
            with _replay_identity_effect_guard(lifecycle if result_state in SUCCESS_STATES else None):
                if (
                    result_state in SUCCESS_STATES
                    and isinstance(lifecycle, dict)
                    and (
                        not _replay_identity_current(lifecycle)
                        or not _replay_physical_identity_current(lifecycle)
                    )
                ):
                    if recover_existing_only:
                        raise WorktreeEnsureAction(
                            "existing success checkout identity has been superseded or drifted"
                        )
                    return {
                        **_public_output(existing, receipt_path, replayed=True, recovered=False),
                        "receipt_status": "blocked",
                        "result_state": "CONFLICT",
                        "error_class": "CHECKOUT_IDENTITY_REPLAY_DRIFT",
                        "error": "historical success receipt does not bind the current checkout identity",
                        "post_state": observation,
                        "lifecycle": None,
                        "lifecycle_integrity": {
                            "sha256": None, "source": None, "bound_to_durable_receipt": False,
                        },
                        "adler_sidecar": None,
                        "non_claims": ["prior receipt remains immutable historical evidence"],
                    }
                if recover_existing_only:
                    if (
                        not isinstance(lifecycle, dict)
                        or not isinstance(lifecycle.get("physical_checkout"), dict)
                        or not _lease_state(inputs, inspect_lease)["valid"]
                    ):
                        raise WorktreeEnsureAction("existing success lacks exact live recovery evidence")
                    physical_checkout.verify_physical_checkout_identity(
                        lifecycle["physical_checkout"]
                    )
                    return _public_output(existing, receipt_path, replayed=True, recovered=True)
                if result_state in SUCCESS_STATES and not isinstance(lifecycle, dict):
                    lifecycle = _legacy_success_lifecycle_projection(inputs)
                    output = _public_output(
                        existing, receipt_path, replayed=True, recovered=False,
                        lifecycle_override=lifecycle,
                        adler_sidecar_override={
                            "state": "unavailable", "blocking": False,
                            "reason": "legacy receipt cannot authorize sidecar effects",
                        },
                    )
                    if lifecycle is None:
                        return {
                            **output, "receipt_status": "blocked",
                            "result_state": "CONFLICT", "error_class": "CHECKOUT_IDENTITY_REPLAY_DRIFT",
                            "error": "legacy success receipt does not bind the current checkout identity",
                            "post_state": observation,
                        }
                    return output
                previous_sidecar = _previous_adler_sidecar_evidence(
                    existing, adler_provenance
                )
                sidecar_plan = (
                    _adler_sidecar_plan(inputs) if result_state in SUCCESS_STATES else None
                )
                replay_provenance = _adler_sidecar_provenance_evidence(
                    previous_sidecar, sidecar_plan
                )

                def journal_replay_provenance() -> None:
                    if replay_provenance is not None:
                        _write_adler_sidecar_provenance(
                            adler_provenance_path, parameters_sha256, replay_provenance
                        )

                current_adler_sidecar = (
                    _configure_adler_sidecar_pointer_with_live_lease(
                        inputs,
                        inspect_lease,
                        previous_sidecar=replay_provenance or previous_sidecar,
                        before_mutation=(
                            journal_replay_provenance
                            if replay_provenance is not None
                            else None
                        ),
                    )
                    if result_state in SUCCESS_STATES
                    else None
                )
                return _public_output(
                    existing,
                    receipt_path,
                    replayed=True,
                    recovered=False,
                    lifecycle_override=(
                        lifecycle
                        if isinstance(lifecycle, dict) and not isinstance(existing.get("lifecycle"), dict)
                        else None
                    ),
                    adler_sidecar_override=current_adler_sidecar,
                )

        recovering_intent = existing is not None and existing.get("state") == "intent"
        recovery_friction: dict[str, Any] | None = None
        observation: dict[str, Any] | None = None
        lease: dict[str, Any]

        if recovering_intent:
            recovery_friction = _record_friction(
                record_friction,
                result_state="NOT_ACCEPTED",
                symptom="incomplete worktree-ensure intent found during idempotent replay",
                notes=[f"receipt={receipt_path}", "post-state readback will determine recovery"],
            )
            observation = _observe_after_possible_effect(
                inputs, runner, phase="interrupted intent recovery"
            )
            lease = _lease_state(inputs, inspect_lease)
            verified_create = existing.get("verified_post_create")
            reserved_lifecycle = None
            if (
                isinstance(verified_create, dict)
                and isinstance(verified_create.get("reserved_lifecycle"), dict)
                and isinstance(verified_create.get("physical_checkout"), dict)
                and observation["classification"] == "ABSENT"
                and lease["valid"]
            ):
                import grabowski_checkouts as checkouts

                binding = verified_create["reserved_lifecycle"]
                reservation = binding.get("identity_reservation")
                if not isinstance(reservation, dict):
                    raise WorktreeEnsureAction("verified creation lacks its identity reservation")
                # Serialize with the existing Git creation path and recheck absence
                # and authority. No Git creation or deletion is authorized here.
                with checkouts._operation_lock():
                    observation = _observe_after_possible_effect(
                        inputs, runner, phase="absent verified creation reconciliation"
                    )
                    lease = _lease_state(inputs, inspect_lease)
                    if observation["classification"] != "ABSENT" or not lease["valid"]:
                        raise WorktreeEnsureAction("absent creation observation or lease changed")
                    error = "verified creation no longer exists; exact initial reservation aborted"
                    transition = checkout_identity.abort(
                        reservation, reason=error, absent_lifecycle=binding,
                    )
                record = _durable_record(
                    inputs=inputs, parameters_sha256=parameters_sha256,
                    state="complete", result_state="CONFLICT", post_state=observation,
                    error_class="VERIFIED_CREATE_ABSENT", error=error,
                    friction=recovery_friction, created_at_unix=existing.get("created_at_unix"),
                )
                record["lease"] = lease
                record["verified_post_create"] = verified_create
                record["lifecycle_reservation"] = {
                    "preserved": False, "released": True, "binding": None,
                    "identity_transition": transition,
                }
                written = _write_receipt(receipt_path, record)
                return _public_output(written, receipt_path, replayed=True, recovered=False)
            if (recover_existing_only or handoff is not None) and (
                observation["classification"] != "ALREADY_CORRECT" or not lease["valid"]
            ):
                raise WorktreeEnsureAction("interrupted worktree or live lease no longer matches")
            if isinstance(verified_create, dict):
                if (
                    observation["classification"] != "ALREADY_CORRECT"
                    or not isinstance(verified_create.get("reserved_lifecycle"), dict)
                    or not isinstance(verified_create.get("physical_checkout"), dict)
                ):
                    raise WorktreeEnsureAction("verified post-create evidence no longer matches")
                physical_checkout.verify_physical_checkout_identity(
                    verified_create["physical_checkout"]
                )
                reserved_lifecycle = verified_create["reserved_lifecycle"]

            if observation["classification"] == "ALREADY_CORRECT":
                event_id = str((recovery_friction or {}).get("event_id") or "")
                closeout = _resolve_friction(resolve_friction, event_id, receipt_path, parameters_sha256)
                record = _durable_record(
                    inputs=inputs,
                    parameters_sha256=parameters_sha256,
                    state="complete",
                    result_state="ALREADY_CORRECT" if handoff is not None else "CREATED",
                    post_state=observation,
                    error_class=None,
                    error="",
                    friction=recovery_friction,
                    friction_closeout=closeout,
                    created_at_unix=existing.get("created_at_unix"),
                )
                record["lease"] = lease
                record["recovery_without_live_lease"] = not lease["valid"]
                # A recovered Git effect is not authorization for a sidecar
                # write. Reconcile the exact lifecycle before touching metadata.
                with _native_handoff_lifecycle_guard(handoff):
                    record["lifecycle"] = _bind_checkout_lifecycle(
                        inputs, observation, lease,
                        newly_created=isinstance(verified_create, dict),
                        reserved_lifecycle=reserved_lifecycle,
                        expected_physical=(
                            verified_create["physical_checkout"]
                            if isinstance(verified_create, dict)
                            else handoff["physical_checkout"] if handoff is not None else None
                        ),
                    )
                previous_sidecar = _previous_adler_sidecar_evidence(
                    existing, adler_provenance
                )
                if handoff is not None and adler_provenance is None:
                    previous_sidecar = _handoff_adler_predecessor_evidence(handoff, inputs) or previous_sidecar
                current_sidecar_plan = _adler_sidecar_plan(inputs)
                recovery_provenance = _adler_sidecar_provenance_evidence(
                    previous_sidecar, current_sidecar_plan
                )

                def journal_recovery_provenance() -> None:
                    nonlocal existing
                    if (
                        isinstance(current_sidecar_plan, dict)
                        and not isinstance(existing.get("adler_sidecar_plan"), dict)
                    ):
                        journaled_intent = dict(existing)
                        journaled_intent["adler_sidecar_plan"] = current_sidecar_plan
                        journaled_intent["updated_at_unix"] = int(time.time())
                        existing = _write_receipt(receipt_path, journaled_intent)
                    if recovery_provenance is not None:
                        _write_adler_sidecar_provenance(
                            adler_provenance_path,
                            parameters_sha256,
                            recovery_provenance,
                        )

                with _replay_identity_effect_guard(record["lifecycle"]):
                    if not _replay_identity_current(record["lifecycle"]):
                        raise WorktreeEnsureAction(
                            "recovered checkout identity changed before sidecar mutation"
                        )
                    record["adler_sidecar"] = _configure_adler_sidecar_pointer_with_live_lease(
                        inputs,
                        inspect_lease,
                        previous_sidecar=recovery_provenance or previous_sidecar,
                        before_mutation=(
                            journal_recovery_provenance
                            if recovery_provenance is not None
                            else None
                        ),
                    )
                sidecar_plan = (
                    current_sidecar_plan
                    if isinstance(current_sidecar_plan, dict)
                    else existing.get("adler_sidecar_plan")
                )
                if isinstance(sidecar_plan, dict):
                    record["adler_sidecar_plan"] = sidecar_plan
                if verified_create is not None:
                    record["verified_post_create"] = verified_create
                written = _write_receipt(receipt_path, record)
                return _public_output(written, receipt_path, replayed=True, recovered=True)

            if observation["classification"] == "CONFLICT":
                friction = recovery_friction or _record_friction(
                    record_friction,
                    result_state="CONFLICT",
                    symptom="interrupted worktree ensure recovered into a conflicting state",
                    notes=[
                        f"target_registered={observation['target_registered']}",
                        f"target_path_exists={observation['target_path_exists']}",
                        f"branch_ref_head={observation['branch_ref_head']}",
                    ],
                )
                record = _durable_record(
                    inputs=inputs,
                    parameters_sha256=parameters_sha256,
                    state="complete",
                    result_state="CONFLICT",
                    post_state=observation,
                    error_class="WORKTREE_CONFLICT",
                    error="interrupted operation did not recover to the requested exact state",
                    friction=friction,
                    created_at_unix=existing.get("created_at_unix"),
                )
                record["lease"] = lease
                written = _write_receipt(receipt_path, record)
                return _public_output(written, receipt_path, replayed=True, recovered=False)
        else:
            lease = _lease_state(inputs, inspect_lease)

        if not lease["valid"]:
            if observation is None:
                observation = _observe(inputs, runner)
            friction = recovery_friction or _record_friction(
                record_friction,
                result_state="REJECTED_BY_LEASE",
                symptom="worktree ensure rejected because required leases are not live and owner-bound",
                notes=_lease_friction_notes(lease),
            )
            record = _durable_record(
                inputs=inputs,
                parameters_sha256=parameters_sha256,
                state="complete",
                result_state="REJECTED_BY_LEASE",
                post_state=observation,
                error_class="LEASE_REJECTED",
                error="; ".join(lease["reasons"]),
                friction=friction,
                created_at_unix=existing.get("created_at_unix") if existing else None,
            )
            record["lease"] = lease
            written = _write_receipt(receipt_path, record)
            return _public_output(written, receipt_path, replayed=recovering_intent, recovered=False)

        if observation is None:
            observation = _observe(inputs, runner)
        if native_handoff and observation["classification"] != "ALREADY_CORRECT":
            raise WorktreeEnsureAction("same-checkout handoff cannot create or replace a checkout")
        if observation["classification"] == "ALREADY_CORRECT":
            sidecar_plan = _adler_sidecar_plan(inputs)
            intent_created_at: int | None = None
            if sidecar_plan is not None or handoff is not None:
                intent = _durable_record(
                    inputs=inputs,
                    parameters_sha256=parameters_sha256,
                    state="intent",
                    result_state=None,
                    post_state=observation,
                    error_class=None,
                    error="",
                )
                intent["lease"] = lease
                if sidecar_plan is not None:
                    intent["adler_sidecar_plan"] = sidecar_plan
                journaled = _write_receipt(receipt_path, intent)
                intent_created_at = int(journaled["created_at_unix"])
            record = _durable_record(
                inputs=inputs,
                parameters_sha256=parameters_sha256,
                state="complete",
                result_state="ALREADY_CORRECT",
                post_state=observation,
                error_class=None,
                error="",
                created_at_unix=intent_created_at,
            )
            record["lease"] = lease
            # Prove lifecycle admission before touching a retained checkout's sidecar.
            # Only the transactional missing-handoff denial is a known no-effect case.
            try:
                with _native_handoff_lifecycle_guard(handoff):
                    record["lifecycle"] = _bind_checkout_lifecycle(
                        inputs, observation, lease,
                        expected_physical=handoff["physical_checkout"] if handoff is not None else None,
                    )
            except (
                checkout_identity.CheckoutIdentitySupersessionRequired,
                checkout_identity.CheckoutIdentityHandoffDenied,
            ) as exc:
                if handoff is not None and "advance_from_head" in handoff:
                    raise WorktreeEnsureAction(
                        "identity handoff denied after possible published-head advancement"
                    ) from exc
                denied = _durable_record(
                    inputs=inputs,
                    parameters_sha256=parameters_sha256,
                    state="complete",
                    result_state="CONFLICT",
                    post_state=observation,
                    error_class=(
                        "CHECKOUT_HANDOFF_PREIMAGE_DENIED"
                        if isinstance(exc, checkout_identity.CheckoutIdentityHandoffDenied)
                        else "CHECKOUT_IDENTITY_SUPERSESSION_REQUIRED"
                    ),
                    error=_bounded_text(exc),
                    created_at_unix=intent_created_at,
                )
                denied["lease"] = lease
                written = _write_receipt(receipt_path, denied)
                return _public_output(written, receipt_path, replayed=False, recovered=False)
            with _replay_identity_effect_guard(record["lifecycle"]):
                if not _replay_identity_current(record["lifecycle"]):
                    raise WorktreeEnsureAction("checkout identity changed before sidecar mutation")
                previous_sidecar = (
                    _handoff_adler_predecessor_evidence(handoff, inputs)
                    if handoff is not None else None
                )
                provenance = _adler_sidecar_provenance_evidence(previous_sidecar, sidecar_plan)

                def journal_handoff_provenance() -> None:
                    if provenance is not None:
                        _write_adler_sidecar_provenance(adler_provenance_path, parameters_sha256, provenance)

                record["adler_sidecar"] = _configure_adler_sidecar_pointer_with_live_lease(
                    inputs, inspect_lease, previous_sidecar=provenance or sidecar_plan,
                    before_mutation=journal_handoff_provenance if provenance is not None else None,
                )
            if sidecar_plan is not None:
                record["adler_sidecar_plan"] = sidecar_plan
            written = _write_receipt(receipt_path, record)
            return _public_output(
                written, receipt_path, replayed=recover_existing_only, recovered=recover_existing_only,
            )

        if observation["classification"] == "CONFLICT":
            friction = _record_friction(
                record_friction,
                result_state="CONFLICT",
                symptom="worktree target, branch or registered state conflicts with requested state",
                notes=[
                    f"target_registered={observation['target_registered']}",
                    f"target_path_exists={observation['target_path_exists']}",
                    f"branch_ref_head={observation['branch_ref_head']}",
                ],
            )
            record = _durable_record(
                inputs=inputs,
                parameters_sha256=parameters_sha256,
                state="complete",
                result_state="CONFLICT",
                post_state=observation,
                error_class="WORKTREE_CONFLICT",
                error="target path or branch is already bound to a different state",
                friction=friction,
            )
            record["lease"] = lease
            written = _write_receipt(receipt_path, record)
            return _public_output(written, receipt_path, replayed=False, recovered=False)

        admission: dict[str, Any] | None = None
        try:
            assessor = assess_admission or work_admission.require_repository_admission
            admission_parameters: dict[str, Any] = {
                "mode": "normal",
                "repo": inputs["repo"],
                "owner_id": inputs["lease_owner_id"],
                "operation": "worktree_create",
                "requested_scope": {
                    "paths": [inputs["target_path"]],
                    "branch": inputs["branch"],
                },
                "target_path": inputs["target_path"],
                "branch": inputs["branch"],
                "source_kind": inputs["source_kind"],
                "source_id": inputs["source_id"],
            }
            if inputs.get("system_convergence") is not None:
                admission_parameters["system_convergence"] = inputs[
                    "system_convergence"
                ]
            admission = assessor(**admission_parameters)
            if (
                admission.get("decision") == "isolate_and_execute"
                and not work_admission.has_verified_isolation_evidence(admission)
            ):
                raise WorktreeEnsurePreflight(
                    "isolated worktree admission lacks valid nonconflict evidence"
                )
            expected_plan_sha256 = inputs.get("system_convergence_plan_sha256")
            if expected_plan_sha256 is not None:
                admission_plan = admission.get("system_convergence_plan")
                actual_plan_sha256 = (
                    admission_plan.get("plan_sha256")
                    if isinstance(admission_plan, dict)
                    else None
                )
                if actual_plan_sha256 != expected_plan_sha256:
                    raise WorktreeEnsurePreflight(
                        "system convergence plan binding mismatch between lane and worktree admission"
                    )
        except work_admission.WorkAdmissionBlocked as exc:
            admission = exc.assessment
            friction = recovery_friction or _record_friction(
                record_friction,
                result_state="NOT_ACCEPTED",
                symptom="worktree creation rejected by convergence-first admission",
                notes=list(admission.get("blocker_codes", [])),
            )
            record = _durable_record(
                inputs=inputs,
                parameters_sha256=parameters_sha256,
                state="complete",
                result_state="NOT_ACCEPTED",
                post_state=observation,
                error_class="WORK_ADMISSION_BLOCKED",
                error=str(exc),
                friction=friction,
                created_at_unix=existing.get("created_at_unix") if existing else None,
            )
            record["lease"] = lease
            record["work_admission"] = admission
            written = _write_receipt(receipt_path, record)
            return _public_output(
                written, receipt_path, replayed=recovering_intent, recovered=False
            )

        if not recovering_intent:
            intent = _durable_record(
                inputs=inputs,
                parameters_sha256=parameters_sha256,
                state="intent",
                result_state=None,
                post_state=observation,
                error_class=None,
                error="",
            )
            intent["lease"] = lease
            intent["work_admission"] = admission
            existing = _write_receipt(receipt_path, intent)

        pre_mutation_lease = _lease_state(inputs, inspect_lease)
        if not pre_mutation_lease["valid"]:
            friction = recovery_friction or _record_friction(
                record_friction,
                result_state="REJECTED_BY_LEASE",
                symptom="worktree ensure lease changed before mutation",
                notes=_lease_friction_notes(pre_mutation_lease),
            )
            record = _durable_record(
                inputs=inputs,
                parameters_sha256=parameters_sha256,
                state="complete",
                result_state="REJECTED_BY_LEASE",
                post_state=observation,
                error_class="LEASE_REJECTED_BEFORE_MUTATION",
                error="; ".join(pre_mutation_lease["reasons"]),
                friction=friction,
                created_at_unix=existing.get("created_at_unix") if existing else None,
            )
            record["lease"] = lease
            record["pre_mutation_lease"] = pre_mutation_lease
            written = _write_receipt(receipt_path, record)
            return _public_output(written, receipt_path, replayed=recovering_intent, recovered=False)

        lease = pre_mutation_lease
        if recover_existing_only:
            raise WorktreeEnsureAction("existing-only recovery cannot create a worktree")
        try:
            lifecycle_reservation = _reserve_input_lifecycle(inputs)
        except (PermissionError, RuntimeError, ValueError) as exc:
            checkout_capacity = _checkout_capacity_saturation_evidence(
                inputs["repo"], exc
            )
            record = _durable_record(
                inputs=inputs,
                parameters_sha256=parameters_sha256,
                state="complete",
                result_state="NOT_ACCEPTED",
                post_state=observation,
                error_class=(
                    "CHECKOUT_CAPACITY_SATURATED"
                    if checkout_capacity is not None
                    else "CHECKOUT_LIFECYCLE_REJECTED"
                ),
                error=str(exc),
                friction=recovery_friction,
                created_at_unix=existing.get("created_at_unix") if existing else None,
            )
            if checkout_capacity is not None:
                record["checkout_capacity"] = checkout_capacity
            record["lease"] = lease
            written = _write_receipt(receipt_path, record)
            return _public_output(
                written,
                receipt_path,
                replayed=recovering_intent,
                recovered=False,
            )
        import grabowski_checkouts as checkout_store

        with checkout_store._operation_lock():
            mutation = _command(
                runner,
                Path(inputs["repo"]),
                ["worktree", "add", "-b", inputs["branch"], inputs["target_path"], inputs["base_head"]],
            )
        _after_worktree_mutation()

        post_state = _observe_after_possible_effect(
            inputs, runner, phase="post-mutation"
        )
        if post_state.get("matches_requested_state"):
            # Preserve the verified effect before lifecycle finalization can fail.
            # Reuse the original reservation; do not admit a second writer.
            verified_create = None
            if _returncode(mutation) == 0:
                if not isinstance(existing, dict) or existing.get("state") != "intent":
                    raise WorktreeEnsureAction("post-create recovery requires the original intent")
                verified_create = {
                    "reserved_lifecycle": lifecycle_reservation,
                    "physical_checkout": physical_checkout.capture_physical_checkout_identity(
                        inputs["target_path"], include_stable_witness=True,
                    ),
                }
                existing = _write_receipt(
                    receipt_path, {**existing, "verified_post_create": verified_create,
                                   "updated_at_unix": int(time.time())},
                )
            event_id = str((recovery_friction or {}).get("event_id") or "")
            closeout = _resolve_friction(resolve_friction, event_id, receipt_path, parameters_sha256)
            record = _durable_record(
                inputs=inputs,
                parameters_sha256=parameters_sha256,
                state="complete",
                result_state="CREATED",
                post_state=post_state,
                error_class=None,
                error="",
                friction=recovery_friction,
                friction_closeout=closeout,
                created_at_unix=existing.get("created_at_unix") if existing else None,
            )
            record["lease"] = lease
            record["work_admission"] = admission
            sidecar_plan = _adler_sidecar_plan(inputs)
            if sidecar_plan is not None:
                if not isinstance(existing, dict) or existing.get("state") != "intent":
                    raise WorktreeEnsureAction("Adler sidecar provenance requires an intent receipt")
                journaled_intent = dict(existing)
                journaled_intent["adler_sidecar_plan"] = sidecar_plan
                journaled_intent["updated_at_unix"] = int(time.time())
                existing = _write_receipt(receipt_path, journaled_intent)
            record["adler_sidecar"] = _configure_adler_sidecar_pointer_with_live_lease(
                inputs, inspect_lease, previous_sidecar=sidecar_plan
            )
            if sidecar_plan is not None:
                record["adler_sidecar_plan"] = sidecar_plan
            record["lifecycle"] = _bind_checkout_lifecycle(
                inputs, post_state, lease,
                newly_created=_returncode(mutation) == 0,
                reserved_lifecycle=lifecycle_reservation,
                expected_physical=(
                    verified_create["physical_checkout"] if verified_create else None
                ),
            )
            record["mutation"] = {
                "returncode": _returncode(mutation),
                "stdout": _bounded_text(_stdout(mutation)),
                "stderr": _bounded_text(mutation.get("stderr", "")),
            }
            written = _write_receipt(receipt_path, record)
            return _public_output(written, receipt_path, replayed=recovering_intent, recovered=recovering_intent)

        import grabowski_checkouts as checkouts

        lifecycle_released = False
        lifecycle_preserved = post_state["classification"] != "ABSENT"
        identity_reservation = lifecycle_reservation.get("identity_reservation")
        identity_transition: dict[str, Any] | None = None
        if not isinstance(identity_reservation, dict):
            raise WorktreeEnsureAction("checkout identity reservation disappeared after Git mutation")
        error = _command_error(mutation)
        if lifecycle_preserved:
            identity_transition = checkout_identity.mark_blocking(
                identity_reservation,
                reason=(
                    "Git worktree mutation produced a conflicting or ambiguous exact path: "
                    + error
                ),
            )
        else:
            lifecycle_released = checkouts._release_checkout_lifecycle_exact(
                lifecycle_reservation
            )
            if lifecycle_released:
                identity_transition = checkout_identity.abort(
                    identity_reservation,
                    reason="Git worktree mutation produced no registered target: " + error,
                )
            else:
                identity_transition = checkout_identity.mark_blocking(
                    identity_reservation,
                    reason=(
                        "Git worktree mutation produced no target, but the lifecycle "
                        "reservation could not be released exactly: " + error
                    ),
                )
                error = f"{error}; lifecycle reservation could not be released exactly"
        result_state = "CONFLICT" if post_state["classification"] == "CONFLICT" else "NOT_ACCEPTED"
        error_class = "POST_MUTATION_CONFLICT" if result_state == "CONFLICT" else "GIT_WORKTREE_ADD_REJECTED"
        friction = recovery_friction or _record_friction(
            record_friction,
            result_state=result_state,
            symptom="git worktree add did not produce the requested verified post-state",
            notes=[f"returncode={_returncode(mutation)}", error],
        )
        record = _durable_record(
            inputs=inputs,
            parameters_sha256=parameters_sha256,
            state="complete",
            result_state=result_state,
            post_state=post_state,
            error_class=error_class,
            error=error,
            friction=friction,
            created_at_unix=existing.get("created_at_unix") if existing else None,
        )
        record["lease"] = lease
        record["lifecycle_reservation"] = {
            "preserved": lifecycle_preserved,
            "released": lifecycle_released,
            "binding": lifecycle_reservation if lifecycle_preserved else None,
            "identity_transition": identity_transition,
        }
        record["mutation"] = {
            "returncode": _returncode(mutation),
            "stdout": _bounded_text(_stdout(mutation)),
            "stderr": _bounded_text(mutation.get("stderr", "")),
        }
        written = _write_receipt(receipt_path, record)
        return _public_output(written, receipt_path, replayed=recovering_intent, recovered=False)
