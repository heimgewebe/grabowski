from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
from typing import Any, Iterator, Literal

try:
    from typing_extensions import TypedDict
except ModuleNotFoundError:
    from typing import TypedDict

try:
    from pydantic import StrictInt
except ModuleNotFoundError:
    StrictInt = int

import grabowski_bureau_launcher_contract as managed_launcher_contract
import grabowski_bureau_leases as bureau_runtime
import grabowski_mcp as base
import grabowski_resources as resources

try:
    import grabowski_operator_core as operator
except ModuleNotFoundError:
    import grabowski_operator as operator

mcp = operator.mcp
READ_ONLY = operator.READ_ONLY
MUTATING = operator.MUTATING

SCHEMA_VERSION = 1
ARTIFACT_ROOT = Path(
    os.environ.get(
        "GRABOWSKI_BUREAU_INTAKE_ROOT",
        str(operator.STATE_DIR / "bureau-intake"),
    )
).expanduser()
BUREAU_ROOT = bureau_runtime.BUREAU_CONTROL_ROOT

def _configured_bureau_state_roots() -> tuple[Path, Path]:
    legacy_root = Path(
        os.environ.get("BUREAU_STATE_DIR", "~/.local/state/bureau")
    ).expanduser()
    state_root = Path(
        os.environ.get(
            "GRABOWSKI_BUREAU_COORDINATION_ROOT",
            str(legacy_root),
        )
    ).expanduser()
    return legacy_root, state_root


BUREAU_LEGACY_STATE_ROOT, BUREAU_STATE_ROOT = _configured_bureau_state_roots()


def _absolute_bureau_state_root(path: Path) -> Path:
    return Path(os.path.abspath(os.fspath(Path(path).expanduser())))


def _assert_bureau_state_root_has_no_symlink_components(path: Path) -> None:
    normalized = _absolute_bureau_state_root(path)
    current = Path(normalized.anchor)
    for component_index, component in enumerate(normalized.parts[1:], start=1):
        current = current / component
        try:
            metadata = os.lstat(current)
        except FileNotFoundError:
            break
        except OSError as exc:
            raise bureau_runtime.BureauLeaseContractError(
                "bureau-state-root-path-unavailable",
                details={
                    "component_index": component_index,
                    "error_type": type(exc).__name__,
                },
            ) from None
        if stat.S_ISLNK(metadata.st_mode):
            raise bureau_runtime.BureauLeaseContractError(
                "bureau-state-root-symlink-component",
                details={"component_index": component_index},
            )


MAX_INPUT_BYTES = 1024 * 1024
MAX_OUTPUT_BYTES = 4 * 1024 * 1024
COMMAND_TIMEOUT_SECONDS = 30
AUDIT_FAILURE_REASON_MAX_CHARS = 512
CANDIDATE_REPO_IDENTITY_TIMEOUT_SECONDS = 5
CANDIDATE_REPO_IDENTITY_MAX_OUTPUT_BYTES = 8192
PROPOSAL_ID_RE = re.compile(r"^[0-9a-f]{64}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SOURCE_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
BUREAU_REPO_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
BUREAU_AUDIT_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$")
HEIMGEWEBE_GITHUB_ORIGIN_PREFIXES = (
    "git@github.com:heimgewebe/",
    "https://github.com/heimgewebe/",
    "ssh://git@github.com/heimgewebe/",
)
HEIMGEWEBE_GITHUB_SCP_ORIGIN_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}@github\.com:heimgewebe/"
)
GIT_REPOSITORY_OVERRIDE_ENV = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_PREFIX",
)
MAX_RUNTIME_BINDING_BYTES = 4 * 1024 * 1024
BUREAU_FAILURE_IDENTITY_SCHEMA_VERSION = 1
BUREAU_ADAPTER_SURFACE = "grabowski_bureau_intake"
BUREAU_ADAPTER_COMMANDS = frozenset(
    {
        "acceptance-authenticate",
        "operator-candidate-assess",
        "operator-candidate-record",
        "operator-task-propose",
        "operator-task-publish",
        "operator-task-review",
    }
)
BUREAU_FAILURE_STATUSES = frozenset(
    {
        "failed",
        "stale-runtime-blocked",
        "publication-unclear",
    }
)


def _resolve_registry_root(registry_root: str) -> str:
    return str(
        Path(registry_root).expanduser().resolve()
        if registry_root
        else _managed_runtime_binding().registry_root
    )


def _prepare_registry_root(
    registry_root: str,
    *,
    refresh: bool,
    mutation: bool,
    require_current: bool = True,
) -> str:
    resolved = Path(_resolve_registry_root(registry_root))
    shared_root = bureau_runtime.BUREAU_REPOSITORY_ROOT.resolve()
    control_root = bureau_runtime.BUREAU_CONTROL_ROOT.resolve()
    if resolved == shared_root:
        raise bureau_runtime.BureauLeaseContractError(
            "shared-workbench-registry-root-forbidden",
            details={"required_root": str(control_root)},
        )
    if mutation:
        operator._require_operator_mutation(
            "bureau_mutation", path=str(resolved)
        )
    if resolved == control_root:
        if refresh:
            bureau_runtime.refresh_bureau_control_checkout()
        else:
            bureau_runtime.inspect_bureau_control_checkout(
                require_current=require_current
            )
    return str(resolved)


class BureauCandidateIdSelector(TypedDict):
    __pydantic_config__ = {"extra": "forbid", "strict": True}

    kind: Literal["candidate_id"]
    candidate_id: str


class BureauEventIdSelector(TypedDict):
    __pydantic_config__ = {"extra": "forbid", "strict": True}

    kind: Literal["event_id"]
    event_id: int


class BureauIdempotencyKeySelector(TypedDict):
    __pydantic_config__ = {"extra": "forbid", "strict": True}

    kind: Literal["idempotency_key"]
    idempotency_key: str


class BureauCandidateRecordRequest(TypedDict, total=False):
    """Strict top-level adapter shape; Bureau owns value/domain validation."""

    __pydantic_config__ = {"extra": "forbid", "strict": True}

    schema_version: Any
    operation: Any
    idempotency_key: Any
    title: Any
    source_kind: Any
    desired_outcome: Any
    repo: Any
    source_locator: Any
    source_sha256: Any
    observed_at: Any
    task_id: Any
    candidate_id: Any
    supersedes_event_id: Any
    note: Any
    catalog_validation: Any


class BureauCandidateCloseOperation(TypedDict):
    __pydantic_config__ = {"extra": "forbid", "strict": True}

    operation: Any


class BureauCandidateCloseRequest(BureauCandidateCloseOperation, total=False):
    """Close envelope with strict field names and Bureau-owned value semantics."""

    __pydantic_config__ = {"extra": "forbid", "strict": True}

    schema_version: Any
    idempotency_key: Any
    candidate_id: Any
    expected_event_id: Any
    outcome: Any
    evidence: Any
    note: Any


@dataclass(frozen=True)
class RegularFileSnapshot:
    path: Path
    device: int
    inode: int
    mode: int
    size: int
    mtime_ns: int
    ctime_ns: int
    sha256: str
    raw: bytes

    @property
    def identity(self) -> tuple[int, int, int, int, int, int, str]:
        return (
            self.device,
            self.inode,
            self.mode,
            self.size,
            self.mtime_ns,
            self.ctime_ns,
            self.sha256,
        )


@dataclass(frozen=True)
class ManagedBureauRuntime:
    launcher: RegularFileSnapshot
    manifest: RegularFileSnapshot
    inventory: RegularFileSnapshot
    registry_root: Path
    source_commit: str
    registry_tree_sha256: str


def _managed_launcher_path() -> Path:
    return bureau_runtime.BUREAU_RUNTIME_ROOT.parent.parent / "bin/bureau"


def _deployment_manifest_path() -> Path:
    return bureau_runtime.BUREAU_RUNTIME_ROOT / "deployment-manifest.json"


def _snapshot_from_fd(
    descriptor: int,
    path: Path,
    *,
    label: str,
    max_bytes: int = MAX_RUNTIME_BINDING_BYTES,
) -> RegularFileSnapshot:
    try:
        before = os.fstat(descriptor)
    except OSError as exc:
        raise bureau_runtime.BureauLeaseContractError(
            f"{label}-fstat-failed",
            details={"error_type": type(exc).__name__},
        ) from None
    if not stat.S_ISREG(before.st_mode):
        raise bureau_runtime.BureauLeaseContractError(f"{label}-not-regular")
    if before.st_size > max_bytes:
        raise bureau_runtime.BureauLeaseContractError(f"{label}-too-large")
    chunks: list[bytes] = []
    remaining = max_bytes + 1
    try:
        os.lseek(descriptor, 0, os.SEEK_SET)
        while remaining:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        after = os.fstat(descriptor)
        path_metadata = path.lstat()
    except OSError as exc:
        raise bureau_runtime.BureauLeaseContractError(
            f"{label}-read-failed",
            details={"error_type": type(exc).__name__},
        ) from None
    raw = b"".join(chunks)
    if len(raw) > max_bytes:
        raise bureau_runtime.BureauLeaseContractError(f"{label}-too-large")
    before_identity = (
        before.st_dev,
        before.st_ino,
        before.st_mode,
        before.st_size,
        before.st_mtime_ns,
        before.st_ctime_ns,
    )
    after_identity = (
        after.st_dev,
        after.st_ino,
        after.st_mode,
        after.st_size,
        after.st_mtime_ns,
        after.st_ctime_ns,
    )
    path_identity = (
        path_metadata.st_dev,
        path_metadata.st_ino,
        path_metadata.st_mode,
        path_metadata.st_size,
        path_metadata.st_mtime_ns,
        path_metadata.st_ctime_ns,
    )
    if (
        before_identity != after_identity
        or after_identity != path_identity
        or len(raw) != after.st_size
        or not stat.S_ISREG(path_metadata.st_mode)
    ):
        raise bureau_runtime.BureauLeaseContractError(f"{label}-changed-during-read")
    return RegularFileSnapshot(
        path=path,
        device=after.st_dev,
        inode=after.st_ino,
        mode=after.st_mode,
        size=after.st_size,
        mtime_ns=after.st_mtime_ns,
        ctime_ns=after.st_ctime_ns,
        sha256=hashlib.sha256(raw).hexdigest(),
        raw=raw,
    )


def _open_regular_file_snapshot(
    path: Path,
    *,
    label: str,
    max_bytes: int = MAX_RUNTIME_BINDING_BYTES,
) -> tuple[int, RegularFileSnapshot]:
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise bureau_runtime.BureauLeaseContractError(
            f"{label}-unavailable",
            details={"error_type": type(exc).__name__},
        ) from None
    try:
        snapshot = _snapshot_from_fd(
            descriptor,
            path,
            label=label,
            max_bytes=max_bytes,
        )
    except Exception:
        os.close(descriptor)
        raise
    return descriptor, snapshot


def _read_regular_file_snapshot(
    path: Path,
    *,
    label: str,
    max_bytes: int = MAX_RUNTIME_BINDING_BYTES,
) -> RegularFileSnapshot:
    descriptor, snapshot = _open_regular_file_snapshot(
        path,
        label=label,
        max_bytes=max_bytes,
    )
    os.close(descriptor)
    return snapshot


_MANAGED_LAUNCHER_ERROR_CODES = {
    "marker-missing": "managed-launcher-marker-missing",
    "syntax-invalid": "managed-launcher-syntax-invalid",
    "assignment-count-invalid": "managed-launcher-binding-invalid",
    "manifest-path-expression-invalid": "managed-launcher-manifest-path-binding-invalid",
    "manifest-path-mismatch": "managed-launcher-manifest-path-mismatch",
    "manifest-digest-binding-ambiguous": "managed-launcher-binding-invalid",
    "manifest-digest-expression-invalid": "managed-launcher-manifest-digest-binding-invalid",
    "manifest-payload-digest-field-invalid": "managed-launcher-manifest-payload-digest-field-invalid",
    "manifest-binding-mismatch": "managed-launcher-manifest-digest-mismatch",
    "manifest-payload-canonicalization-failed": "deployment-manifest-invalid",
    "manifest-payload-manifest-not-canonical": "managed-launcher-manifest-payload-not-canonical",
    "manifest-payload-digest-invalid": "managed-launcher-manifest-payload-digest-invalid",
    "manifest-payload-digest-mismatch": "managed-launcher-manifest-payload-digest-mismatch",
    "manifest-binding-kind-unsupported": "managed-launcher-manifest-binding-kind-unsupported",
}


def _raise_managed_launcher_contract_error(
    error: managed_launcher_contract.ManagedLauncherContractError,
) -> None:
    code = _MANAGED_LAUNCHER_ERROR_CODES.get(
        error.reason, "managed-launcher-binding-invalid"
    )
    if error.reason == "manifest-digest-binding-ambiguous":
        details = {"reason": error.reason, **error.details}
    elif error.reason in {
        "assignment-count-invalid",
        "syntax-invalid",
        "manifest-payload-canonicalization-failed",
    }:
        details = error.details
    elif error.reason not in _MANAGED_LAUNCHER_ERROR_CODES:
        details = {"reason": "shared-contract-error"}
    else:
        details = {}
    raise bureau_runtime.BureauLeaseContractError(code, details=details) from None


def _parse_managed_launcher_binding(
    launcher: RegularFileSnapshot,
    *,
    expected_manifest_path: Path,
) -> managed_launcher_contract.ManagedLauncherBinding:
    try:
        return managed_launcher_contract.parse_managed_launcher_binding(
            launcher.raw,
            launcher.path,
            expected_manifest_path=expected_manifest_path,
        )
    except managed_launcher_contract.ManagedLauncherContractError as exc:
        _raise_managed_launcher_contract_error(exc)
    raise AssertionError("managed launcher contract error translator returned")


def _verify_managed_launcher_manifest(
    binding: managed_launcher_contract.ManagedLauncherBinding,
    manifest_raw: bytes,
    manifest: dict[str, Any],
) -> None:
    try:
        managed_launcher_contract.verify_managed_launcher_manifest(
            binding,
            manifest_raw,
            manifest,
        )
    except managed_launcher_contract.ManagedLauncherContractError as exc:
        _raise_managed_launcher_contract_error(exc)


def _canonical_json(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "utf-8"
    )


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _runtime_contract_identity(
    binding: ManagedBureauRuntime | None,
) -> dict[str, Any]:
    if binding is None:
        return {"status": "unknown"}
    source_commit = getattr(binding, "source_commit", None)
    registry_tree_sha256 = getattr(binding, "registry_tree_sha256", None)
    launcher_sha256 = getattr(getattr(binding, "launcher", None), "sha256", None)
    manifest_sha256 = getattr(getattr(binding, "manifest", None), "sha256", None)
    inventory_sha256 = getattr(getattr(binding, "inventory", None), "sha256", None)
    if (
        not isinstance(source_commit, str)
        or SOURCE_COMMIT_RE.fullmatch(source_commit) is None
        or not isinstance(registry_tree_sha256, str)
        or SHA256_RE.fullmatch(registry_tree_sha256) is None
        or not isinstance(launcher_sha256, str)
        or SHA256_RE.fullmatch(launcher_sha256) is None
        or not isinstance(manifest_sha256, str)
        or SHA256_RE.fullmatch(manifest_sha256) is None
        or not isinstance(inventory_sha256, str)
        or SHA256_RE.fullmatch(inventory_sha256) is None
    ):
        return {"status": "unknown"}
    material = {
        "status": "observed",
        "source_commit": source_commit,
        "registry_tree_sha256": registry_tree_sha256,
        "launcher_sha256": launcher_sha256,
        "manifest_sha256": manifest_sha256,
        "inventory_sha256": inventory_sha256,
    }
    return {
        **material,
        "identity_sha256": _sha256(_canonical_json(material)),
    }


def _adapter_command_contract(arguments: list[str]) -> tuple[str, str]:
    command = next(
        (
            argument
            for argument in arguments
            if isinstance(argument, str) and argument in BUREAU_ADAPTER_COMMANDS
        ),
        "unknown",
    )
    mode = "call"
    if command == "operator-task-publish":
        if "--preview" in arguments:
            mode = "preview"
        elif "--apply" in arguments:
            mode = "apply"
    return command, mode


def _adapter_schema_identity(
    *,
    command: str,
    mode: str,
    direction: str,
) -> dict[str, str]:
    schema_id = (
        f"{BUREAU_ADAPTER_SURFACE}.{command}.{mode}.{direction}.v{SCHEMA_VERSION}"
    )
    material = {
        "schema_version": SCHEMA_VERSION,
        "surface": BUREAU_ADAPTER_SURFACE,
        "command": command,
        "mode": mode,
        "direction": direction,
    }
    return {
        "id": schema_id,
        "sha256": _sha256(_canonical_json(material)),
    }


def _result_payload_schema_identity(payload: dict[str, Any]) -> dict[str, Any]:
    raw_kind = payload.get("kind")
    kind = (
        raw_kind
        if isinstance(raw_kind, str)
        and BUREAU_AUDIT_LABEL_RE.fullmatch(raw_kind) is not None
        else "unknown"
    )
    raw_version = payload.get("schema_version")
    schema_version = (
        raw_version
        if isinstance(raw_version, int)
        and not isinstance(raw_version, bool)
        and 0 < raw_version <= 2_147_483_647
        else None
    )
    material = {
        "kind": kind,
        "schema_version": schema_version,
    }
    return {
        **material,
        "sha256": _sha256(_canonical_json(material)),
    }


def _bureau_contract_identity(
    arguments: list[str],
    binding: ManagedBureauRuntime | None = None,
) -> dict[str, Any]:
    command, mode = _adapter_command_contract(arguments)
    runtime = _runtime_contract_identity(binding)
    completeness = (
        "complete"
        if command != "unknown" and runtime.get("status") == "observed"
        else "partial"
    )
    material = {
        "schema_version": BUREAU_FAILURE_IDENTITY_SCHEMA_VERSION,
        "kind": "grabowski_bureau_contract_identity",
        "completeness": completeness,
        "adapter": {
            "surface": BUREAU_ADAPTER_SURFACE,
            "schema_version": SCHEMA_VERSION,
            "command": command,
            "mode": mode,
        },
        "runtime": runtime,
        "request_schema": _adapter_schema_identity(
            command=command, mode=mode, direction="request"
        ),
        "result_schema": _adapter_schema_identity(
            command=command, mode=mode, direction="result"
        ),
    }
    return {
        **material,
        "identity_sha256": _sha256(_canonical_json(material)),
    }


def _is_bureau_failure_payload(payload: dict[str, Any]) -> bool:
    status = payload.get("status")
    kind = payload.get("kind")
    return (
        status in BUREAU_FAILURE_STATUSES
        or kind == "grabowski_bureau_intake_adapter_failure"
        or (isinstance(kind, str) and kind.endswith("_failure"))
    )


def _attach_bureau_contract_identity(
    payload: dict[str, Any],
    identity: dict[str, Any],
) -> dict[str, Any]:
    if not _is_bureau_failure_payload(payload):
        return payload
    return {**payload, "bureau_contract_identity": identity}


def _git_identity_lines(repository: Path, *arguments: str) -> list[str] | None:
    environment = dict(os.environ)
    for name in GIT_REPOSITORY_OVERRIDE_ENV:
        environment.pop(name, None)
    try:
        process = subprocess.Popen(
            ["git", "-C", str(repository), *arguments],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=environment,
            start_new_session=True,
        )
        (
            stdout,
            _stderr,
            timed_out,
            stdout_truncated,
            stderr_truncated,
        ) = base._read_limited_process_pipes(
            process,
            timeout_seconds=CANDIDATE_REPO_IDENTITY_TIMEOUT_SECONDS,
            max_output_bytes=CANDIDATE_REPO_IDENTITY_MAX_OUTPUT_BYTES,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if (
        process.returncode != 0
        or timed_out
        or stdout_truncated
        or stderr_truncated
    ):
        return None
    try:
        text = stdout.decode("utf-8")
    except UnicodeDecodeError:
        return None
    lines = text.splitlines()
    if any(not line or "\x00" in line for line in lines):
        return None
    return lines


def _bureau_repo_resource_from_origin(origin: str) -> str | None:
    if (
        not isinstance(origin, str)
        or not origin
        or origin.strip() != origin
        or "\x00" in origin
        or "\n" in origin
        or "\r" in origin
    ):
        return None
    repository: str | None = None
    for prefix in HEIMGEWEBE_GITHUB_ORIGIN_PREFIXES:
        if origin.startswith(prefix):
            repository = origin[len(prefix) :]
            break
    if repository is None:
        match = HEIMGEWEBE_GITHUB_SCP_ORIGIN_RE.match(origin)
        if match is None:
            return None
        repository = origin[match.end() :]
    if repository.endswith("/"):
        repository = repository[:-1]
    if repository.endswith(".git"):
        repository = repository[:-4]
    canonical_repository = repository.lower()
    if (
        not repository.isascii()
        or "/" in repository
        or BUREAU_REPO_SLUG_RE.fullmatch(canonical_repository) is None
    ):
        return None
    return f"repo.{canonical_repository}"


def _canonical_bureau_repo_resource(value: Any) -> str | None:
    if not isinstance(value, str) or not value or "\x00" in value:
        return None
    owner_prefix = "heimgewebe/"
    if value.startswith(owner_prefix):
        repository_slug = value[len(owner_prefix) :]
        canonical_repository_slug = repository_slug.lower()
        if (
            repository_slug.isascii()
            and "/" not in repository_slug
            and BUREAU_REPO_SLUG_RE.fullmatch(canonical_repository_slug) is not None
        ):
            return f"repo.{canonical_repository_slug}"
        return None
    repository = Path(value)
    if not repository.is_absolute() or str(repository) != value:
        return None
    try:
        metadata = repository.lstat()
        resolved = repository.resolve(strict=True)
    except OSError:
        return None
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or stat.S_ISLNK(metadata.st_mode)
        or resolved != repository
    ):
        return None
    top_level = _git_identity_lines(repository, "rev-parse", "--show-toplevel")
    if top_level != [value]:
        return None
    origins = _git_identity_lines(
        repository, "config", "--local", "--get-all", "remote.origin.url"
    )
    if origins is None or len(origins) != 1:
        return None
    return _bureau_repo_resource_from_origin(origins[0])


def _candidate_request_operation(request: dict[str, Any]) -> str:
    operation = request.get("operation")
    return "close" if operation == "close" else "record"


class CandidateRepositorySelectorError(ValueError):
    """Raised only when Grabowski convenience repo syntax cannot be resolved."""


def _candidate_repo_selector_uses_convenience_syntax(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    return value.startswith("heimgewebe/") or Path(value).is_absolute() or "/" in value


def _normalize_candidate_request(request: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(request)
    if _candidate_request_operation(normalized) == "close":
        # Close requests are identity/evidence bound and intentionally carry no
        # repository selector. Preserve their bytes semantically so Bureau owns
        # the complete close-contract validation.
        return normalized
    repo_selector = normalized.get("repo")
    resource = _canonical_bureau_repo_resource(repo_selector)
    if resource is not None:
        normalized["repo"] = resource
    elif (
        isinstance(repo_selector, str)
        and not repo_selector.startswith("repo.")
        and _candidate_repo_selector_uses_convenience_syntax(repo_selector)
    ):
        # Absolute paths and owner/repository slugs are Grabowski conveniences,
        # not Bureau domain identifiers. If Grabowski cannot resolve one to the
        # exact canonical repo.* resource, fail before persisting request bytes
        # or entering Bureau's mutating candidate-record path. Canonical repo.*
        # values remain Bureau-owned so resource existence is never duplicated
        # in this adapter.
        raise CandidateRepositorySelectorError(
            "candidate repository convenience selector is not canonicalizable"
        )
    return normalized


def _private_root() -> Path:
    ARTIFACT_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(ARTIFACT_ROOT, 0o700)
    return ARTIFACT_ROOT


def _write_bound_json(path: Path, value: Any) -> str:
    raw = _canonical_json(value)
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError("JSON input exceeds the bounded adapter limit")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    if path.exists():
        if path.is_symlink() or path.read_bytes() != raw:
            raise RuntimeError(f"bound adapter artifact conflicts: {path}")
        return _sha256(raw)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
    except Exception:
        try:
            path.unlink()
        except OSError:
            pass
        raise
    return _sha256(raw)


def _read_json_object(path: Path, *, label: str) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file():
        raise RuntimeError(f"{label} is not a regular file")
    raw = path.read_bytes()
    if len(raw) > MAX_OUTPUT_BYTES:
        raise RuntimeError(f"{label} exceeds the bounded adapter limit")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise RuntimeError(f"{label} must be a JSON object")
    return value


def _managed_runtime_binding() -> ManagedBureauRuntime:
    launcher_path = _managed_launcher_path()
    manifest_path = _deployment_manifest_path()
    launcher = _read_regular_file_snapshot(launcher_path, label="managed-launcher")
    if launcher.mode & 0o111 == 0:
        raise bureau_runtime.BureauLeaseContractError("managed-launcher-not-executable")
    launcher_binding = _parse_managed_launcher_binding(
        launcher,
        expected_manifest_path=manifest_path,
    )
    manifest = _read_regular_file_snapshot(
        manifest_path,
        label="deployment-manifest",
    )
    try:
        manifest_value = json.loads(manifest.raw)
        _verify_managed_launcher_manifest(
            launcher_binding,
            manifest.raw,
            manifest_value,
        )
        if (
            manifest_value["schema_version"] != 1
            or manifest_value["kind"] != "bureau_runtime_deployment"
        ):
            raise ValueError("unsupported deployment manifest")
        if Path(manifest_value["launcher_path"]) != launcher_path:
            raise ValueError("deployment manifest launcher path mismatch")
        source_commit = manifest_value["source_commit"]
        registry_tree_sha256 = manifest_value["canonical_registry_tree_sha256"]
        inventory_sha256 = manifest_value["canonical_registry_inventory_sha256"]
        if not SOURCE_COMMIT_RE.fullmatch(source_commit):
            raise ValueError("invalid source commit")
        if not SHA256_RE.fullmatch(registry_tree_sha256):
            raise ValueError("invalid Registry tree digest")
        if not SHA256_RE.fullmatch(inventory_sha256):
            raise ValueError("invalid Registry inventory digest")
        configured_registry_root = Path(manifest_value["canonical_registry_root"])
        configured_inventory_path = Path(
            manifest_value["canonical_registry_inventory_path"]
        )
        if (
            not configured_registry_root.is_absolute()
            or not configured_inventory_path.is_absolute()
        ):
            raise ValueError("canonical Registry paths must be absolute")
    except (KeyError, OSError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise bureau_runtime.BureauLeaseContractError(
            "deployment-manifest-invalid",
            details={"error_type": type(exc).__name__},
        ) from None
    try:
        registry_root = configured_registry_root.resolve(strict=True)
    except OSError as exc:
        raise bureau_runtime.BureauLeaseContractError(
            "canonical-registry-root-unavailable",
            details={"error_type": type(exc).__name__},
        ) from None
    if registry_root != configured_registry_root:
        raise bureau_runtime.BureauLeaseContractError(
            "canonical-registry-root-symlink-traversal"
        )
    try:
        inventory_path = configured_inventory_path.resolve(strict=True)
    except OSError as exc:
        raise bureau_runtime.BureauLeaseContractError(
            "canonical-registry-inventory-unavailable",
            details={"error_type": type(exc).__name__},
        ) from None
    if inventory_path != configured_inventory_path:
        raise bureau_runtime.BureauLeaseContractError(
            "canonical-registry-inventory-symlink-traversal"
        )
    configured_snapshots_root = (
        bureau_runtime.BUREAU_RUNTIME_ROOT / "registry-snapshots"
    )
    try:
        snapshots_root = configured_snapshots_root.resolve(strict=True)
    except OSError as exc:
        raise bureau_runtime.BureauLeaseContractError(
            "canonical-registry-snapshots-root-unavailable",
            details={"error_type": type(exc).__name__},
        ) from None
    if snapshots_root != configured_snapshots_root or not snapshots_root.is_dir():
        raise bureau_runtime.BureauLeaseContractError(
            "canonical-registry-snapshots-root-invalid"
        )
    if not registry_root.is_dir() or not registry_root.is_relative_to(snapshots_root):
        raise bureau_runtime.BureauLeaseContractError("canonical-registry-root-invalid")
    if inventory_path.parent != registry_root:
        raise bureau_runtime.BureauLeaseContractError(
            "canonical-registry-inventory-path-invalid"
        )
    inventory = _read_regular_file_snapshot(
        inventory_path,
        label="canonical-registry-inventory",
    )
    if inventory.sha256 != inventory_sha256:
        raise bureau_runtime.BureauLeaseContractError(
            "canonical-registry-inventory-digest-mismatch"
        )
    try:
        inventory_value = json.loads(inventory.raw)
        paths = inventory_value["paths"]
        if (
            inventory_value["schema_version"] != 1
            or inventory_value["kind"] != "bureau_registry_snapshot"
            or inventory_value["source_commit"] != source_commit
            or inventory_value["tree_sha256"] != registry_tree_sha256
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
            raise ValueError("invalid canonical Registry inventory")
    except (KeyError, OSError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise bureau_runtime.BureauLeaseContractError(
            "canonical-registry-inventory-invalid",
            details={"error_type": type(exc).__name__},
        ) from None
    return ManagedBureauRuntime(
        launcher=launcher,
        manifest=manifest,
        inventory=inventory,
        registry_root=registry_root,
        source_commit=source_commit,
        registry_tree_sha256=registry_tree_sha256,
    )


def _assert_snapshot_unchanged(
    expected: RegularFileSnapshot,
    *,
    label: str,
) -> None:
    observed = _read_regular_file_snapshot(expected.path, label=f"{label}-readback")
    if observed.identity != expected.identity:
        raise bureau_runtime.BureauLeaseContractError(f"{label}-changed-during-call")


def _assert_managed_runtime_unchanged(binding: ManagedBureauRuntime) -> None:
    _assert_snapshot_unchanged(binding.launcher, label="managed-launcher")
    _assert_snapshot_unchanged(binding.manifest, label="deployment-manifest")
    _assert_snapshot_unchanged(
        binding.inventory,
        label="canonical-registry-inventory",
    )
    try:
        observed_root = binding.registry_root.resolve(strict=True)
    except OSError as exc:
        raise bureau_runtime.BureauLeaseContractError(
            "canonical-registry-root-readback-failed",
            details={"error_type": type(exc).__name__},
        ) from None
    if observed_root != binding.registry_root or not observed_root.is_dir():
        raise bureau_runtime.BureauLeaseContractError(
            "canonical-registry-root-changed-during-call"
        )


@contextmanager
def _bound_launcher_fd(
    binding: ManagedBureauRuntime,
) -> Iterator[tuple[int, str]]:
    descriptor, observed = _open_regular_file_snapshot(
        binding.launcher.path,
        label="managed-launcher-exec",
    )
    try:
        if observed.identity != binding.launcher.identity:
            raise bureau_runtime.BureauLeaseContractError(
                "managed-launcher-changed-before-exec"
            )
        proc_fd_path = f"/proc/self/fd/{descriptor}"
        if not Path("/proc/self/fd").is_dir():
            raise bureau_runtime.BureauLeaseContractError(
                "managed-launcher-fd-exec-unavailable"
            )
        yield descriptor, proc_fd_path
    finally:
        os.close(descriptor)


def _adapter_failure(
    code: str,
    *,
    details: dict[str, Any] | None = None,
    effect_started: bool = False,
    ambiguity: bool = False,
    required_readback: list[str] | None = None,
    retryable: bool | None = None,
    bureau_contract_identity: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload = {
        "schema_version": SCHEMA_VERSION,
        "kind": "grabowski_bureau_intake_adapter_failure",
        "code": code,
        "effect_started": effect_started,
        "retryable": (
            code in {"bureau-runtime-timeout", "bureau-runtime-unavailable"}
            if retryable is None
            else retryable
        ),
        "ambiguity": ambiguity,
        "required_readback": sorted(set(required_readback or [])),
        "details": details or {},
    }
    if bureau_contract_identity is not None:
        payload["bureau_contract_identity"] = bureau_contract_identity
    return payload


def _invoke_bureau(
    arguments: list[str],
    *,
    timeout_seconds: int = COMMAND_TIMEOUT_SECONDS,
    mutation: bool = False,
    required_readback: list[str] | None = None,
    include_runtime_identity: bool = False,
    allow_list: bool = False,
) -> dict[str, Any]:
    readback = sorted(set(required_readback or []))
    contract_identity = _bureau_contract_identity(arguments)
    try:
        runtime = bureau_runtime._contract_runtime()
        managed_runtime = _managed_runtime_binding()
    except (OSError, RuntimeError, bureau_runtime.BureauLeaseContractError) as exc:
        return _adapter_failure(
            "bureau-runtime-unavailable",
            details={"error_type": type(exc).__name__},
            bureau_contract_identity=contract_identity,
        )
    contract_identity = _bureau_contract_identity(arguments, managed_runtime)
    try:
        bureau_runtime._assert_contract_runtime_unchanged(runtime)
        _assert_managed_runtime_unchanged(managed_runtime)
        command, _ = _adapter_command_contract(arguments)
        if (
            command in {
                "operator-task-propose", "operator-task-review", "operator-task-publish",
            }
            and len(arguments) >= 2
            and arguments[0] == "--root"
            and arguments[1] == str(managed_runtime.registry_root)
            and "--state-root" not in arguments
            and "--state-db" not in arguments
        ):
            state_root = _absolute_bureau_state_root(BUREAU_STATE_ROOT)
            _assert_bureau_state_root_has_no_symlink_components(state_root)
            arguments = [*arguments[:2], "--state-root", str(state_root), *arguments[2:]]
    except (OSError, RuntimeError, bureau_runtime.BureauLeaseContractError) as exc:
        return _adapter_failure(
            "bureau-runtime-drift",
            details={"error_type": type(exc).__name__},
            retryable=False,
            bureau_contract_identity=contract_identity,
        )
    try:
        with _bound_launcher_fd(managed_runtime) as (launcher_fd, launcher_argument):
            completed = subprocess.run(
                [
                    str(runtime["python_launcher"]),
                    "-I",
                    launcher_argument,
                    *arguments,
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                cwd=bureau_runtime.BUREAU_RUNTIME_ROOT,
                env=bureau_runtime._safe_environment(),
                pass_fds=(launcher_fd,),
            )
    except subprocess.TimeoutExpired:
        return _adapter_failure(
            "bureau-runtime-timeout",
            effect_started=mutation,
            ambiguity=mutation,
            required_readback=readback,
            retryable=not mutation,
            bureau_contract_identity=contract_identity,
        )
    except bureau_runtime.BureauLeaseContractError as exc:
        return _adapter_failure(
            "bureau-runtime-drift",
            details={"error_type": type(exc).__name__},
            retryable=False,
            bureau_contract_identity=contract_identity,
        )
    except OSError as exc:
        return _adapter_failure(
            "bureau-runtime-unavailable",
            details={"error_type": type(exc).__name__},
            bureau_contract_identity=contract_identity,
        )
    try:
        bureau_runtime._assert_contract_runtime_unchanged(runtime)
        _assert_managed_runtime_unchanged(managed_runtime)
    except (OSError, RuntimeError, bureau_runtime.BureauLeaseContractError) as exc:
        return _adapter_failure(
            "bureau-runtime-drift",
            details={"error_type": type(exc).__name__},
            effect_started=mutation,
            ambiguity=mutation,
            required_readback=readback,
            retryable=False,
            bureau_contract_identity=contract_identity,
        )
    stdout = completed.stdout.encode("utf-8")
    stderr = completed.stderr.encode("utf-8")
    if len(stdout) > MAX_OUTPUT_BYTES or len(stderr) > MAX_OUTPUT_BYTES:
        return _adapter_failure(
            "bureau-output-too-large",
            effect_started=mutation,
            ambiguity=mutation,
            required_readback=readback,
            retryable=False,
            bureau_contract_identity=contract_identity,
        )
    if completed.returncode != 0 and not completed.stdout.strip() and completed.stderr.strip():
        return _adapter_failure(
            "bureau-command-rejected",
            details={
                "returncode": completed.returncode,
                "stdout_sha256": _sha256(stdout),
                "stderr_sha256": _sha256(stderr),
            },
            effect_started=mutation,
            ambiguity=mutation,
            required_readback=readback,
            retryable=False,
            bureau_contract_identity=contract_identity,
        )
    try:
        value = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return _adapter_failure(
            "bureau-output-invalid",
            details={
                "returncode": completed.returncode,
                "stdout_sha256": _sha256(stdout),
                "stderr_sha256": _sha256(stderr),
            },
            effect_started=mutation,
            ambiguity=mutation,
            required_readback=readback,
            retryable=False,
            bureau_contract_identity=contract_identity,
        )
    if not isinstance(value, dict):
        return _adapter_failure(
            "bureau-output-invalid",
            effect_started=mutation,
            ambiguity=mutation,
            required_readback=readback,
            retryable=False,
            bureau_contract_identity=contract_identity,
        )
    payload = value.get("result", value)
    if allow_list and isinstance(payload, list):
        payload = {"items": payload}
    if not isinstance(payload, dict):
        return _adapter_failure(
            "bureau-output-invalid",
            effect_started=mutation,
            ambiguity=mutation,
            required_readback=readback,
            retryable=False,
            bureau_contract_identity=contract_identity,
        )
    if include_runtime_identity:
        runtime_identity = value.get("runtime_identity")
        if isinstance(runtime_identity, dict) and "runtime_identity" not in payload:
            payload = {**payload, "runtime_identity": runtime_identity}
    return _attach_bureau_contract_identity(payload, contract_identity)


def _audit_failure_reason(payload: dict[str, Any]) -> str | None:
    """Bounded Bureau failure reason for the audit chain.

    The typed Bureau failure payload carries the only statement of *why* a
    contract call was rejected. Without it the chain records that a code
    repeated N times but never what distinguishes those N calls, so a large
    homogeneous cluster cannot be grouped by root cause from evidence alone.
    """
    if payload.get("status") != "failed":
        return None
    message = payload.get("message")
    if not isinstance(message, str):
        return None
    collapsed = " ".join(message.split())
    if not collapsed:
        return None
    if len(collapsed) > AUDIT_FAILURE_REASON_MAX_CHARS:
        return collapsed[: AUDIT_FAILURE_REASON_MAX_CHARS - 1] + "…"
    return collapsed


def _audit(operation: str, payload: dict[str, Any], **extra: Any) -> None:
    is_failure = _is_bureau_failure_payload(payload)
    bureau_status = payload.get("status")
    if bureau_status in (None, "") and is_failure:
        bureau_status = "failed"
    record: dict[str, Any] = {
        "operation": operation,
        "bureau_result_kind": payload.get("kind"),
        "bureau_status": bureau_status,
        "bureau_code": payload.get("code"),
        "effect_started": bool(payload.get("effect_started")),
        "ambiguity": bool(payload.get("ambiguity")),
    }
    if is_failure:
        identity = payload.get("bureau_contract_identity")
        if isinstance(identity, dict):
            identity_sha256 = identity.get("identity_sha256")
            if (
                isinstance(identity_sha256, str)
                and SHA256_RE.fullmatch(identity_sha256) is not None
            ):
                result_schema_identity = _result_payload_schema_identity(payload)
                failure_identity_material = {
                    "schema_version": BUREAU_FAILURE_IDENTITY_SCHEMA_VERSION,
                    "caller_surface": operation,
                    "contract_identity_sha256": identity_sha256,
                    "result_schema_identity_sha256": result_schema_identity["sha256"],
                }
                record.update(
                    {
                        "bureau_failure_identity_schema_version": (
                            BUREAU_FAILURE_IDENTITY_SCHEMA_VERSION
                        ),
                        "bureau_caller_surface": operation,
                        "bureau_contract_identity": identity,
                        "bureau_result_schema_identity": result_schema_identity,
                        "bureau_failure_identity_sha256": _sha256(
                            _canonical_json(failure_identity_material)
                        ),
                    }
                )
    reason = _audit_failure_reason(payload)
    if reason is not None:
        record["bureau_failure_reason"] = reason
    if is_failure:
        retryable = payload.get("retryable")
        if isinstance(retryable, bool):
            record["bureau_retryable"] = retryable
    record.update(extra)
    base._append_audit(record)


def _proposal_directory(proposal_id: str) -> Path:
    if not PROPOSAL_ID_RE.fullmatch(proposal_id):
        raise ValueError("proposal_id must be a lowercase SHA-256 digest")
    return _private_root() / "proposals" / proposal_id


@mcp.tool(name="grabowski_bureau_candidate_record", annotations=MUTATING)
def grabowski_bureau_candidate_record(
    request: BureauCandidateRecordRequest | BureauCandidateCloseRequest,
) -> dict[str, Any]:
    """Record one source-bound Bureau candidate through the canonical typed intake contract."""
    operator._require_operator_mutation("bureau_mutation")
    if not isinstance(request, dict):
        raise ValueError("request must be an object")
    try:
        request = _normalize_candidate_request(request)
    except CandidateRepositorySelectorError:
        request_id = _sha256(_canonical_json(request))
        payload = _adapter_failure(
            "candidate-repo-selector-invalid",
            details={
                "reason": "unresolved-adapter-convenience-selector",
                "bureau_domain_validation_attempted": False,
            },
            retryable=False,
        )
        _audit("bureau-candidate-record", payload, request_sha256=request_id)
        return {**payload, "adapter_request_sha256": request_id}
    operation = _candidate_request_operation(request)
    raw = _canonical_json(request)
    request_id = _sha256(raw)
    request_path = _private_root() / "requests" / f"{request_id}.json"
    _write_bound_json(request_path, request)
    payload = _invoke_bureau(
        [
            "--json",
            "--json-envelope",
            "operator-candidate-record",
            "--request",
            str(request_path),
        ],
        mutation=True,
        required_readback=(
            ["candidate_by_candidate_id"]
            if operation == "close"
            else ["candidate_by_idempotency_key"]
        ),
    )
    idempotency_key = request.get("idempotency_key")
    candidate_id = request.get("candidate_id")
    required_readback = payload.get("required_readback")
    if payload.get("ambiguity") is True and isinstance(required_readback, list):
        if (
            operation == "close"
            and "candidate_by_candidate_id" in required_readback
            and isinstance(candidate_id, str)
            and candidate_id.strip()
            and "\x00" not in candidate_id
        ):
            payload = {
                **payload,
                "readback_selector": {
                    "kind": "candidate_id",
                    "candidate_id": candidate_id.strip(),
                },
            }
        elif (
            operation != "close"
            and "candidate_by_idempotency_key" in required_readback
            and isinstance(idempotency_key, str)
            and idempotency_key.strip()
            and "\x00" not in idempotency_key
        ):
            payload = {
                **payload,
                "readback_selector": {
                    "kind": "idempotency_key",
                    "idempotency_key": idempotency_key.strip(),
                },
            }
    _audit("bureau-candidate-record", payload, request_sha256=request_id)
    return {**payload, "adapter_request_sha256": request_id}


def _capsule_run_status(repo: str, task_id: str, query: str, state: str, limit: int) -> dict[str, Any]:
    """The local status capsule is a partial run history, never a task frontier."""
    result = {
        "schema_version": 1, "kind": "grabowski_bureau_task_find",
        "repo": repo, "resource": f"repo.{repo}", "read_only": True, "advisory_only": True,
        "upstream": "bureau-status-capsule", "tasks": [], "runs": [],
        "next_action": "Use primary Grabowski for task state, absent entries or claims.",
        "does_not_establish": ["task_absence", "task_verification", "claim_authority", "live_frontier"],
    }
    if state == "verifying":
        result["run_state"] = state
        result["next_action"] = "Read the original run on primary Bureau for current acceptance progress."
    elif state:
        return {**result, "status": "frontier_required"}
    path = Path.home() / ".local/state/bureau-readonly/status-capsule.json"
    try:
        # Fixed path, bounded read. A content digest detects corruption, not provenance.
        with open(path, "rb", opener=lambda name, flags: os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)) as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise ValueError
            raw = handle.read(2_000_001)
        if len(raw) > 2_000_000:
            raise ValueError
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError
        digest = data.pop("content_sha256")
        body = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        if (hashlib.sha256(body.encode()).hexdigest() != digest
                or data["kind"] != "bureau-status-capsule" or data["schema_version"] != 1
                or data["read_only"] is not True
                or data["observation_scope"]["state_store"] != "consistent-read-only-sqlite-backup"):
            raise ValueError
        created = datetime.fromisoformat(data["created_at"].replace("Z", "+00:00"))
        age = (datetime.now(timezone.utc) - created).total_seconds()
        freshness = data["freshness"]
        if (freshness["status_at_creation"] != "fresh"
                or not 0 <= age < min(900, freshness["threshold_seconds"])):
            return {**result, "status": "snapshot_unavailable", "reason": "stale_or_future"}
        # Only PR-bound rows establish a repository. Never infer it from a task name.
        prefix = f"github-pr:heimgewebe/{repo}#"
        seen = set()
        matches = []
        for row in data["runs"]["active"] + data["runs"]["recent"]:
            rid, tid = row["run_id"], row["task_id"]
            if not (row.get("external_id") or "").startswith(prefix) or rid in seen:
                continue
            if (task_id and task_id != tid) or (query and query not in f"{tid} {rid}".casefold()):
                continue
            seen.add(rid)
            # Active rows precede history. A newer non-match must suppress stale duplicates.
            if state and row["state"] != state:
                continue
            matches.append({key: row[key] for key in ("run_id", "task_id", "state", "updated_at")})
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
        return {**result, "status": "snapshot_unavailable", "reason": "missing_or_invalid"}
    return {
        **result, "status": "snapshot_only", "created_at": data["created_at"],
        "age_seconds": int(age), "runs": matches[:limit], "partial": True,
        "returned_count": min(limit, len(matches)), "more_matches": len(matches) > limit,
    }


@mcp.tool(name="grabowski_bureau_task_find", annotations=READ_ONLY)
def grabowski_bureau_task_find(
    repo: str,
    task_id: str = "",
    query: str = "",
    state: str = "",
    limit: StrictInt = 10,
) -> dict[str, Any]:
    """Find StateStore-effective Bureau tasks in one repository.

    state="verifying" selects runs from the partial status capsule on either host.
    state="verified" selects tasks on the primary. A missing run proves no absence.

    This is a bounded read-only projection, not an atomic claim or live PR/lease
    assessment. Use grabowski_bureau_pickup_execute for claim authority.
    """
    # Accept the three existing repository identity forms, but let Bureau's
    # Registry decide whether the resulting resource actually exists.
    selector = repo.strip() if isinstance(repo, str) else ""
    if selector.startswith("heimgewebe/"):
        resource = _canonical_bureau_repo_resource(selector)
    else:
        alias = selector.removeprefix("repo.")
        resource = f"repo.{alias}" if BUREAU_REPO_SLUG_RE.fullmatch(alias) else None
    if resource is None:
        raise ValueError("repo must be a Bureau alias, repo.<alias>, or heimgewebe/<repo>")
    selected_repo = resource.removeprefix("repo.")
    if not isinstance(task_id, str) or len(task_id) > 200 or "\x00" in task_id:
        raise ValueError("task_id must be bounded text")
    selected_id = task_id.strip()
    if not isinstance(query, str) or len(query) > 160 or "\x00" in query:
        raise ValueError("query must be bounded text")
    selected_query = query.strip().casefold()
    states = {
        "",
        "inbox",
        "planned",
        "ready",
        "blocked",
        "stale",
        "verified",
        "cancelled",
        "superseded",
    }
    if not isinstance(state, str) or (state not in states and state != "verifying"):
        raise ValueError("state must be a known Bureau task state or the run state verifying")
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 25:
        raise ValueError("limit must be an integer between 1 and 25")

    if state == "verifying" or socket.gethostname() == "commonserver":
        return _capsule_run_status(selected_repo, selected_id, selected_query, state, limit)

    arguments = ["--json", "--json-envelope", "frontier", "--resource", resource]
    for capability in (
        "repository", "shell", "bureau", "grabowski", "github", "python",
        "testing", "resource-leases", "rollback", "deployment", "audit",
    ):
        arguments.extend(["--capability", capability])
    result = _invoke_bureau(arguments, allow_list=True)
    if (
        result.get("status") == "failed"
        or result.get("kind") == "grabowski_bureau_intake_adapter_failure"
    ):
        return result
    rows = result.get("items")
    if not isinstance(rows, list) or any(
        not isinstance(row, dict)
        or not isinstance(row.get("task_id"), str)
        or not isinstance(row.get("effective_state"), str)
        for row in rows
    ):
        return _adapter_failure("bureau-task-find-result-invalid", retryable=False)

    matches = []
    for index, row in enumerate(rows):
        current_id = row["task_id"]
        title = row.get("title")
        if not isinstance(title, str):
            title = ""
        effective_state = row["effective_state"]
        if selected_id and current_id != selected_id:
            continue
        if selected_query and selected_query not in f"{current_id} {title}".casefold():
            continue
        if state and effective_state != state:
            continue
        claim_reasons = row.get("claim_reasons", row.get("reasons", []))
        if not isinstance(claim_reasons, list):
            claim_reasons = ["upstream-reasons-invalid"]
        normalized_reasons = [str(item).casefold() for item in claim_reasons]
        reason_text = " ".join(normalized_reasons)
        pr_guard_reasons = [
            reason for reason in normalized_reasons
            if reason.startswith("repo write blocked by open pr guard failure:")
        ]
        # Bounded advisory deliberately skips live PR observations. That is
        # neither a provider failure nor a known repository conflict.
        if any("open pr state unobserved in bounded advisory" not in reason
               for reason in pr_guard_reasons):
            pr_observation = "unavailable"
        elif pr_guard_reasons:
            pr_observation = "not_observed"
        else:
            pr_observation = "not_established"
        reported_contention = any(
            reason.startswith((
                "initiative parallel limit ",
                "repo write blocked by open pr:",
                "repo write blocked by open pr task binding violation:",
            )) or (" conflicts with " in reason and " held by " in reason)
            for reason in normalized_reasons
        )
        interactive = "execution is interactive-agent/review-before-effect" in normalized_reasons
        missing = [reason.removeprefix("missing capabilities: ") for reason in normalized_reasons
                   if reason.startswith("missing capabilities: ")]
        if effective_state in {"verified", "cancelled", "superseded"}:
            next_action = "terminal; do not claim"
        elif "invalid acceptance contract" in reason_text:
            next_action = "repair or retire the invalid acceptance contract before claim"
        elif "active run for task" in reason_text:
            next_action = "inspect the existing task-bound run"
        elif effective_state == "ready" and reported_contention:
            next_action = "inspect reported contention before atomic pickup"
        elif effective_state == "ready" and pr_observation == "unavailable":
            next_action = "inspect reported PR observation failure before atomic pickup"
        elif effective_state == "ready" and (interactive or missing):
            role = "interactive agent for review before effect" if interactive else "authorized worker"
            needs = " with capabilities " + ", ".join(missing)[:200] if missing else ""
            next_action = f"route to {role}{needs} for fresh PR/lease checks before pickup"
        elif effective_state == "ready":
            next_action = "attempt task-bound atomic pickup with fresh PR/lease checks"
        else:
            next_action = "review current state and dependencies"
        matches.append(
            (
                index,
                {
                    "task_id": current_id,
                    "title": title,
                    "effective_state": effective_state,
                    "advisory_eligible": row.get("eligible") is True,
                    "claim_reasons": [str(reason) for reason in claim_reasons[:12]],
                    "queue_lane": row.get("queue_lane"),
                    "claim_resources": (
                        row.get("claim_resources", [])[:12]
                        if isinstance(row.get("claim_resources"), list)
                        else []
                    ),
                    "next_action": next_action,
                    "advisory_pr_observation": pr_observation,
                },
            )
        )
    state_order = {
        "ready": 0, "planned": 1, "blocked": 2, "inbox": 3,
        "stale": 4, "verified": 5, "cancelled": 6, "superseded": 7,
    }
    matches.sort(
        key=lambda pair: (state_order.get(pair[1]["effective_state"], 8), pair[0])
    )
    return {
        "schema_version": 1,
        "kind": "grabowski_bureau_task_find",
        "status": "ok" if matches else "not_found",
        "repo": selected_repo,
        "resource": resource,
        "filters": {"task_id": selected_id, "query": query.strip(), "state": state},
        "matching_count": len(matches),
        "returned_count": min(len(matches), limit),
        "truncated": len(matches) > limit,
        "tasks": [item for _, item in matches[:limit]],
        "read_only": True,
        "advisory_only": True,
        "upstream": "bureau.frontier (StateStore-effective task projection)",
        "bureau_contract_identity": result.get("bureau_contract_identity"),
        "does_not_establish": [
            "atomic claimability",
            "live GitHub PR nonconflict",
            "current Grabowski lease availability",
            "task completion",
            "mutation authority",
            "deployment correctness",
        ],
    }


@mcp.tool(name="grabowski_bureau_candidate_assess", annotations=READ_ONLY)
def grabowski_bureau_candidate_assess(
    selector: (
        BureauCandidateIdSelector
        | BureauEventIdSelector
        | BureauIdempotencyKeySelector
        | None
    ) = None,
    expected_initiative: str = "",
    expected_task_id: str = "",
    candidate_id: str = "",
    event_id: StrictInt = 0,
    idempotency_key: str = "",
    initiative: str = "",
    task_id: str = "",
) -> dict[str, Any]:
    """Assess one explicitly selected operator-intake candidate read-only.

    ``expected_initiative`` and ``expected_task_id`` are optional binding checks;
    they are never candidate selectors. ``candidate_id``, ``event_id``,
    ``idempotency_key``, ``initiative`` and ``task_id`` remain accepted only as a
    compatibility bridge for connector
    catalogs cached before the typed ``selector`` contract was published.
    """

    if not isinstance(candidate_id, str):
        raise ValueError("candidate_id must be text")
    legacy_candidate_id = candidate_id.strip()
    if "\x00" in legacy_candidate_id:
        raise ValueError("candidate_id contains NUL")
    if not isinstance(event_id, int) or isinstance(event_id, bool) or event_id < 0:
        raise ValueError("event_id must be a non-negative integer")
    if not isinstance(idempotency_key, str):
        raise ValueError("idempotency_key must be text")
    legacy_idempotency_key = idempotency_key.strip()
    if "\x00" in legacy_idempotency_key:
        raise ValueError("idempotency_key contains NUL")
    legacy_selector_count = (
        int(bool(legacy_candidate_id))
        + int(event_id > 0)
        + int(bool(legacy_idempotency_key))
    )
    if selector is not None and legacy_selector_count:
        raise ValueError("provide selector or one legacy selector, not both")
    if selector is None:
        if legacy_selector_count != 1:
            raise ValueError(
                "provide selector or exactly one legacy selector: "
                "candidate_id, event_id or idempotency_key; "
                "initiative and task_id are binding checks"
            )
        selector = (
            {"kind": "candidate_id", "candidate_id": legacy_candidate_id}
            if legacy_candidate_id
            else (
                {"kind": "event_id", "event_id": event_id}
                if event_id > 0
                else {
                    "kind": "idempotency_key",
                    "idempotency_key": legacy_idempotency_key,
                }
            )
        )
    if not isinstance(selector, dict):
        raise ValueError("selector must be an object")

    def binding_value(current: str, legacy: str, *, label: str) -> str:
        if not isinstance(current, str) or not isinstance(legacy, str):
            raise ValueError(f"{label} must be text")
        normalized = current.strip()
        normalized_legacy = legacy.strip()
        if "\x00" in normalized or "\x00" in normalized_legacy:
            raise ValueError(f"{label} contains NUL")
        if normalized and normalized_legacy and normalized != normalized_legacy:
            raise ValueError(f"conflicting {label} values")
        return normalized or normalized_legacy

    initiative_binding = binding_value(
        expected_initiative,
        initiative,
        label="initiative binding",
    )
    task_binding = binding_value(
        expected_task_id,
        task_id,
        label="task binding",
    )

    selector_kind = selector.get("kind")
    arguments = ["--json", "--json-envelope", "operator-candidate-assess"]
    if selector_kind == "candidate_id":
        if set(selector) != {"kind", "candidate_id"}:
            raise ValueError("candidate_id selector fields are invalid")
        selector_value = selector["candidate_id"]
        if not isinstance(selector_value, str):
            raise ValueError("candidate_id must be text")
        candidate_id = selector_value.strip()
        if not candidate_id or "\x00" in candidate_id:
            raise ValueError("candidate_id is empty or contains NUL")
        arguments.extend(["--candidate-id", candidate_id])
    elif selector_kind == "idempotency_key":
        if set(selector) != {"kind", "idempotency_key"}:
            raise ValueError("idempotency_key selector fields are invalid")
        selector_value = selector["idempotency_key"]
        if not isinstance(selector_value, str):
            raise ValueError("idempotency_key must be text")
        selector_idempotency_key = selector_value.strip()
        if not selector_idempotency_key or "\x00" in selector_idempotency_key:
            raise ValueError("idempotency_key is empty or contains NUL")
        arguments.extend(["--idempotency-key", selector_idempotency_key])
    elif selector_kind == "event_id":
        if set(selector) != {"kind", "event_id"}:
            raise ValueError("event_id selector fields are invalid")
        selector_value = selector["event_id"]
        if (
            not isinstance(selector_value, int)
            or isinstance(selector_value, bool)
            or selector_value <= 0
        ):
            raise ValueError("event_id must be a positive integer")
        arguments.extend(["--event-id", str(selector_value)])
    else:
        raise ValueError(
            "selector kind must be candidate_id, event_id or idempotency_key"
        )
    for value, option in (
        (initiative_binding, "--initiative"),
        (task_binding, "--task-id"),
    ):
        if value:
            arguments.extend([option, value])
    return _invoke_bureau(arguments)


@mcp.tool(name="grabowski_bureau_acceptance_authenticate", annotations=MUTATING)
def grabowski_bureau_acceptance_authenticate(
    run_id: str,
    criterion_id: str,
    expected_evidence_sha256: str,
    reviewer: str,
) -> dict[str, Any]:
    """Authenticate one exact manual Bureau acceptance item through Bureau's canonical contract."""
    state_root = _absolute_bureau_state_root(BUREAU_STATE_ROOT)
    _assert_bureau_state_root_has_no_symlink_components(state_root)
    operator._require_operator_mutation("bureau_mutation", path=str(state_root))
    normalized: dict[str, str] = {}
    for label, value, maximum in (
        ("run_id", run_id, 128),
        ("criterion_id", criterion_id, 256),
        ("reviewer", reviewer, 200),
    ):
        if not isinstance(value, str):
            raise ValueError(f"{label} must be text")
        current = value.strip()
        if not current or "\x00" in current or len(current) > maximum:
            raise ValueError(
                f"{label} must contain 1-{maximum} non-NUL characters"
            )
        normalized[label] = current
    if (
        not isinstance(expected_evidence_sha256, str)
        or SHA256_RE.fullmatch(expected_evidence_sha256) is None
    ):
        raise ValueError(
            "expected_evidence_sha256 must be a lowercase SHA-256 digest"
        )
    payload = _invoke_bureau(
        [
            "--json",
            "--json-envelope",
            "--state-root",
            str(state_root),
            "acceptance-authenticate",
            normalized["run_id"],
            normalized["criterion_id"],
            "--expected-evidence-sha256",
            expected_evidence_sha256,
            "--reviewer",
            normalized["reviewer"],
        ],
        mutation=True,
        required_readback=[f"bureau_run:{normalized['run_id']}"],
    )
    _audit(
        "bureau-acceptance-authenticate",
        payload,
        run_id=normalized["run_id"],
        criterion_id=normalized["criterion_id"],
        expected_evidence_sha256=expected_evidence_sha256,
        reviewer=normalized["reviewer"],
    )
    return payload


@mcp.tool(name="grabowski_bureau_task_propose", annotations=MUTATING)
def grabowski_bureau_task_propose(
    task_json: dict[str, Any],
    publishing_task_id: str | None = None,
    candidate_id: str = "",
    event_id: int = 0,
    unresolved_fields: list[str] | None = None,
    placeholder_justification: str = "",
    registry_root: str = "",
) -> dict[str, Any]:
    """Create an immutable target-bound Bureau proposal.

    The optional legacy publishing_task_id selects only an existing exact
    proposal; new proposals derive publication identity inside Bureau.
    """
    resolved_root = _resolve_registry_root(registry_root)
    operator._require_operator_mutation("bureau_mutation", path=resolved_root)
    resolved_root = _prepare_registry_root(
        resolved_root, refresh=True, mutation=False
    )
    if bool(candidate_id) == bool(event_id):
        raise ValueError("provide exactly one of candidate_id or event_id")
    if not isinstance(task_json, dict):
        raise ValueError("task_json must be an object")
    request = {
        "task_json": task_json,
        "candidate_id": candidate_id,
        "event_id": event_id,
        "unresolved_fields": sorted(set(unresolved_fields or [])),
        "placeholder_justification": placeholder_justification,
        # Keep default proposal replay stable across installed Registry refreshes.
        "registry_root": resolved_root if registry_root else "",
    }
    proposal_id = _sha256(_canonical_json(request))
    directory = _proposal_directory(proposal_id)
    legacy_replay_only = False
    if publishing_task_id is not None:
        # Keep exact old request identities readable; never send a legacy
        # publisher to Bureau when creating a new proposal.
        legacy_request = {**request, "publishing_task_id": publishing_task_id}
        legacy_id = _sha256(_canonical_json(legacy_request))
        legacy_directory = _proposal_directory(legacy_id)
        if os.path.lexists(legacy_directory / "plan.json"):
            proposal_id, directory = legacy_id, legacy_directory
            legacy_replay_only = True
        elif any(
            os.path.lexists(legacy_directory / name)
            for name in ("publication-receipt.json", "lease-binding.json", "proposal-result.json")
        ):
            raise RuntimeError("legacy proposal evidence exists without its exact plan")
    task_path = directory / "task.json"
    plan_path = directory / "plan.json"
    result_path = directory / "proposal-result.json"
    _write_bound_json(task_path, task_json)
    if legacy_replay_only or os.path.lexists(plan_path):
        if plan_path.is_symlink() or not plan_path.is_file():
            raise RuntimeError("proposal plan is not a regular file")
        os.chmod(plan_path, 0o600)
        preview = _invoke_bureau(
            [
                "--root",
                resolved_root,
                "--json",
                "--json-envelope",
                "operator-task-publish",
                "--plan",
                str(plan_path),
                "--preview",
            ]
        )
        if preview.get("kind") != "bureau_task_publication_preview":
            return {
                **preview,
                "adapter_proposal_id": proposal_id,
                "idempotent_adapter_replay": True,
            }
        result = (
            _read_json_object(result_path, label="proposal result")
            if result_path.exists()
            else {
                "schema_version": SCHEMA_VERSION,
                "kind": "bureau_task_proposal_result",
                "status": "existing",
                "proposal_sha256": preview.get("proposal_sha256"),
                "effect_started": False,
            }
        )
        return {
            **result,
            "adapter_proposal_id": proposal_id,
            "idempotent_adapter_replay": True,
            "publication_preview": preview,
        }
    arguments = [
        "--root",
        resolved_root,
        "--json",
        "--json-envelope",
        "operator-task-propose",
        "--task-json",
        str(task_path),
        "--write-plan",
        str(plan_path),
    ]
    arguments.extend(
        ["--candidate-id", candidate_id]
        if candidate_id
        else ["--event-id", str(event_id)]
    )
    for field in request["unresolved_fields"]:
        arguments.extend(["--unresolved-field", field])
    if placeholder_justification:
        arguments.extend(["--placeholder-justification", placeholder_justification])
    payload = _invoke_bureau(
        arguments,
        mutation=True,
        required_readback=["proposal_artifact"],
    )
    if payload.get("kind") == "bureau_task_proposal_result" and plan_path.exists():
        os.chmod(plan_path, 0o600)
        _write_bound_json(result_path, payload)
    _audit("bureau-task-propose", payload, proposal_id=proposal_id)
    return {
        **payload,
        "adapter_proposal_id": proposal_id,
        "idempotent_adapter_replay": False,
    }


@mcp.tool(name="grabowski_bureau_task_review", annotations=MUTATING)
def grabowski_bureau_task_review(
    proposal_id: str,
    reviewer: str,
    proposal_sha256: str,
    registry_root: str = "",
) -> dict[str, Any]:
    """Review one exact Bureau proposal digest without changing Registry, Queue or publication truth."""
    resolved_root = _resolve_registry_root(registry_root)
    operator._require_operator_mutation("bureau_mutation", path=resolved_root)
    resolved_root = _prepare_registry_root(
        resolved_root, refresh=True, mutation=False
    )
    if not reviewer.strip():
        raise ValueError("reviewer must not be empty")
    if not SHA256_RE.fullmatch(proposal_sha256):
        raise ValueError("proposal_sha256 must be a lowercase SHA-256 digest")
    plan_path = _proposal_directory(proposal_id) / "plan.json"
    if not plan_path.is_file() or plan_path.is_symlink():
        raise FileNotFoundError(f"unknown proposal: {proposal_id}")
    payload = _invoke_bureau(
        [
            "--root",
            resolved_root,
            "--json",
            "--json-envelope",
            "operator-task-review",
            "--plan",
            str(plan_path),
            "--reviewer",
            reviewer,
            "--proposal-sha256",
            proposal_sha256,
        ],
        mutation=True,
        required_readback=["proposal_artifact"],
    )
    _audit(
        "bureau-task-review",
        payload,
        proposal_id=proposal_id,
        proposal_sha256=proposal_sha256,
        reviewer=reviewer,
    )
    return {**payload, "adapter_proposal_id": proposal_id}


def _task_publication_contract(payload: dict[str, Any]) -> tuple[str, str | None]:
    if "publication_mode" not in payload:
        return "git_pr", None
    mode = payload.get("publication_mode")
    if mode == "git_pr":
        return mode, None
    if mode != "state_store":
        raise ValueError("publication-mode-contract-invalid")
    state_root = payload.get("coordination_state_root")
    if (
        not isinstance(state_root, str)
        or not state_root
        or state_root.strip() != state_root
        or "\x00" in state_root
    ):
        raise ValueError("publication-state-root-contract-invalid")
    state_path = Path(state_root)
    if not state_path.is_absolute() or ".." in state_path.parts:
        raise ValueError("publication-state-root-contract-invalid")
    return mode, state_root


def _task_publication_lease_metadata(
    preview: dict[str, Any],
    *,
    publication_mode: str,
    publishing_task_id: str,
    proposal_sha256: str,
) -> dict[str, Any]:
    metadata = {
        "kind": resources.BUREAU_TASK_PUBLICATION_AUTHORITY_KIND,
        "authority_action_class": "task_creation_from_external_evidence",
        "authority_capability": "bureau_mutation",
        "task_id": publishing_task_id,
        "operation": (
            "registry-publication"
            if publication_mode == "git_pr"
            else "state-task-publication"
        ),
        "proposal_sha256": proposal_sha256,
        "bureau_phase": "work",
    }
    required = preview.get("required_lease_metadata")
    if required is None:
        return metadata
    if publication_mode != "state_store" or not isinstance(required, dict):
        raise ValueError("publication-lease-metadata-contract-invalid")
    required_keys = set(required)
    standard_keys = set(metadata)
    if required_keys == standard_keys:
        if required != metadata:
            raise ValueError("publication-lease-metadata-contract-invalid")
        return metadata
    legacy_revision_keys = {"operation", "proposal_sha256", "task_id"}
    if required_keys == legacy_revision_keys:
        if any(required.get(key) != metadata[key] for key in legacy_revision_keys):
            raise ValueError("publication-lease-metadata-contract-invalid")
        return metadata
    expected_keys = {
        "authority_kind",
        "first_task_onboarding_sha256",
        "operation",
        "proposal_sha256",
        "task_id",
    }
    if set(required) != expected_keys:
        raise ValueError("publication-lease-metadata-contract-invalid")
    if (
        required.get("task_id") != publishing_task_id
        or required.get("operation") != "state-task-publication"
        or required.get("proposal_sha256") != proposal_sha256
        or required.get("authority_kind")
        != "bureau_first_task_onboarding_authority"
    ):
        raise ValueError("publication-lease-metadata-contract-invalid")
    onboarding_sha256 = required.get("first_task_onboarding_sha256")
    if (
        not isinstance(onboarding_sha256, str)
        or SHA256_RE.fullmatch(onboarding_sha256) is None
    ):
        raise ValueError("publication-lease-metadata-contract-invalid")
    metadata.update(
        {
            "authority_kind": "bureau_first_task_onboarding_authority",
            "first_task_onboarding_sha256": onboarding_sha256,
        }
    )
    return metadata


def _task_publication_apply_arguments(
    *,
    resolved_root: str,
    plan_path: Path,
    binding_path: Path,
    workspace_root: Path,
    receipt_path: Path,
    publication_mode: str,
    coordination_state_root: str | None,
) -> list[str]:
    arguments = ["--root", resolved_root]
    if publication_mode == "state_store":
        assert coordination_state_root is not None
        arguments.extend(["--state-root", coordination_state_root])
    arguments.extend(
        [
            "--json",
            "--json-envelope",
            "operator-task-publish",
            "--plan",
            str(plan_path),
            "--apply",
            "--lease-binding",
            str(binding_path),
            "--workspace-root",
            str(workspace_root),
            "--receipt",
            str(receipt_path),
        ]
    )
    return arguments


@mcp.tool(name="grabowski_bureau_task_publish_preview", annotations=READ_ONLY)
def grabowski_bureau_task_publish_preview(
    proposal_id: str,
    registry_root: str = "",
) -> dict[str, Any]:
    """Validate one immutable Bureau proposal and report its exact publication resources without effects."""
    plan_path = _proposal_directory(proposal_id) / "plan.json"
    if not plan_path.is_file() or plan_path.is_symlink():
        raise FileNotFoundError(f"unknown proposal: {proposal_id}")
    resolved_root = _prepare_registry_root(
        registry_root,
        refresh=False,
        mutation=False,
        require_current=False,
    )
    arguments = [
        "--root",
        resolved_root,
        "--json",
        "--json-envelope",
        "operator-task-publish",
        "--plan",
        str(plan_path),
        "--preview",
    ]
    payload = _invoke_bureau(arguments)
    if (
        payload.get("kind") == "bureau_task_publication_preview"
        and payload.get("status") == "ready"
    ):
        try:
            publication_mode, _ = _task_publication_contract(payload)
        except ValueError as exc:
            return _adapter_failure(str(exc))
        if publication_mode == "git_pr":
            git_root = _prepare_registry_root(
                registry_root or str(BUREAU_ROOT),
                refresh=False,
                mutation=False,
                require_current=True,
            )
            arguments[1] = git_root
            payload = _invoke_bureau(arguments)
    return payload


def _state_store_release_verified(
    payload: dict[str, Any],
    *,
    owner_id: str,
    proposal_sha256: str,
    publishing_task_id: str,
    resource_keys: list[str],
    acquired: dict[str, Any] | None = None,
) -> None:
    """Consume the exact domain release proof, never release its keys again."""
    binding = payload.get("lease_binding")
    release = payload.get("lease_release")
    keys = sorted(resource_keys)
    if (
        payload.get("kind") != "bureau_task_publication_receipt"
        or payload.get("status") != "published"
        or payload.get("ambiguity")
        or payload.get("proposal_sha256") != proposal_sha256
        or payload.get("publishing_task_id") != publishing_task_id
        or not isinstance(binding, dict)
        or binding.get("owner_id") != owner_id
        or binding.get("task_id") != publishing_task_id
        or binding.get("resource_keys") != keys
        or binding.get("resource_db") != str(resources.RESOURCE_DB.resolve())
    ):
        raise ValueError("publication-domain-release-binding-invalid")
    digest = binding.get("lease_binding_sha256")
    unsigned = {k: v for k, v in binding.items() if k != "lease_binding_sha256"}
    expected_digest = _sha256(
        (json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
         + "\n").encode("utf-8")
    )
    snapshots = binding.get("lease_snapshots")
    if (
        digest != expected_digest
        or release != {
            "released": True,
            "owner_id": owner_id,
            "resource_keys": keys,
            "lease_binding_sha256": digest,
        }
        or not isinstance(snapshots, list)
        or len(snapshots) != len(keys)
        or any(
            not isinstance(item, dict)
            or set(item) != resources.LEASE_SNAPSHOT_KEYS
            or item.get("owner_id") != owner_id
            for item in snapshots
        )
        or [item["resource_key"] for item in snapshots] != keys
    ):
        raise ValueError("publication-domain-release-evidence-invalid")
    if acquired is not None:
        acquired_snapshots = sorted(
            (
                {field: lease[field] for field in resources.LEASE_SNAPSHOT_KEYS}
                for lease in acquired["leases"]
            ),
            key=lambda lease: lease["resource_key"],
        )
        if snapshots != acquired_snapshots:
            raise ValueError("publication-domain-release-snapshot-drift")
    if resources.inspect_resources(keys):
        raise RuntimeError("publication-domain-release-live-lease-present")


def _publication_cleanup_incomplete(
    payload: dict[str, Any], error: dict[str, Any]
) -> dict[str, Any]:
    return {
        **payload,
        "cleanup_incomplete": True,
        "lease_release_error": error,
        "required_readback": sorted(
            set(payload.get("required_readback", [])) | {"resource_leases"}
        ),
    }


@mcp.tool(name="grabowski_bureau_task_publish", annotations=MUTATING)
def grabowski_bureau_task_publish(
    proposal_id: str,
    registry_root: str = "",
    lease_ttl_seconds: int = 240,
) -> dict[str, Any]:
    """Publish one reviewed task through the preview-selected Git or StateStore contract."""
    resolved_root = _resolve_registry_root(registry_root)
    operator._require_operator_mutation("bureau_mutation", path=resolved_root)
    resolved_root = _prepare_registry_root(
        resolved_root,
        refresh=False,
        mutation=False,
        require_current=False,
    )
    operator._require_operator_mutation("resource_lease")
    if lease_ttl_seconds < 90 or lease_ttl_seconds > 300:
        raise ValueError("lease_ttl_seconds must be between 90 and 300")
    directory = _proposal_directory(proposal_id)
    plan_path = directory / "plan.json"
    if not plan_path.is_file() or plan_path.is_symlink():
        raise FileNotFoundError(f"unknown proposal: {proposal_id}")
    plan = _read_json_object(plan_path, label="proposal plan")
    publishing_task_id = plan.get("publishing_task_id")
    proposal_sha256 = plan.get("proposal_sha256")
    if not isinstance(publishing_task_id, str) or not isinstance(proposal_sha256, str):
        return _adapter_failure("proposal-binding-invalid")
    owner_id = f"bureau-publication:{proposal_sha256[:24]}"
    binding_path = directory / "lease-binding.json"
    receipt_path = directory / "publication-receipt.json"
    workspace_root = directory / "workspaces"
    _write_bound_json(
        binding_path, {"owner_id": owner_id, "task_id": publishing_task_id}
    )
    if receipt_path.is_file() and not receipt_path.is_symlink():
        receipt_contract = _read_json_object(receipt_path, label="publication receipt")
        try:
            publication_mode, coordination_state_root = _task_publication_contract(
                receipt_contract
            )
        except ValueError as exc:
            return _adapter_failure(str(exc))
        if publication_mode == "git_pr":
            resolved_root = _prepare_registry_root(
                registry_root or str(BUREAU_ROOT), refresh=True, mutation=True
            )
        apply_arguments = _task_publication_apply_arguments(
            resolved_root=resolved_root,
            plan_path=plan_path,
            binding_path=binding_path,
            workspace_root=workspace_root,
            receipt_path=receipt_path,
            publication_mode=publication_mode,
            coordination_state_root=coordination_state_root,
        )
        payload = _invoke_bureau(apply_arguments, timeout_seconds=30)
        leases_released = payload.get("status") == "published" and not payload.get("ambiguity")
        if publication_mode == "state_store":
            try:
                _state_store_release_verified(
                    payload,
                    owner_id=owner_id,
                    proposal_sha256=proposal_sha256,
                    publishing_task_id=publishing_task_id,
                    resource_keys=[f"path:{coordination_state_root}"],
                )
            except Exception as exc:
                leases_released = False
                payload = _publication_cleanup_incomplete(
                    payload, {"error_type": type(exc).__name__}
                )
        _audit(
            "bureau-task-publish-receipt-replay",
            payload,
            proposal_id=proposal_id,
            owner_id=owner_id,
        )
        return {
            **payload,
            "adapter_proposal_id": proposal_id,
            "lease_owner_id": owner_id,
            "leases_acquired": False,
            "leases_released": bool(leases_released),
            "idempotent_adapter_replay": True,
        }
    preview = grabowski_bureau_task_publish_preview(proposal_id, registry_root)
    if (
        preview.get("kind") != "bureau_task_publication_preview"
        or preview.get("status") != "ready"
    ):
        return preview
    try:
        publication_mode, coordination_state_root = _task_publication_contract(preview)
    except ValueError as exc:
        return _adapter_failure(str(exc))
    if publication_mode == "git_pr":
        resolved_root = _prepare_registry_root(
            registry_root or str(BUREAU_ROOT), refresh=True, mutation=True
        )
        preview = grabowski_bureau_task_publish_preview(proposal_id, resolved_root)
        if (
            preview.get("kind") != "bureau_task_publication_preview"
            or preview.get("status") != "ready"
        ):
            return preview
        try:
            refreshed_mode, refreshed_state_root = _task_publication_contract(preview)
        except ValueError as exc:
            return _adapter_failure(str(exc))
        if refreshed_mode != "git_pr" or refreshed_state_root is not None:
            return _adapter_failure("publication-mode-drift")
    resource_keys = preview.get("required_resource_keys")
    if (
        not isinstance(resource_keys, list)
        or not resource_keys
        or any(
            not isinstance(key, str)
            or not key
            or key.strip() != key
            or "\x00" in key
            for key in resource_keys
        )
        or len(set(resource_keys)) != len(resource_keys)
        or (publication_mode == "git_pr" and len(resource_keys) != 2)
        or (
            publication_mode == "state_store"
            and f"path:{coordination_state_root}" not in resource_keys
        )
    ):
        return _adapter_failure("publication-resource-contract-invalid")
    apply_arguments = _task_publication_apply_arguments(
        resolved_root=resolved_root,
        plan_path=plan_path,
        binding_path=binding_path,
        workspace_root=workspace_root,
        receipt_path=receipt_path,
        publication_mode=publication_mode,
        coordination_state_root=coordination_state_root,
    )
    try:
        metadata = _task_publication_lease_metadata(
            preview,
            publication_mode=publication_mode,
            publishing_task_id=publishing_task_id,
            proposal_sha256=proposal_sha256,
        )
    except ValueError as exc:
        return _adapter_failure(str(exc))
    try:
        acquired = resources.acquire_resources(
            owner_id,
            resource_keys,
            purpose=f"Publish Bureau proposal {proposal_sha256} under operator authority",
            ttl_seconds=lease_ttl_seconds,
            metadata=metadata,
        )
    except Exception as exc:
        payload = _adapter_failure(
            "publication-lease-acquire-failed",
            details={"error_type": type(exc).__name__, "resource_keys": resource_keys},
        )
        _audit(
            "bureau-task-publish", payload, proposal_id=proposal_id, owner_id=owner_id
        )
        return {
            **payload,
            "adapter_proposal_id": proposal_id,
            "lease_owner_id": owner_id,
        }
    base._append_audit(
        {
            "operation": "bureau-publication-resource-acquire",
            "owner_id": owner_id,
            "resource_keys": resource_keys,
            "proposal_sha256": proposal_sha256,
            "expires_at_unix": acquired["expires_at_unix"],
            "bureau_contract": acquired.get("bureau_contract"),
        }
    )
    required_readback = (
        [
            "publication_receipt",
            "remote_branch",
            "pull_request",
            "resource_leases",
        ]
        if publication_mode == "git_pr"
        else [
            "publication_receipt",
            "task_spec_revision",
            "resource_leases",
        ]
    )
    payload = _invoke_bureau(
        apply_arguments,
        timeout_seconds=120,
        mutation=True,
        required_readback=required_readback,
    )
    receipt_readback_attempted = False
    if bool(payload.get("ambiguity")) and receipt_path.is_file():
        os.chmod(receipt_path, 0o600)
        receipt_readback_attempted = True
        replay = _invoke_bureau(apply_arguments, timeout_seconds=30)
        if replay.get("status") == "published" and not bool(replay.get("ambiguity")):
            payload = {**replay, "ambiguity_reconciled": "receipt-replay"}
    release_requested = not bool(payload.get("ambiguity"))
    leases_released = False
    release_error: dict[str, Any] | None = None
    if publication_mode == "state_store" and payload.get("status") == "published":
        try:
            _state_store_release_verified(
                payload,
                owner_id=owner_id,
                proposal_sha256=proposal_sha256,
                publishing_task_id=publishing_task_id,
                resource_keys=resource_keys,
                acquired=acquired,
            )
            leases_released = True
        except Exception as exc:
            release_error = {"error_type": type(exc).__name__}
    elif release_requested and (
        publication_mode != "state_store" or payload.get("effect_started") is False
    ):
        try:
            release_kwargs = {}
            if publication_mode == "state_store":
                release_kwargs["expected_leases"] = [
                    {field: lease[field] for field in resources.LEASE_SNAPSHOT_KEYS}
                    for lease in acquired["leases"]
                ]
            released = resources.release_resources(owner_id, resource_keys, **release_kwargs)
            leases_released = len(released["released"]) == len(resource_keys)
            base._append_audit(
                {
                    "operation": "bureau-publication-resource-release",
                    "owner_id": owner_id,
                    "resource_keys": [
                        item["resource_key"] for item in released["released"]
                    ],
                    "proposal_sha256": proposal_sha256,
                }
            )
        except Exception as exc:
            release_error = {"error_type": type(exc).__name__}
    elif publication_mode == "state_store":
        release_error = {"error_type": "PublicationReleaseUncertain"}
    payload = {
        **payload,
        "receipt_readback_attempted": receipt_readback_attempted,
    }
    if payload.get("status") == "published" and receipt_path.is_file():
        os.chmod(receipt_path, 0o600)
        receipt = _read_json_object(receipt_path, label="publication receipt")
        payload = {
            **payload,
            "adapter_receipt_sha256": _sha256(_canonical_json(receipt)),
        }
    if release_error is not None:
        payload = _publication_cleanup_incomplete(payload, release_error)
    _audit("bureau-task-publish", payload, proposal_id=proposal_id, owner_id=owner_id)
    return {
        **payload,
        "adapter_proposal_id": proposal_id,
        "lease_owner_id": owner_id,
        "lease_expires_at_unix": acquired["expires_at_unix"],
        "leases_acquired": True,
        "leases_released": leases_released,
        "idempotent_adapter_replay": False,
        "required_resource_keys": resource_keys,
    }
