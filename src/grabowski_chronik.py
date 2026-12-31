from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import math
import os
import re
import stat
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from typing_extensions import TypedDict
except ModuleNotFoundError:  # dependency-free source tests
    from typing import TypedDict
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

ENABLED_ENV = "GRABOWSKI_CHRONIK_AGENT_RUN_OUTBOX"
STATE_ROOT_ENV = "GRABOWSKI_CHRONIK_OUTBOX_STATE_ROOT"
PLEXER_EVENTS_URL_ENV = "GRABOWSKI_PLEXER_EVENTS_URL"
CODING_MEMORY_REPO_ENV = "GRABOWSKI_CHRONIK_CODING_MEMORY_REPO"
CODING_MEMORY_DATA_DIR_ENV = "GRABOWSKI_CHRONIK_CODING_MEMORY_DATA_DIR"
CODING_MEMORY_PYTHON_ENV = "GRABOWSKI_CHRONIK_CODING_MEMORY_PYTHON"
TASK_ENABLED_FIELD = "chronik_outbox_enabled"
TASK_STATE_ROOT_FIELD = "chronik_outbox_state_root"
TASK_CONTEXT_FIELD = "chronik_context_json"
TRUTHY = {"1", "true", "yes", "on"}
TERMINAL = {"completed", "failed", "cancelled", "timed_out", "signalled", "outcome_unknown"}
HIGH_VALUE_LIFECYCLE_OPERATIONS = frozenset({"deploy", "merge", "recovery"})
# Capture actionable terminal failures without enabling routine lifecycle logging.
DEFAULT_CAPTURED_FAILURE_STATES = frozenset({"failed", "timed_out", "outcome_unknown"})
ALWAYS_RETAINED_TERMINAL_EVENT_KINDS = frozenset(
    {
        "agent.run.failed",
        "agent.run.cancelled",
        "agent.run.timed_out",
        "agent.run.signalled",
        "agent.run.blocked",
    }
)
ARCHIVE_INDEX_FILENAME = "archive-index.v1.json"
ARCHIVE_INDEX_SCHEMA = "chronik-grabowski-outbox-archive-index.v1"
BUNDLE_MANIFEST_SCHEMA = "chronik-grabowski-outbox-bundle-manifest.v1"
BUNDLE_SOURCE_SCHEMA = "chronik-grabowski-outbox-bundle-source.v1"
WRITER_COMPACTION_LOCK_FILENAME = ".writer-compaction.lock"
# Failures of the task-state writer used to be caught and discarded by every
# caller. They are now recorded once per occurrence (journal + private JSONL)
# and alerted at most once per stage/error/day through the ntfy outbox.
WRITE_FAILURE_LOG_FILENAME = "chronik-write-failures.v1.jsonl"
WRITE_FAILURE_LOG_PREFIX = "grabowski-chronik-write-failure "
WRITE_FAILURE_ALERT_PRODUCER = "grabowski-chronik"
MAX_WRITE_FAILURE_LOG_BYTES = 1024 * 1024
MAX_WRITE_FAILURE_MESSAGE_CHARS = 240
WRITER_COMPACTION_LOCK_TIMEOUT_SECONDS = 5.0
WRITER_COMPACTION_LOCK_POLL_SECONDS = 0.01
MAX_ARCHIVE_INDEX_BYTES = 16 * 1024 * 1024
MAX_BUNDLE_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_BUNDLE_BYTES = 128 * 1024 * 1024
MAX_CODING_MEMORY_SOURCE_BYTES = 16 * 1024 * 1024
CODING_MEMORY_DOES_NOT_ESTABLISH = (
    "current_git_state",
    "current_ci_state",
    "current_runtime_state",
    "safe_retry",
)
CODING_MEMORY_FORBIDDEN_EVENT_KEYS = frozenset(
    {
        "argv",
        "command",
        "cwd",
        "env",
        "environment",
        "password",
        "prompt",
        "secret",
        "stderr",
        "stdout",
        "token",
    }
)
_ARCHIVE_INDEX_CACHE: dict[Path, tuple[tuple[int, int, int, int, int], dict[str, Any]]] = {}
_MANIFEST_CACHE: dict[Path, tuple[tuple[int, int, int, int, int], dict[str, Any]]] = {}



def enabled() -> bool:
    return os.environ.get(ENABLED_ENV, "").strip().lower() in TRUTHY


def task_enabled(record: dict[str, Any]) -> bool:
    value = record.get(TASK_ENABLED_FIELD)
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in TRUTHY
    return False


def record_enabled(record: dict[str, Any]) -> bool:
    return enabled() or task_enabled(record)


def canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def _canonical_bytes(value: Any) -> bytes:
    return canonical_json(value).encode("utf-8")


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _valid_sha256(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def _file_identity(file_stat: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        file_stat.st_dev,
        file_stat.st_ino,
        file_stat.st_size,
        file_stat.st_mtime_ns,
        file_stat.st_ctime_ns,
    )


def _regular_file_identity(
    path: Path,
    *,
    maximum: int,
    label: str,
    allow_missing: bool = False,
) -> tuple[int, int, int, int, int] | None:
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError:
        if allow_missing:
            return None
        raise
    except OSError as exc:
        raise ValueError(f"{label} cannot be opened safely: {exc}") from exc
    try:
        file_stat = os.fstat(descriptor)
        if not stat.S_ISREG(file_stat.st_mode):
            raise ValueError(f"{label} must be a regular file: {path}")
        if file_stat.st_size <= 0 or file_stat.st_size > maximum:
            raise ValueError(f"{label} has invalid size: {path}")
        return _file_identity(file_stat)
    finally:
        os.close(descriptor)


def _read_regular_file(
    path: Path,
    *,
    maximum: int,
    label: str,
    allow_missing: bool = False,
) -> tuple[bytes, tuple[int, int, int, int, int]] | None:
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError:
        if allow_missing:
            return None
        raise
    except OSError as exc:
        raise ValueError(f"{label} cannot be opened safely: {exc}") from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError(f"{label} must be a regular file: {path}")
        if before.st_size <= 0 or before.st_size > maximum:
            raise ValueError(f"{label} has invalid size: {path}")
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, 1024 * 1024))
            if not chunk:
                raise ValueError(f"{label} changed during read: {path}")
            chunks.append(chunk)
            remaining -= len(chunk)
        after = os.fstat(descriptor)
        if _file_identity(before) != _file_identity(after):
            raise ValueError(f"{label} changed during read: {path}")
        return b"".join(chunks), _file_identity(after)
    finally:
        os.close(descriptor)


def _safe_basename(value: Any, *, suffix: str, label: str) -> str:
    if (
        not isinstance(value, str)
        or Path(value).name != value
        or not value.endswith(suffix)
    ):
        raise ValueError(f"invalid {label}")
    return value


def _validate_event_ids(value: Any, *, label: str) -> tuple[str, ...]:
    if (
        not isinstance(value, list)
        or not value
        or len(value) != len(set(value))
        or any(
            not isinstance(event_id, str)
            or not event_id.startswith("sha256:")
            or not _valid_sha256(event_id.removeprefix("sha256:"))
            for event_id in value
        )
    ):
        raise ValueError(f"invalid {label}")
    return tuple(value)


def _load_archive_index(index_path: Path) -> dict[str, Any] | None:
    identity = _regular_file_identity(
        index_path,
        maximum=MAX_ARCHIVE_INDEX_BYTES,
        label="Chronik archive index",
        allow_missing=True,
    )
    if identity is None:
        _ARCHIVE_INDEX_CACHE.pop(index_path, None)
        return None
    cached = _ARCHIVE_INDEX_CACHE.get(index_path)
    if cached is not None and cached[0] == identity:
        return cached[1]
    loaded = _read_regular_file(
        index_path,
        maximum=MAX_ARCHIVE_INDEX_BYTES,
        label="Chronik archive index",
    )
    assert loaded is not None
    raw, read_identity = loaded
    if read_identity != identity:
        raise ValueError("Chronik archive index changed before read")
    if not raw.endswith(b"\n"):
        raise ValueError("Chronik archive index is incomplete")
    try:
        index = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("Chronik archive index is invalid JSON") from exc
    expected_keys = {
        "authoritative",
        "does_not_establish",
        "domain",
        "historical_only",
        "index_sha256",
        "manifest_count",
        "manifests",
        "reconstructible",
        "schema_version",
        "source_count",
        "sources",
    }
    if not isinstance(index, dict) or set(index) != expected_keys:
        raise ValueError("Chronik archive index has invalid fields")
    if (
        index["schema_version"] != ARCHIVE_INDEX_SCHEMA
        or index["domain"] != "agent.ledger"
        or index["historical_only"] is not True
        or index["authoritative"] is not False
        or index["reconstructible"] is not True
    ):
        raise ValueError("Chronik archive index has invalid contract")
    claimed_digest = index.get("index_sha256")
    unsigned = dict(index)
    unsigned.pop("index_sha256", None)
    if not _valid_sha256(claimed_digest) or claimed_digest != _sha256_bytes(
        _canonical_bytes(unsigned)
    ):
        raise ValueError("Chronik archive index digest mismatch")
    manifests = index.get("manifests")
    if not isinstance(manifests, list):
        raise ValueError("Chronik archive index manifests are invalid")
    normalized_manifests: list[dict[str, str]] = []
    manifest_names: list[str] = []
    for manifest in manifests:
        if not isinstance(manifest, dict) or set(manifest) != {"file", "sha256"}:
            raise ValueError("Chronik archive index manifest fields are invalid")
        manifest_name = _safe_basename(
            manifest.get("file"), suffix=".manifest.json", label="manifest file"
        )
        manifest_digest = manifest.get("sha256")
        if not _valid_sha256(manifest_digest):
            raise ValueError("Chronik archive index manifest digest is invalid")
        manifest_names.append(manifest_name)
        normalized_manifests.append(
            {"file": manifest_name, "sha256": manifest_digest}
        )
    if manifest_names != sorted(manifest_names) or len(manifest_names) != len(
        set(manifest_names)
    ):
        raise ValueError("Chronik archive index manifests are not unique and sorted")
    sources = index.get("sources")
    if not isinstance(sources, list):
        raise ValueError("Chronik archive index sources are invalid")
    normalized_sources: dict[str, list[dict[str, Any]]] = {}
    ordered_generations: list[tuple[str, str]] = []
    for source in sources:
        if not isinstance(source, dict) or set(source) != {
            "event_ids",
            "manifest_index",
            "source_name",
            "source_sha256",
        }:
            raise ValueError("Chronik archive index source fields are invalid")
        source_name = _safe_basename(
            source.get("source_name"), suffix=".jsonl", label="source name"
        )
        source_digest = source.get("source_sha256")
        manifest_index = source.get("manifest_index")
        if (
            not _valid_sha256(source_digest)
            or type(manifest_index) is not int
            or manifest_index < 0
            or manifest_index >= len(normalized_manifests)
        ):
            raise ValueError("Chronik archive index source contract is invalid")
        generation = (source_name, source_digest)
        ordered_generations.append(generation)
        normalized_sources.setdefault(source_name, []).append(
            {
                "source_sha256": source_digest,
                "event_ids": _validate_event_ids(
                    source.get("event_ids"), label="archive event ids"
                ),
                "manifest_index": manifest_index,
            }
        )
    if ordered_generations != sorted(ordered_generations) or len(
        ordered_generations
    ) != len(set(ordered_generations)):
        raise ValueError(
            "Chronik archive index source generations are not unique and sorted"
        )
    if (
        type(index.get("manifest_count")) is not int
        or index["manifest_count"] != len(normalized_manifests)
        or type(index.get("source_count")) is not int
        or index["source_count"] != len(ordered_generations)
    ):
        raise ValueError("Chronik archive index inventory mismatch")
    normalized = {
        "index_sha256": claimed_digest,
        "manifests": normalized_manifests,
        "sources": normalized_sources,
    }
    _ARCHIVE_INDEX_CACHE[index_path] = (read_identity, normalized)
    return normalized


def _load_manifest_sources(
    manifest_path: Path,
    *,
    expected_sha256: str,
) -> dict[str, dict[str, Any]]:
    identity = _regular_file_identity(
        manifest_path,
        maximum=MAX_BUNDLE_MANIFEST_BYTES,
        label="Chronik bundle manifest",
    )
    assert identity is not None
    cached = _MANIFEST_CACHE.get(manifest_path)
    if cached is not None and cached[0] == identity:
        cached_value = cached[1]
        bundle_path = manifest_path.parent / cached_value["bundle_file"]
        try:
            bundle_stat = bundle_path.stat(follow_symlinks=False)
        except OSError as exc:
            raise ValueError("Chronik bundle cannot be inspected safely") from exc
        if (
            cached_value["manifest_sha256"] != expected_sha256
            or not stat.S_ISREG(bundle_stat.st_mode)
            or _file_identity(bundle_stat) != cached_value["bundle_identity"]
        ):
            _MANIFEST_CACHE.pop(manifest_path, None)
        else:
            return cached_value["sources"]
    loaded = _read_regular_file(
        manifest_path,
        maximum=MAX_BUNDLE_MANIFEST_BYTES,
        label="Chronik bundle manifest",
    )
    assert loaded is not None
    raw, read_identity = loaded
    if read_identity != identity:
        raise ValueError("Chronik bundle manifest changed before read")
    if not raw.endswith(b"\n"):
        raise ValueError("Chronik bundle manifest is incomplete")
    try:
        manifest = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("Chronik bundle manifest is invalid JSON") from exc
    expected_keys = {
        "bundle_bytes",
        "bundle_file",
        "bundle_sha256",
        "created_at",
        "does_not_establish",
        "domain",
        "event_count",
        "historical_only",
        "manifest_sha256",
        "schema_version",
        "source_count",
        "sources",
    }
    if not isinstance(manifest, dict) or set(manifest) != expected_keys:
        raise ValueError("Chronik bundle manifest has invalid fields")
    claimed_manifest_digest = manifest.get("manifest_sha256")
    unsigned_manifest = dict(manifest)
    unsigned_manifest.pop("manifest_sha256", None)
    if (
        manifest["schema_version"] != BUNDLE_MANIFEST_SCHEMA
        or manifest["domain"] != "agent.ledger"
        or manifest["historical_only"] is not True
        or not _valid_sha256(claimed_manifest_digest)
        or claimed_manifest_digest != _sha256_bytes(_canonical_bytes(unsigned_manifest))
        or claimed_manifest_digest != expected_sha256
    ):
        raise ValueError("Chronik bundle manifest contract mismatch")
    bundle_name = _safe_basename(
        manifest.get("bundle_file"), suffix=".bundle.jsonl", label="bundle file"
    )
    bundle_digest = manifest.get("bundle_sha256")
    if not _valid_sha256(bundle_digest):
        raise ValueError("Chronik bundle digest is invalid")
    bundle_path = manifest_path.parent / bundle_name
    loaded_bundle = _read_regular_file(
        bundle_path, maximum=MAX_BUNDLE_BYTES, label="Chronik bundle"
    )
    assert loaded_bundle is not None
    bundle_raw, bundle_identity = loaded_bundle
    if (
        _sha256_bytes(bundle_raw) != bundle_digest
        or type(manifest.get("bundle_bytes")) is not int
        or manifest["bundle_bytes"] != len(bundle_raw)
    ):
        raise ValueError("Chronik bundle content mismatch")
    source_records = manifest.get("sources")
    if not isinstance(source_records, list):
        raise ValueError("Chronik bundle sources are invalid")
    sources: dict[str, dict[str, Any]] = {}
    total_events = 0
    for record in source_records:
        expected_source_keys = {
            "event_ids",
            "offset",
            "record_sha256",
            "schema_version",
            "source_bytes",
            "source_name",
            "source_path",
            "source_sha256",
            "terminal_kind",
        }
        if not isinstance(record, dict) or set(record) != expected_source_keys:
            raise ValueError("Chronik bundle source fields are invalid")
        claimed_record_digest = record.get("record_sha256")
        unsigned_record = dict(record)
        unsigned_record.pop("record_sha256", None)
        source_name = _safe_basename(
            record.get("source_name"), suffix=".jsonl", label="bundle source name"
        )
        event_ids = _validate_event_ids(
            record.get("event_ids"), label="bundle event ids"
        )
        offset = record.get("offset")
        source_bytes = record.get("source_bytes")
        source_digest = record.get("source_sha256")
        if (
            record.get("schema_version") != BUNDLE_SOURCE_SCHEMA
            or not _valid_sha256(claimed_record_digest)
            or claimed_record_digest != _sha256_bytes(_canonical_bytes(unsigned_record))
            or not _valid_sha256(source_digest)
            or type(offset) is not int
            or offset < 0
            or type(source_bytes) is not int
            or source_bytes <= 0
            or offset + source_bytes > len(bundle_raw)
            or Path(str(record.get("source_path"))).name != source_name
            or source_name in sources
        ):
            raise ValueError("Chronik bundle source contract mismatch")
        source_raw = bundle_raw[offset : offset + source_bytes]
        if _sha256_bytes(source_raw) != source_digest:
            raise ValueError("Chronik bundled source digest mismatch")
        parsed_event_ids: list[str] = []
        for line in source_raw.splitlines():
            try:
                parsed_event_ids.append(json.loads(line).get("event_id"))
            except json.JSONDecodeError as exc:
                raise ValueError("Chronik bundled source is invalid JSONL") from exc
        if tuple(parsed_event_ids) != event_ids:
            raise ValueError("Chronik bundled source event mismatch")
        sources[source_name] = {
            "source_sha256": source_digest,
            "event_ids": event_ids,
        }
        total_events += len(event_ids)
    if (
        type(manifest.get("source_count")) is not int
        or manifest["source_count"] != len(sources)
        or type(manifest.get("event_count")) is not int
        or manifest["event_count"] != total_events
    ):
        raise ValueError("Chronik bundle manifest inventory mismatch")
    normalized = {
        "manifest_sha256": claimed_manifest_digest,
        "bundle_file": bundle_name,
        "bundle_identity": bundle_identity,
        "sources": sources,
    }
    _MANIFEST_CACHE[manifest_path] = (read_identity, normalized)
    return sources


def _bundle_manifest_names(bundle_dir: Path) -> tuple[str, ...]:
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(bundle_dir, flags)
    except FileNotFoundError:
        return ()
    except OSError as exc:
        raise ValueError("Chronik bundle directory cannot be opened safely") from exc
    try:
        directory_stat = os.fstat(descriptor)
        if (
            not stat.S_ISDIR(directory_stat.st_mode)
            or directory_stat.st_uid != os.geteuid()
            or directory_stat.st_mode & 0o022
        ):
            raise ValueError(
                "Chronik bundle directory must be real, owned, and not broadly writable"
            )
        names: list[str] = []
        for name in os.listdir(descriptor):
            if not name.endswith(".manifest.json"):
                continue
            manifest_stat = os.stat(
                name, dir_fd=descriptor, follow_symlinks=False
            )
            if not stat.S_ISREG(manifest_stat.st_mode):
                raise ValueError("Chronik bundle manifest must be a regular file")
            names.append(name)
        return tuple(sorted(names))
    finally:
        os.close(descriptor)


def _archived_event_ids(path: Path) -> tuple[str, ...] | None:
    bundle_dir = path.parent / "bundles"
    manifest_names = _bundle_manifest_names(bundle_dir)
    index = _load_archive_index(bundle_dir / ARCHIVE_INDEX_FILENAME)
    if index is None:
        if manifest_names:
            raise ValueError(
                "Chronik archive index is missing while bundle manifests exist"
            )
        return None
    indexed_manifest_names = tuple(
        manifest["file"] for manifest in index["manifests"]
    )
    if indexed_manifest_names != manifest_names:
        raise ValueError("Chronik archive index does not cover all bundle manifests")
    generations = index["sources"].get(path.name)
    if generations is None:
        return None
    archived_event_ids: list[str] = []
    seen_event_ids: set[str] = set()
    for indexed in generations:
        manifest = index["manifests"][indexed["manifest_index"]]
        manifest_sources = _load_manifest_sources(
            bundle_dir / manifest["file"], expected_sha256=manifest["sha256"]
        )
        bound = manifest_sources.get(path.name)
        if (
            bound is None
            or bound["source_sha256"] != indexed["source_sha256"]
            or bound["event_ids"] != indexed["event_ids"]
        ):
            raise ValueError("Chronik archive index is not bound to its manifest")
        for event_id_value in indexed["event_ids"]:
            if event_id_value not in seen_event_ids:
                seen_event_ids.add(event_id_value)
                archived_event_ids.append(event_id_value)
    return tuple(archived_event_ids)


@contextmanager
def _writer_compaction_lock(source_dir: Path):
    # Path.mkdir(parents=True) uses the default 0777 mode for ancestors.
    # Provision Grabowski's audit/state parent privately before the outbox.
    source_dir.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    source_dir.mkdir(exist_ok=True, mode=0o700)
    try:
        source_stat = source_dir.stat(follow_symlinks=False)
    except OSError as exc:
        raise ValueError("Chronik outbox directory cannot be inspected safely") from exc
    if (
        not stat.S_ISDIR(source_stat.st_mode)
        or source_stat.st_uid != os.geteuid()
        or source_stat.st_mode & 0o022
    ):
        raise ValueError(
            "Chronik outbox directory must be real, owned, and not broadly writable"
        )
    lock_path = source_dir / WRITER_COMPACTION_LOCK_FILENAME
    flags = os.O_RDWR | os.O_CREAT | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(lock_path, flags, 0o600)
    try:
        file_stat = os.fstat(descriptor)
        if (
            not stat.S_ISREG(file_stat.st_mode)
            or file_stat.st_uid != os.geteuid()
            or file_stat.st_nlink != 1
        ):
            raise ValueError(
                "Chronik writer-compaction lock must be a private owned file"
            )
        os.fchmod(descriptor, 0o600)
        deadline = time.monotonic() + WRITER_COMPACTION_LOCK_TIMEOUT_SECONDS
        acquired = False
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except BlockingIOError as exc:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(
                        "Chronik writer-compaction lock acquisition timed out"
                    ) from exc
                time.sleep(min(WRITER_COMPACTION_LOCK_POLL_SECONDS, remaining))
        try:
            yield
        finally:
            if acquired:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        os.close(descriptor)


def _append_event(path: Path, event: dict[str, Any]) -> None:
    payload = _canonical_bytes(event) + b"\n"
    # O_NONBLOCK keeps a FIFO planted at the log path from blocking the open;
    # the descriptor-based type check below then rejects it. Regular files
    # ignore the flag.
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC | os.O_NONBLOCK
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ENXIO:
            # A FIFO without a reader refuses a nonblocking write open.
            return False
        raise
    try:
        file_stat = os.fstat(descriptor)
        if not stat.S_ISREG(file_stat.st_mode):
            raise ValueError("Chronik outbox source must be a regular file")
        os.fchmod(descriptor, 0o600)
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("Chronik outbox write made no progress")
            view = view[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def event_id(event: dict[str, Any]) -> str:
    payload = dict(event)
    payload.pop("event_id", None)
    raw = canonical_json(payload)
    return "sha256:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _timestamp_from_unix(value: Any, *, field: str) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"task record is missing numeric {field}")
    timestamp = float(value)
    if not math.isfinite(timestamp):
        raise ValueError(f"task record has non-finite {field}")
    return (
        datetime.fromtimestamp(timestamp, timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _event_timestamp(record: dict[str, Any], state: str) -> str:
    if state in TERMINAL:
        if record.get("terminalized_at_unix") is not None:
            return _timestamp_from_unix(
                record["terminalized_at_unix"], field="terminalized_at_unix"
            )
        return _timestamp_from_unix(record.get("updated_at_unix"), field="updated_at_unix")
    return _timestamp_from_unix(record.get("created_at_unix"), field="created_at_unix")


def state_root(record: dict[str, Any] | None = None) -> Path:
    raw = None
    if record is not None:
        candidate = record.get(TASK_STATE_ROOT_FIELD)
        if isinstance(candidate, str) and candidate.strip():
            raw = candidate
    if raw is None:
        raw = os.environ.get(STATE_ROOT_ENV)
    return Path(raw).expanduser() if raw else Path.home() / ".local" / "state"


def run_id(record: dict[str, Any]) -> str:
    return f"task-{record['task_id']}-a{record['attempt']}"


def classify(state: str) -> tuple[str, dict[str, Any]] | None:
    if state in {"launching", "running"}:
        return "agent.run.started", {"result": "started"}
    if state == "completed":
        return "agent.run.completed", {"result": "completed"}
    if state in {"failed", "cancelled", "timed_out", "signalled"}:
        return f"agent.run.{state}", {"result": state}
    if state == "outcome_unknown":
        return "agent.run.blocked", {"result": "blocked", "blocker_code": "task-outcome-unknown"}
    return None


def _context(record: dict[str, Any]) -> dict[str, Any]:
    raw = record.get(TASK_CONTEXT_FIELD)
    if isinstance(raw, str) and raw:
        value = json.loads(raw)
    elif isinstance(raw, dict):
        value = dict(raw)
    else:
        value = {"subject_scope": "host", "host": record.get("host", "unknown"), "operation": "other", "task_class": "other"}
    if not isinstance(value, dict):
        raise ValueError("stored Chronik context must be an object")
    return value


def _subject(context: dict[str, Any]) -> dict[str, Any]:
    scope = context.get("subject_scope")
    if scope == "repository":
        subject: dict[str, Any] = {"scope": "repository", "repo": context["repo"]}
    elif scope == "host":
        subject = {"scope": "host", "host": context["host"]}
    else:
        raise ValueError("stored Chronik context has invalid subject scope")
    for key in ("branch", "head", "component", "bureau_task_id", "pr_number"):
        if context.get(key) is not None and context.get(key) != "":
            subject[key] = context[key]
    return subject


def build_event(record: dict[str, Any], state: str) -> dict[str, Any] | None:
    result = classify(state)
    if result is None:
        return None
    kind, data = result
    rid = run_id(record)
    context = _context(record)
    data = {**data, "operation": context["operation"], "task_class": context["task_class"]}
    event = {
        "schema_version": "agent-run-event.v1",
        "kind": kind,
        "ts": _event_timestamp(record, state),
        "source": {"repo": "heimgewebe/grabowski", "component": "grabowski", "run_id": rid},
        "subject": _subject(context),
        "trust_tier": "observed" if state in TERMINAL else "declared",
        "status": "active",
        "caused_by": [],
        "evidence_refs": [f"grabowski-task:{record['task_id']}", f"grabowski-unit:{record['unit']}"],
        "data": data,
    }
    event["event_id"] = event_id(event)
    return event


def outbox_path(event: dict[str, Any], root: Path | None = None) -> Path:
    rid = event["source"]["run_id"].replace("/", "_")
    return (root or state_root()) / "grabowski" / "chronik-outbox" / f"grabowski_{rid}.jsonl"


def append_unique(path: Path, event: dict[str, Any]) -> bool:
    return _append_unique(path, event)[0]


def _append_unique(
    path: Path, event: dict[str, Any]
) -> tuple[bool, dict[str, Any] | None]:
    """Append ``event`` once; return (written, archive_check_failure).

    The archive index is a derived, reconstructible deduplication aid. When it
    cannot be verified (interrupted compaction, damaged manifest/bundle, index
    drift) the event is still appended to its loose source instead of being
    dropped: Chronik's importer deduplicates by event_id and the compactor
    skips byte-identical archived generations, so a repeat costs at most one
    redundant line, while a drop loses history. The archive failure is
    returned for reporting; integrity checks themselves are unchanged.
    Event identity, lock and source-file safety still fail closed.
    """
    if event.get("event_id") != event_id(event):
        raise ValueError("event_id does not match payload")
    archive_failure: dict[str, Any] | None = None
    with _writer_compaction_lock(path.parent):
        try:
            archived_event_ids = _archived_event_ids(path)
        except (OSError, ValueError) as exc:
            archived_event_ids = None
            archive_failure = {
                "status": "unverified",
                "error_class": type(exc).__name__,
                "error": _bounded_error_text(exc),
            }
        if archived_event_ids is not None and event["event_id"] in archived_event_ids:
            return False, None
        if path.exists():
            loaded = _read_regular_file(
                path, maximum=MAX_BUNDLE_BYTES, label="Chronik outbox source"
            )
            assert loaded is not None
            raw, _ = loaded
            for line in raw.splitlines():
                if not line.strip():
                    continue
                try:
                    existing = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if existing.get("event_id") != event["event_id"]:
                    continue
                if canonical_json(existing) != canonical_json(event):
                    raise ValueError(
                        "event_id already exists with different payload"
                    )
                return False, archive_failure
        _append_event(path, event)
        return True, archive_failure


def _event_should_be_recorded(event: dict[str, Any]) -> bool:
    kind = event.get("kind")
    if kind in ALWAYS_RETAINED_TERMINAL_EVENT_KINDS:
        return True
    if kind not in {"agent.run.started", "agent.run.completed"}:
        return False
    data = event.get("data")
    return (
        isinstance(data, dict)
        and data.get("operation") in HIGH_VALUE_LIFECYCLE_OPERATIONS
    )


def _record_enabled_for_state(record: dict[str, Any], state: str) -> bool:
    return record_enabled(record) or state in DEFAULT_CAPTURED_FAILURE_STATES


def record_task_state(record: dict[str, Any], state: str) -> dict[str, Any]:
    if not _record_enabled_for_state(record, state):
        return {"enabled": False, "written": False}
    event = build_event(record, state)
    if event is None or not _event_should_be_recorded(event):
        return {"enabled": True, "written": False}
    path = outbox_path(event, state_root(record))
    written, archive_failure = _append_unique(path, event)
    result = {"enabled": True, "written": written, "path": str(path), "kind": event["kind"]}
    if archive_failure is not None:
        result["archive_check"] = archive_failure
    return result


_KNOWLEDGE_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9:/._@#-]{0,199}\Z")


def build_terminal_knowledge(record: dict[str, Any], state: str) -> dict[str, Any] | None:
    """Preserve observed high-value task outcomes, never claim verified fixes."""
    # outcome_unknown is a refreshable observation, not a terminal task state.
    # Only the task lifecycle's final states have stable capture identity/time.
    if state not in {"completed", "failed", "cancelled", "timed_out", "signalled"}:
        return None
    if state == "completed" and record_enabled(record):
        # agent.ledger already records agent.run.completed for every
        # high-value operation, with the same task reference. A knowledge
        # note would only repeat it (88 of 97 terminal notes, 22.-29.12.).
        # Failures, cancellations and signals stay knowledge: they carry the
        # causes later searches look for.
        return None
    context = _context(record)
    operation = context.get("operation")
    if operation not in HIGH_VALUE_LIFECYCLE_OPERATIONS:
        return None
    key = {"repository": "repo", "host": "host"}.get(context.get("subject_scope"))
    if key is None:
        raise ValueError("invalid terminal knowledge target scope")
    target, task_id, attempt = context.get(key), record.get("task_id"), record.get("attempt")
    if not isinstance(target, str) or not _KNOWLEDGE_REF.fullmatch(target):
        raise ValueError("invalid terminal knowledge target")
    if not isinstance(task_id, str) or re.fullmatch(r"[0-9a-f]{24}", task_id) is None:
        raise ValueError("invalid terminal knowledge task ID")
    if type(attempt) is not int or not 1 <= attempt <= 1000000:
        raise ValueError("invalid terminal knowledge attempt")
    source = {"system": "heimgewebe/grabowski", "component": "task-terminalization"}
    record_key = f"task:{task_id}:attempt:{attempt}:operation:{operation}:state:{state}"
    subject = {key: target, "task_id": task_id}
    if context.get("component") is not None:
        component = context["component"]
        # The task-context API accepts trimmed, non-control Unicode text up to
        # 160 chars. Keep that contract at capture time (Chronik validates too).
        if (not isinstance(component, str) or not component or
                component.strip() != component or len(component) > 160 or
                any(ord(char) < 32 or ord(char) == 127 for char in component)):
            raise ValueError("invalid terminal knowledge component")
        subject["component"] = component
    if context.get("pr_number") is not None:
        pr = context["pr_number"]
        if type(pr) is not int or not 1 <= pr <= 2147483647:
            raise ValueError("invalid terminal knowledge PR")
        subject["pr_number"] = pr
    refs = [f"grabowski-task:{task_id}"]
    if _valid_sha256(record.get("lifecycle_receipt_sha256")):
        refs.append(f"grabowski-receipt:{record['lifecycle_receipt_sha256']}")
    event = {
        "schema_version": "chronik-knowledge-event.v1",
        "event_id": "sha256:" + _sha256_bytes(_canonical_bytes([source, record_key])),
        "record_key": record_key, "kind": "knowledge.insight.published.v1",
        "ts": _event_timestamp(record, state),
        "source": source, "subject": subject,
        "knowledge_type": "operation", "epistemic_status": "observed",
        "statement": (
            f"Grabowski task {task_id} reached {state} for {operation} on "
            f"{key} {target}; task outcome does not verify production."
        ),
        "evidence_refs": refs, "relations": [],
    }
    if len(_canonical_bytes(event)) > 16384:
        raise ValueError("terminal knowledge exceeds record budget")
    return event


def terminal_knowledge_capture_status(record: dict[str, Any], state: str) -> dict[str, Any]:
    """A source queue is pending, never canonical-readback verified."""
    event = build_terminal_knowledge(record, state)
    if event is None:
        return {"classification": "not_required"}
    return _knowledge_capture_status(state_root(record) / "grabowski" / "chronik-outbox", event)


def _knowledge_capture_status(root: Path, event: dict[str, Any]) -> dict[str, Any]:
    path = root / "knowledge" / (event["event_id"][7:] + ".json")
    try:
        loaded = _read_regular_file(
            path, maximum=16385, label="terminal knowledge", allow_missing=True
        )
        if loaded is None:
            return {"classification": "capture_missing", "event_id": event["event_id"]}
        if loaded[0] != _canonical_bytes(event) + b"\n":
            return {"classification": "capture_invalid", "event_id": event["event_id"]}
    except (OSError, ValueError):
        return {"classification": "capture_invalid", "event_id": event["event_id"]}
    return {"classification": "queued_unverified", "event_id": event["event_id"],
            "outbox_sha256": _sha256_bytes(loaded[0]), "ledger_verified": False}



def knowledge_captured_at(event_id: str) -> float | None:
    """Capture time of one knowledge outbox record, or None if it holds none.

    Sources stay in the outbox after import, so this alone never proves that a
    record is pending: combine it with a complete ledger miss.
    """
    if (not isinstance(event_id, str) or not event_id.startswith("sha256:")
            or not _valid_sha256(event_id[7:])):
        return None
    loaded = _read_regular_file(
        state_root() / "grabowski" / "chronik-outbox" / "knowledge" / (event_id[7:] + ".json"),
        maximum=16385, label="knowledge outbox record", allow_missing=True,
    )
    if loaded is None:
        return None
    raw, identity = loaded
    event = json.loads(raw)
    if not isinstance(event, dict) or event.get("event_id") != event_id:
        raise ValueError("knowledge outbox record does not match its identity")
    return identity[3] / 1e9


def _fsync_knowledge_directory_chain(directory: Path) -> None:
    # A newly created outbox or knowledge/ directory is not durable simply
    # because its contents are fsynced. Replays must also close this gap.
    current = directory.resolve(strict=True)
    while True:
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(current, flags)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        if current.parent == current:
            break
        current = current.parent


def capture_terminal_knowledge(record: dict[str, Any], state: str) -> dict[str, Any]:
    event = build_terminal_knowledge(record, state)
    if event is None:
        return {"classification": "not_required"}
    return _capture_knowledge_event(state_root(record) / "grabowski" / "chronik-outbox", event)


def _capture_knowledge_event(root: Path, event: dict[str, Any]) -> dict[str, Any]:
    path = root / "knowledge" / (event["event_id"][7:] + ".json")
    raw = _canonical_bytes(event) + b"\n"
    with _writer_compaction_lock(root):
        path.parent.mkdir(mode=0o700, exist_ok=True)
        parent_stat = path.parent.lstat()
        if (not stat.S_ISDIR(parent_stat.st_mode) or
                parent_stat.st_uid != os.geteuid() or parent_stat.st_mode & 0o022):
            raise ValueError("knowledge outbox directory is not private and owned")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(path, flags, 0o600)
        except FileExistsError:
            # The first attempt may have created a complete visible source but
            # failed fsync. Identity comparison alone cannot acknowledge it.
            read_flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
            if hasattr(os, "O_NOFOLLOW"):
                read_flags |= os.O_NOFOLLOW
            descriptor = os.open(path, read_flags)
            with os.fdopen(descriptor, "rb") as handle:
                source_stat = os.fstat(handle.fileno())
                if (not stat.S_ISREG(source_stat.st_mode) or
                        source_stat.st_size != len(raw) or
                        handle.read(len(raw) + 1) != raw):
                    raise ValueError("knowledge identity conflict or incomplete source")
                os.fsync(handle.fileno())
            _fsync_knowledge_directory_chain(path.parent)
            status = _knowledge_capture_status(root, event)
            if status["classification"] != "queued_unverified":
                raise ValueError("knowledge identity conflict or incomplete source")
            return {**status, "new": False}
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        _fsync_knowledge_directory_chain(path.parent)
    status = _knowledge_capture_status(root, event)
    if status["classification"] != "queued_unverified":
        raise ValueError("knowledge source readback failed")
    return {**status, "new": True}


def capture_convergence_knowledge(
    result: dict[str, Any], *, outbox_root: Path, host: str,
    gate_record: dict[str, Any] | None = None, gate_audit_sha256: str | None = None,
) -> dict[str, Any]:
    """Capture a real, receipt-bound assessment or audited closure decision.

    Only server-owned effect paths call this function. Diagnostic read-only
    assessments remain read-only. No raw request, paths, claims or user text
    enter the existing semantic knowledge ledger.
    """
    receipt = result.get("receipt")
    output = result.get("output")
    if not isinstance(receipt, dict) or not isinstance(output, dict):
        raise ValueError("convergence result receipt missing")
    digest = result.get("receipt_sha256")
    if (
        not _valid_sha256(digest)
        or receipt.get("receipt_sha256") != digest
        or _sha256_bytes(_canonical_bytes({
            key: value for key, value in receipt.items() if key != "receipt_sha256"
        })) != digest
        or receipt.get("output_sha256") != _sha256_bytes(_canonical_bytes(output))
        or receipt.get("status") != result.get("status")
    ):
        raise ValueError("convergence receipt binding invalid")
    timestamp = receipt.get("ended_at")
    if not isinstance(timestamp, str) or not timestamp or len(timestamp) > 40:
        raise ValueError("convergence receipt timestamp invalid")
    if not isinstance(host, str) or not _KNOWLEDGE_REF.fullmatch(host) or "/" in host:
        raise ValueError("convergence producer host invalid")
    grip = receipt.get("grip")
    if not isinstance(grip, dict):
        raise ValueError("convergence grip identity missing")
    refs = [f"grabowski-grip-receipt:{digest}", f"sha256:{receipt['output_sha256']}"]
    if gate_record is None:
        if gate_audit_sha256 is not None or grip.get("name") != "convergence-assess":
            raise ValueError("unexpected convergence assessment origin")
        assessment = output.get("assessment")
        if not isinstance(assessment, dict):
            # A preflight/transport failure is not an evaluated assessment.
            return {"classification": "not_required", "ledger_verified": False}
        status = assessment.get("status")
        if (
            output.get("kind") != "grabowski.convergence_assessment"
            or status not in {
                "terminally_closed", "transition_allowed", "evidence_missing",
                "conflicting_evidence", "source_stale", "blocked",
            }
            or output.get("closure_allowed") is not (status == "terminally_closed")
            or output.get("decision") != (
                "allow_closure" if status == "terminally_closed" else "block_closure"
            )
            or result.get("status") != (
                "passed" if status == "terminally_closed" else "blocked"
            )
            or not _valid_sha256(output.get("request_sha256"))
            or not _valid_sha256(assessment.get("profile_sha256"))
            or not isinstance(output.get("protocol_head"), str)
            or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", output["protocol_head"])
        ):
            raise ValueError("convergence assessment identity or outcome invalid")
        component = "convergence-assess"
        record_key = f"convergence-assess:{digest}"
        statement = f"Convergence assessment returned {status}; supplied evidence only, not a system completion."
        refs.extend((
            f"sha256:{output['request_sha256']}",
            f"sha256:{assessment['profile_sha256']}",
            f"git:heimgewebe/konvergenzregelkreis@{output['protocol_head']}",
        ))
    else:
        if (
            grip.get("name") != "operator-obligation-close"
            or not _valid_sha256(gate_audit_sha256)
            or gate_record.get("operation") != "operator-obligation-convergence-gate-result"
            or gate_record.get("grip_receipt_sha256") != digest
        ):
            raise ValueError("convergence gate audit identity invalid")
        if gate_record.get("requested_outcome") != "completed":
            return {"classification": "not_required", "ledger_verified": False}
        outcome = gate_record.get("convergence_gate_outcome")
        if outcome not in {
            "pass", "blocked", "pending", "not_applicable",
            "explicit_non_systemic", "explicit_non_systemic_bypass",
        }:
            raise ValueError("unknown convergence gate outcome")
        component = "operator-obligation-convergence-gate-result"
        record_key = f"convergence-gate:{gate_audit_sha256}"
        statement = f"Operator obligation convergence gate returned {outcome}; audited close decision, not a standalone assessment."
        refs.append(f"grabowski-audit:{gate_audit_sha256}")
        for key in ("convergence_receipt_sha256", "close_file_sha256"):
            value = gate_record.get(key)
            if value is not None:
                if not _valid_sha256(value):
                    raise ValueError("invalid convergence gate evidence digest")
                refs.append(f"sha256:{value}")
    source = {"system": "heimgewebe/grabowski", "component": component}
    event = {
        "schema_version": "chronik-knowledge-event.v1",
        "event_id": "sha256:" + _sha256_bytes(_canonical_bytes([source, record_key])),
        "record_key": record_key, "kind": "knowledge.insight.published.v1",
        "ts": timestamp, "source": source,
        "subject": {"host": host, "component": "convergence-assess"},
        "knowledge_type": "operation", "epistemic_status": "observed",
        "statement": statement, "evidence_refs": list(dict.fromkeys(refs)),
        "relations": [],
    }
    return _capture_knowledge_event(outbox_root, event)


def _bounded_error_text(exc: BaseException) -> str:
    text = " ".join(str(exc).split())
    if len(text) > MAX_WRITE_FAILURE_MESSAGE_CHARS:
        text = text[: MAX_WRITE_FAILURE_MESSAGE_CHARS - 3] + "..."
    return text


def _write_failure_log_path(record: dict[str, Any]) -> Path:
    try:
        root = state_root(record)
    except Exception:
        root = state_root(None)
    return root / "grabowski" / WRITE_FAILURE_LOG_FILENAME


def _append_write_failure_line(path: Path, line: bytes) -> bool:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # O_NONBLOCK keeps a FIFO planted at the log path from blocking the open;
    # the descriptor-based type check below then rejects it. Regular files
    # ignore the flag.
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC | os.O_NONBLOCK
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ENXIO:
            # A FIFO without a reader refuses a nonblocking write open.
            return False
        raise
    try:
        file_stat = os.fstat(descriptor)
        if (not stat.S_ISREG(file_stat.st_mode)
                or file_stat.st_uid != os.geteuid()):
            return False
        if file_stat.st_size + len(line) > MAX_WRITE_FAILURE_LOG_BYTES:
            return False
        os.fchmod(descriptor, 0o600)
        os.write(descriptor, line)
        return True
    finally:
        os.close(descriptor)


def _alert_write_failure(entry: dict[str, Any]) -> bool:
    import grabowski_alert_outbox as alert_outbox
    day = entry["ts"][:10]
    fields = {
        "stage": entry["stage"],
        "error": (
            entry["error_class"]
            if re.fullmatch(r"[A-Za-z][A-Za-z0-9.]{0,63}", entry["error_class"])
            else "unclassified"
        ),
        "written": "yes" if entry["written"] else "no",
    }
    task_id = entry.get("task_id")
    if isinstance(task_id, str) and re.fullmatch(r"[0-9a-f]{24}", task_id):
        fields["task"] = task_id
    alert_outbox.enqueue_and_schedule(
        event_class="service_failure",
        producer=WRITE_FAILURE_ALERT_PRODUCER,
        correlation_key="chronik-write:" + entry["stage"],
        deduplication_key=":".join((entry["fingerprint"], day)),
        subject="chronik-write",
        fields=fields,
    )
    return True


def report_write_failure(
    record: dict[str, Any],
    state: str,
    *,
    stage: str,
    error_class: str,
    error: str,
    written: bool,
) -> dict[str, Any]:
    """Make one write-path failure visible. Never raises."""
    try:
        task_id = record.get("task_id") if isinstance(record, dict) else None
        attempt = record.get("attempt") if isinstance(record, dict) else None
        fingerprint = _sha256_bytes(
            _canonical_bytes([stage, error_class, error])
        )[:16]
        entry = {
            "schema_version": "grabowski-chronik-write-failure.v1",
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "stage": stage,
            "state": state if isinstance(state, str) else None,
            "task_id": task_id if isinstance(task_id, str) else None,
            "attempt": attempt if type(attempt) is int else None,
            "error_class": error_class,
            "error": error,
            "written": bool(written),
            "fingerprint": fingerprint,
        }
        line = canonical_json(entry)
    except Exception:
        return {"reported": False}
    outcome: dict[str, Any] = {"reported": True, "fingerprint": fingerprint}
    try:
        print(WRITE_FAILURE_LOG_PREFIX + line, file=sys.stderr, flush=True)
    except Exception:
        outcome["journal"] = False
    try:
        outcome["logged"] = _append_write_failure_line(
            _write_failure_log_path(record), (line + "\n").encode("utf-8")
        )
    except Exception:
        outcome["logged"] = False
    try:
        outcome["alert_queued"] = _alert_write_failure(entry)
    except Exception:
        # Alerting must never change the task transition.
        outcome["alert_queued"] = False
    return outcome


def record_task_state_safely(record: dict[str, Any], state: str) -> dict[str, Any]:
    """Single write boundary for task-state history.

    Callers deliberately ignore the result; every failure is reported here.
    """
    try:
        result = record_task_state(record, state)
    except Exception as exc:
        result = {"enabled": _record_enabled_for_state(record, state),
                  "written": False, "error": str(exc)}
        result["failure_report"] = report_write_failure(
            record, state, stage="agent-event",
            error_class=type(exc).__name__, error=_bounded_error_text(exc),
            written=False,
        )
    else:
        archive = result.get("archive_check")
        if isinstance(archive, dict):
            result["failure_report"] = report_write_failure(
                record, state, stage="archive-check",
                error_class=str(archive.get("error_class")),
                error=str(archive.get("error")),
                written=bool(result.get("written")),
            )
    try:
        knowledge = capture_terminal_knowledge(record, state)
        if knowledge["classification"] != "not_required":
            result["knowledge_capture"] = knowledge
    except Exception as exc:
        result["knowledge_capture"] = {
            "classification": "capture_missing_or_invalid",
            "error_class": type(exc).__name__, "ledger_verified": False,
            "failure_report": report_write_failure(
                record, state, stage="knowledge",
                error_class=type(exc).__name__,
                error=_bounded_error_text(exc), written=False,
            ),
        }
    return result


def plexer_events_url(raw: str | None = None) -> str | None:
    value = raw if raw is not None else os.environ.get(PLEXER_EVENTS_URL_ENV)
    if not isinstance(value, str):
        return None
    stripped = value.strip().rstrip("/")
    if not stripped:
        return None
    if stripped.endswith("/v1/events"):
        return stripped
    return f"{stripped}/v1/events"


def send_event_to_plexer(
    event: dict[str, Any],
    url: str | None = None,
    timeout_seconds: float = 5.0,
) -> dict[str, Any]:
    target = plexer_events_url(url)
    if target is None:
        return {"configured": False, "sent": False, "retryable": False}
    request = Request(
        target,
        data=canonical_json(event).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=timeout_seconds) as response:
            status_code = int(getattr(response, "status", response.getcode()))
        return {"configured": True, "sent": 200 <= status_code < 300, "retryable": status_code == 429 or status_code >= 500, "status_code": status_code}
    except HTTPError as exc:
        return {"configured": True, "sent": False, "retryable": exc.code == 429 or exc.code >= 500, "status_code": exc.code, "error": str(exc)}
    except (TimeoutError, URLError, OSError) as exc:
        return {"configured": True, "sent": False, "retryable": True, "error": str(exc)}


def send_event_to_plexer_safely(
    event: dict[str, Any],
    url: str | None = None,
    timeout_seconds: float = 5.0,
) -> dict[str, Any]:
    try:
        return send_event_to_plexer(event, url=url, timeout_seconds=timeout_seconds)
    except Exception as exc:
        return {"configured": plexer_events_url(url) is not None, "sent": False, "retryable": True, "error": str(exc)}


def flush_outbox_file_to_plexer(
    path: Path,
    url: str | None = None,
    timeout_seconds: float = 5.0,
) -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            results.append({"line": line_number, "sent": False, "retryable": False, "error": f"invalid json: {exc}"})
            continue
        result = send_event_to_plexer_safely(event, url=url, timeout_seconds=timeout_seconds)
        result["line"] = line_number
        results.append(result)
    return {
        "events": len(results),
        "sent": sum(1 for result in results if result.get("sent") is True),
        "results": results,
    }


_EVENT_TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "kind",
        "ts",
        "source",
        "subject",
        "trust_tier",
        "status",
        "caused_by",
        "evidence_refs",
        "data",
        "event_id",
    }
)
_EVENT_SOURCE_KEYS = frozenset({"repo", "component", "run_id"})
_EVENT_SUBJECT_REPOSITORY_KEYS = frozenset(
    {"scope", "repo", "branch", "head", "component", "bureau_task_id", "pr_number"}
)
_EVENT_SUBJECT_HOST_KEYS = frozenset(
    {"scope", "host", "component", "bureau_task_id", "pr_number"}
)
_EVENT_DATA_KEYS = frozenset({"result", "operation", "task_class", "blocker_code"})
_EVENT_OPERATIONS = frozenset(
    {"implement", "review", "merge", "deploy", "runtime_verify", "recovery", "other"}
)
_EVENT_TASK_CLASSES = frozenset(
    {
        "coding",
        "review",
        "merge",
        "deploy",
        "runtime_verify",
        "recovery",
        "maintenance",
        "diagnostic",
        "other",
    }
)
_V0_EVENT_BLOCKER_CODES = frozenset(
    {"task-failed", "task-cancelled", "task-timed-out", "task-signalled", "task-outcome-unknown"}
)
_V1_EVENT_BLOCKER_CODES = frozenset({"task-outcome-unknown"})
_V0_EVENT_KIND_RESULT = {
    "agent.run.started": "started",
    "agent.run.completed": "completed",
    "agent.run.blocked": "blocked",
}
_V1_EVENT_KIND_RESULT = {
    "agent.run.started": "started",
    "agent.run.completed": "completed",
    "agent.run.failed": "failed",
    "agent.run.cancelled": "cancelled",
    "agent.run.timed_out": "timed_out",
    "agent.run.signalled": "signalled",
    "agent.run.blocked": "blocked",
}
_RUN_ID_PATTERN = re.compile(r"task-([0-9a-f]{24})-a([1-9][0-9]*)\Z")
_EVENT_TIMESTAMP_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")


def _validate_agent_run_event_shape(event: Any, *, label: str) -> None:
    """Validate current v1 events while retaining exact legacy v0 readability."""
    if not isinstance(event, dict) or set(event) != _EVENT_TOP_LEVEL_KEYS:
        raise ValueError(f"{label} has invalid fields")
    schema_version = event.get("schema_version")
    if schema_version == "agent-run-event.v0":
        kind_results = _V0_EVENT_KIND_RESULT
        blocker_codes = _V0_EVENT_BLOCKER_CODES
    elif schema_version == "agent-run-event.v1":
        kind_results = _V1_EVENT_KIND_RESULT
        blocker_codes = _V1_EVENT_BLOCKER_CODES
    else:
        raise ValueError(f"{label} has invalid schema")
    kind = event.get("kind")
    if kind not in kind_results:
        raise ValueError(f"{label} has unsupported kind")
    ts = event.get("ts")
    if not isinstance(ts, str) or not _EVENT_TIMESTAMP_PATTERN.match(ts):
        raise ValueError(f"{label} has an invalid timestamp")
    source = event.get("source")
    if (
        not isinstance(source, dict)
        or set(source) != _EVENT_SOURCE_KEYS
        or source.get("repo") != "heimgewebe/grabowski"
        or source.get("component") != "grabowski"
        or not isinstance(source.get("run_id"), str)
        or not _RUN_ID_PATTERN.match(source["run_id"])
    ):
        raise ValueError(f"{label} is not from Grabowski")
    subject = event.get("subject")
    if not isinstance(subject, dict):
        raise ValueError(f"{label} has an invalid subject")
    scope = subject.get("scope")
    if scope == "repository":
        if (
            set(subject) - _EVENT_SUBJECT_REPOSITORY_KEYS
            or not isinstance(subject.get("repo"), str)
            or not subject["repo"]
            or any(
                key in subject and (not isinstance(subject[key], str) or not subject[key])
                for key in ("branch", "head")
            )
        ):
            raise ValueError(f"{label} has an invalid repository subject")
    elif scope == "host":
        if (
            set(subject) - _EVENT_SUBJECT_HOST_KEYS
            or not isinstance(subject.get("host"), str)
            or not subject["host"]
        ):
            raise ValueError(f"{label} has an invalid host subject")
    else:
        raise ValueError(f"{label} has an invalid subject scope")
    for optional_key in ("component", "bureau_task_id"):
        if optional_key in subject and (
            not isinstance(subject[optional_key], str)
            or not subject[optional_key]
            or len(subject[optional_key]) > 160
            or any(ord(character) < 32 for character in subject[optional_key])
        ):
            raise ValueError(f"{label} has invalid subject metadata")
    if "pr_number" in subject and (
        isinstance(subject["pr_number"], bool)
        or not isinstance(subject["pr_number"], int)
        or not 1 <= subject["pr_number"] <= 2_147_483_647
    ):
        raise ValueError(f"{label} has invalid subject metadata")
    if event.get("trust_tier") not in {"observed", "declared"}:
        raise ValueError(f"{label} has an invalid trust tier")
    if event.get("status") != "active":
        raise ValueError(f"{label} has an invalid status")
    if event.get("caused_by") != []:
        raise ValueError(f"{label} has an invalid caused_by")
    run_match = _RUN_ID_PATTERN.fullmatch(source["run_id"])
    assert run_match is not None
    task_id, attempt = run_match.groups()
    refs = event.get("evidence_refs")
    if refs != [
        f"grabowski-task:{task_id}",
        f"grabowski-unit:grabowski-task-{task_id}-a{attempt}.service",
    ]:
        raise ValueError(f"{label} has invalid evidence refs")
    data = event.get("data")
    expected_result = kind_results[kind]
    if (
        not isinstance(data, dict)
        or set(data) - _EVENT_DATA_KEYS
        or data.get("result") != expected_result
        or data.get("operation") not in _EVENT_OPERATIONS
        or data.get("task_class") not in _EVENT_TASK_CLASSES
    ):
        raise ValueError(f"{label} has invalid data")
    if expected_result == "blocked":
        blocker_code = data.get("blocker_code")
        if blocker_code not in blocker_codes:
            raise ValueError(f"{label} has an invalid blocker code")
    elif "blocker_code" in data:
        raise ValueError(f"{label} has an unexpected blocker code")
    if event.get("event_id") != event_id(event):
        raise ValueError(f"{label} has an invalid event_id")
    if _contains_forbidden_coding_memory_key(event):
        raise ValueError(f"{label} is not redacted")


def _contains_forbidden_coding_memory_key(value: Any) -> bool:
    if isinstance(value, dict):
        for key, nested in value.items():
            if (
                isinstance(key, str)
                and key.lower() in CODING_MEMORY_FORBIDDEN_EVENT_KEYS
            ):
                return True
            if _contains_forbidden_coding_memory_key(nested):
                return True
        return False
    if isinstance(value, list):
        return any(_contains_forbidden_coding_memory_key(item) for item in value)
    return False


def read_coding_memory_source(path: str) -> tuple[dict[str, Any], bytes]:
    """Validate one redacted Grabowski outbox JSONL and return its metadata and exact bytes.

    The returned bytes are exactly what was read and validated; callers that need to hand
    the source to an external process must stage a private copy of these bytes rather than
    re-reading (and re-trusting) the original path.
    """
    if not isinstance(path, str) or not path.strip():
        raise ValueError("Chronik outbox path must be non-empty text")
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        raise ValueError("Chronik outbox path must be absolute")
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"Chronik outbox source is unavailable: {exc}") from exc
    if resolved != candidate:
        raise ValueError("Chronik outbox path may not traverse symlinks or aliases")
    expected_parent = (state_root() / "grabowski" / "chronik-outbox").resolve()
    if resolved.parent != expected_parent:
        raise ValueError(
            "Chronik outbox source must be directly inside the configured state root"
        )
    if not resolved.name.startswith("grabowski_") or resolved.suffix != ".jsonl":
        raise ValueError("Chronik outbox source must be a Grabowski JSONL file")
    loaded = _read_regular_file(
        resolved,
        maximum=MAX_CODING_MEMORY_SOURCE_BYTES,
        label="Chronik coding-memory source",
    )
    assert loaded is not None
    raw, identity = loaded
    if not raw.endswith(b"\n"):
        raise ValueError("Chronik outbox source is incomplete")
    event_ids: list[str] = []
    canonical_events: list[bytes] = []
    for line_number, line in enumerate(raw.splitlines(), start=1):
        if not line:
            raise ValueError(f"Chronik outbox source has a blank line at {line_number}")
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"Chronik outbox source has invalid JSON at line {line_number}"
            ) from exc
        _validate_agent_run_event_shape(
            event, label=f"Chronik outbox event {line_number}"
        )
        event_ids.append(event["event_id"])
        canonical_events.append(_canonical_bytes(event))
    if not event_ids:
        raise ValueError("Chronik outbox source is empty")
    if len(event_ids) != len(set(event_ids)):
        raise ValueError("Chronik outbox source contains duplicate event IDs")
    metadata = {
        "path": str(resolved),
        "sha256": _sha256_bytes(raw),
        "bytes": len(raw),
        "event_count": len(event_ids),
        "event_ids": event_ids,
        "event_ids_sha256": _sha256_bytes(_canonical_bytes(event_ids)),
        "chronik_source_sha256": _sha256_bytes(b"\n".join(canonical_events)),
        "identity": identity,
    }
    return metadata, raw


def inspect_coding_memory_source(path: str) -> dict[str, Any]:
    """Validate and hash one redacted Grabowski outbox JSONL without mutating it."""
    metadata, _raw = read_coding_memory_source(path)
    return metadata


def coding_memory_source_unchanged(
    source: dict[str, Any],
) -> tuple[bool, str | None]:
    """Compare one source to validated metadata without reparsing JSON."""
    try:
        loaded = _read_regular_file(
            Path(source["path"]),
            maximum=MAX_CODING_MEMORY_SOURCE_BYTES,
            label="Chronik coding-memory source readback",
        )
    except (OSError, ValueError) as exc:
        return False, str(exc)
    if loaded is None:
        return False, "Chronik coding-memory source disappeared after snapshot"
    raw, identity = loaded
    unchanged = (
        _sha256_bytes(raw) == source.get("sha256")
        and len(raw) == source.get("bytes")
        and identity == source.get("identity")
    )
    return (
        unchanged,
        None if unchanged else "Chronik coding-memory source changed after snapshot",
    )


def _resolve_coding_memory_repository(configured: Path) -> Path | None:
    """Resolve a direct checkout or the canonical immutable Chronik release pointer."""
    if not configured.is_absolute():
        return None
    if not configured.is_symlink():
        return configured if configured.is_dir() else None
    if configured.name != "current":
        return None
    try:
        resolved = configured.resolve(strict=True)
    except OSError:
        return None
    releases = configured.parent / "releases"
    if (
        resolved.is_symlink()
        or not resolved.is_dir()
        or resolved.parent != releases
        or re.fullmatch(r"[0-9a-f]{40}", resolved.name) is None
    ):
        return None
    return resolved


def coding_memory_configuration() -> dict[str, Any]:
    """Resolve the optional local Chronik coding-memory CLI without requiring it."""
    configured_repository = Path(
        os.environ.get(
            CODING_MEMORY_REPO_ENV,
            str(Path.home() / ".local" / "lib" / "chronik" / "current"),
        )
    ).expanduser()
    data_dir = Path(
        os.environ.get(
            CODING_MEMORY_DATA_DIR_ENV,
            str(Path.home() / ".local" / "state" / "chronik" / "data"),
        )
    ).expanduser()
    runtime_python = Path(
        os.environ.get(
            CODING_MEMORY_PYTHON_ENV,
            sys.executable,
        )
    ).expanduser()
    repository = _resolve_coding_memory_repository(configured_repository)
    cli = (repository or configured_repository) / "tools" / "coding_memory.py"
    reason = None
    if repository is None:
        reason = "chronik_repository_unavailable"
    elif not data_dir.is_absolute():
        reason = "chronik_data_dir_unavailable"
    elif not runtime_python.is_absolute() or not runtime_python.is_file() or not os.access(runtime_python, os.X_OK):
        reason = "chronik_python_unavailable"
    elif cli.is_symlink() or not cli.is_file():
        reason = "chronik_coding_memory_cli_unavailable"
    return {
        "available": reason is None,
        "reason": reason,
        "repository": str(repository or configured_repository),
        "data_dir": str(data_dir),
        "python": str(runtime_python),
        "cli": str(cli),
    }


class ChronikKnowledgeSubject(TypedDict, total=False):
    """Transport projection of Chronik subject fields, not its semantic validator."""

    __pydantic_config__ = {"extra": "forbid", "strict": True}

    repo: str
    host: str
    service: str
    component: str
    pr_number: int
    task_id: str


def _knowledge_subject_error(subject: Any) -> str | None:
    if not isinstance(subject, dict) or not subject:
        return "subject_required"
    if set(subject) - ChronikKnowledgeSubject.__annotations__.keys():
        return "subject_fields"
    for field, value in subject.items():
        if field == "pr_number":
            if type(value) is not int or value < 1:
                return "subject_pr_number"
        elif not isinstance(value, str):
            return "subject_reference_type"
    return None


def _knowledge_cli_payload(execution: Any, allowed_codes: set[int]) -> dict[str, Any] | None:
    if (
        not isinstance(execution, dict)
        or type(execution.get("returncode")) is not int
        or execution["returncode"] not in allowed_codes
        or execution.get("timed_out") is True
        or execution.get("stdout_truncated") is True
    ):
        return None
    stdout = execution.get("stdout")
    if not isinstance(stdout, str) or len(stdout.encode("utf-8")) > 1024 * 1024:
        return None
    try:
        value = json.loads(stdout)
    except (ValueError, TypeError):
        return None
    return value if isinstance(value, dict) else None


# Exact diagnostics emitted by the canonical validator before its outbox write.
# Storage, transport and unrecognized failures must retain uncertain semantics.
_KNOWLEDGE_VALIDATION_DIAGNOSTICS = {
    "subject needs a bounded target": "subject_fields",
    "pr_number must be positive integer": "subject_pr_number",
    "invalid subject component": "subject_component",
    "invalid subject reference": "subject_reference",
    "invalid evidence reference": "evidence_reference",
    "each knowledge entry needs 1-8 distinct evidence refs": "evidence_references",
    "record_key must be a stable opaque reference": "record_key",
    "ts must be ISO-8601": "timestamp",
    "ts must be timezone-aware": "timestamp",
    "statement must be a nonempty bounded string": "statement",
    "statement must be a single minimized sentence": "statement",
    "invalid knowledge relations": "relations",
    "invalid knowledge relation": "relations",
    "duplicate knowledge relation": "relations",
    "unsupported knowledge type": "knowledge_type",
    "unsupported epistemic status": "epistemic_status",
    "knowledge event exceeds size budget": "record_size",
    "evidence_ref needs the form system:reference with only letters, digits and "
    ":/._@#-; without a link use conversation:<date>:<topic>": "evidence_reference_form",
    **{
        f"epistemic_status {_status} needs evidence beyond user-decision: and "
        "conversation: references": "evidence_beyond_origin"
        for _status in ("confirmed", "implemented", "production_verified")
    },
}
# The length is the only variable part a diagnostic may carry.
_KNOWLEDGE_LENGTH_DIAGNOSTIC = re.compile(
    r"([a-z_.]+) has [1-9][0-9]{0,8} characters, limit is [1-9][0-9]{0,4}"
)
_KNOWLEDGE_STATEMENT_LENGTH_SUFFIX = "; capture a summary and reference the full text"
_KNOWLEDGE_LENGTH_CATEGORIES = {"statement": "statement_length"}
# Static guidance only; a receipt never repeats rejected content.
_KNOWLEDGE_VALIDATION_HINTS = {
    "statement_length": (
        "statement is limited to 900 characters and is never shortened for you; "
        "capture a summary and reference the full text in evidence_refs"
    ),
    "evidence_reference_form": (
        "use system:reference with only letters, digits and :/._@#-; "
        "without a link name the origin, e.g. conversation:<date>:<topic>"
    ),
    "evidence_beyond_origin": (
        "a conversation or user decision is an origin, not evidence; add a "
        "technical source or use observed, hypothesis or decided"
    ),
}
# Mirror only the exact, pre-write _reference_text errors for caller fields.
# Unknown diagnostics still require readback. Never return the rejected text.
for _label, _category in {
    "record_key": "record_key",
    "ts": "timestamp",
    "evidence_ref": "evidence_reference",
    **{f"subject.{name}": "subject_reference" for name in ChronikKnowledgeSubject.__annotations__},
}.items():
    for _suffix in (
        "must be a nonempty bounded string", "contains a NUL character",
        "contains forbidden raw or credential-like data",
    ):
        _KNOWLEDGE_VALIDATION_DIAGNOSTICS[f"{_label} {_suffix}"] = _category
    _KNOWLEDGE_LENGTH_CATEGORIES[_label] = f"{_category}_length"


def _knowledge_capture_validation_error(execution: Any) -> str | None:
    if (
        not isinstance(execution, dict)
        or type(execution.get("returncode")) is not int
        or execution["returncode"] != 2
        or execution.get("timed_out") is True
        or execution.get("stdout_truncated") is True
        or execution.get("stderr_truncated") is True
        or execution.get("stdout", "") != ""
    ):
        return None
    stderr = execution.get("stderr")
    if not isinstance(stderr, str):
        return None
    if stderr.startswith("{"):
        # A partial, contradictory or unknown refusal still requires readback.
        if len(stderr) > 512 or stderr.count("\n") != 1 or not stderr.endswith("\n"):
            return None
        try:
            pairs = json.loads(stderr, object_pairs_hook=list)
            if (not isinstance(pairs, list) or len(pairs) != 5
                    or not all(isinstance(p, tuple) for p in pairs)):
                return None
            error = dict(pairs)
        except (ValueError, RecursionError):
            return None
        if (not isinstance(error, dict)
                or set(error) != {"kind", "phase", "code", "field", "limit"}
                or error["kind"] != "chronik.capture.rejected.v1"
                or error["phase"] != "before_write"
                or not isinstance(error["code"], str) or not isinstance(error["field"], str)):
            return None
        code, field, limit = error["code"], error["field"], error["limit"]
        if limit is not None:
            if type(limit) is not int or not 1 <= limit <= 16384:
                return None
            if (code, field, limit) == ("record_size", "record", 16384):
                return code
            if code == "statement_length" and limit != 900:
                return None
            return code if _KNOWLEDGE_LENGTH_CATEGORIES.get(field) == code else None
        if field.startswith("subject.") and field[8:] in ChronikKnowledgeSubject.__annotations__:
            if code == "subject_reference":
                return code
        fields = {
            "record_key": "record_key", "timestamp": "ts", "statement": "statement",
            "knowledge_type": "knowledge_type", "epistemic_status": "epistemic_status",
            "evidence_references": "evidence_refs", "evidence_reference": "evidence_ref",
            "evidence_reference_form": "evidence_ref", "evidence_beyond_origin": "evidence_refs",
            "subject_pr_number": "subject.pr_number", "subject_component": "subject.component",
            "subject_fields": "subject", "relations": "relations",
        }
        return code if fields.get(code) == field else None
    # Compatibility with the exact legacy CLI diagnostics during rolling upgrades.
    prefix = "chronik-knowledge: ValueError: "
    if not stderr.startswith(prefix) or not stderr.endswith("\n"):
        return None
    message = stderr[len(prefix):-1]
    category = _KNOWLEDGE_VALIDATION_DIAGNOSTICS.get(message)
    if category is not None:
        return category
    # Only the statement diagnostic carries, and must carry, the way out.
    bounded = message.removesuffix(_KNOWLEDGE_STATEMENT_LENGTH_SUFFIX)
    match = _KNOWLEDGE_LENGTH_DIAGNOSTIC.fullmatch(bounded)
    if match is None or (match[1] == "statement") is (bounded == message):
        return None
    return _KNOWLEDGE_LENGTH_CATEGORIES.get(match[1])


def knowledge_publication_readback(
    event_id: str, record_sha256: str, *, configuration: dict[str, Any],
    read_executor,
) -> dict[str, Any]:
    """One exact native Chronik ledger lookup; never capture or import here."""
    result = {
        "status": "unavailable", "event_id": event_id,
        "knowledge_record_sha256": record_sha256, "ledger_sha256": None,
    }
    if (
        not isinstance(event_id, str)
        or not event_id.startswith("sha256:")
        or not _valid_sha256(event_id[7:])
        or not _valid_sha256(record_sha256)
        or not configuration.get("available")
    ):
        return result
    try:
        repo = Path(configuration["repository"])
        python = Path(configuration["python"])
        data_dir = Path(configuration["data_dir"])
        cli = repo / "tools" / "knowledge_ledger.py"
        if (
            not repo.is_absolute() or not repo.is_dir()
            or not python.is_absolute() or not python.is_file()
            or not cli.is_file() or cli.is_symlink()
            or not data_dir.is_absolute()
        ):
            return result
        execution = read_executor(
            [str(python), str(cli), "--data-dir", str(data_dir),
             "get", "--event-id", event_id], repo,
        )
        value = _knowledge_cli_payload(execution, {0, 3})
        if value is None:
            return result
        snapshot = value.get("ledger_snapshot")
        if (
            value.get("event_id") != event_id
            or value.get("historical_only") is not True
            or not isinstance(snapshot, dict)
            or snapshot.get("domain") != "knowledge.ledger"
            or snapshot.get("integrity_valid") is not True
            or not _valid_sha256(snapshot.get("sha256"))
        ):
            return result
        if (
            execution["returncode"] == 3 and value.get("found") is False
            and value.get("event") is None
        ):
            return {**result, "status": "absent", "ledger_sha256": snapshot["sha256"]}
        event = value.get("event")
        if (
            execution["returncode"] != 0 or value.get("found") is not True
            or not isinstance(event, dict) or event.get("event_id") != event_id
        ):
            return result
        observed = _sha256_bytes(_canonical_bytes(event))
        return {
            **result, "status": "verified" if observed == record_sha256 else "conflict",
            "ledger_sha256": snapshot["sha256"],
        }
    except (KeyError, OSError, RuntimeError, TypeError, ValueError, UnicodeError):
        return result


def knowledge_uncertainty_identity(record: dict[str, Any]) -> tuple[str, str] | None:
    """Authenticate the original native capture-unknown receipt from new audit fields.

    Old chain hashes are never interpreted as publication payload hashes.
    """
    event_id = record.get("event_id")
    payload_sha = record.get("knowledge_record_sha256")
    receipt_sha = record.get("receipt_sha256")
    if (
        record.get("operation") != "chronik-knowledge-publication"
        or record.get("status") != "capture_outcome_unknown"
        or record.get("outcome_unknown") is not True
        or record.get("queued") is not False
        or record.get("ledger_verified") is not False
        or not isinstance(event_id, str)
        or not event_id.startswith("sha256:")
        or not _valid_sha256(event_id[7:])
        or not _valid_sha256(payload_sha)
        or not _valid_sha256(receipt_sha)
    ):
        return None
    unsigned = {
        "kind": "grabowski_chronik_knowledge_publication", "schema_version": 1,
        "ledger_verified": False, "queued": False, "outcome_unknown": True,
        "historical_only": True, "event_id": event_id,
        "record_sha256": payload_sha, "status": "capture_outcome_unknown",
    }
    if _sha256_bytes(_canonical_bytes(unsigned)) != receipt_sha:
        return None
    return event_id, payload_sha


def publish_knowledge(
    record: dict[str, Any], *, configuration: dict[str, Any],
    outbox_root: Path, capture_executor, read_executor,
) -> dict[str, Any]:
    """Capture one minimized semantic observation through Chronik's own CLI.

    The caller owns authorization and audit. Chronik owns validation, durable
    identity, capture and ledger truth. The existing timer owns import; this
    request never imports unrelated pending records. No record text is returned.
    """
    import tempfile

    result: dict[str, Any] = {
        "kind": "grabowski_chronik_knowledge_publication",
        "schema_version": 1,
        "ledger_verified": False,
        "queued": False,
        "outcome_unknown": False,
        "historical_only": True,
    }

    def finish(status: str, **fields: Any) -> dict[str, Any]:
        return {**result, "status": status, **fields}

    expected_fields = {
        "record_key", "ts", "subject", "knowledge_type", "epistemic_status",
        "statement", "evidence_refs", "relations",
    }
    if not isinstance(record, dict) or set(record) != expected_fields:
        return finish("invalid_record_shape")
    if not isinstance(record["record_key"], str):
        return finish("invalid_record_shape")
    subject_error = _knowledge_subject_error(record["subject"])
    if subject_error is not None:
        return finish("invalid_subject", validation_error=subject_error)
    source = {"system": "heimgewebe/grabowski", "component": "operator-knowledge"}
    try:
        event_id = "sha256:" + _sha256_bytes(
            _canonical_bytes([source, record["record_key"]])
        )
        event = {
            **record, "source": source, "event_id": event_id,
            "schema_version": "chronik-knowledge-event.v1",
            "kind": "knowledge.insight.published.v1",
        }
        raw = _canonical_bytes(event)
    except (TypeError, ValueError, UnicodeError):
        return finish("invalid_record_encoding")
    if len(raw) > 16 * 1024:
        return finish("record_too_large")
    result.update(event_id=event_id, record_sha256=_sha256_bytes(raw))
    if not configuration.get("available"):
        return finish("chronik_runtime_unavailable")
    repo = Path(configuration["repository"])
    python = Path(configuration["python"])
    data_dir = Path(configuration["data_dir"])
    cli = repo / "tools" / "knowledge_ledger.py"
    if (
        not repo.is_absolute() or not repo.is_dir()
        or not python.is_absolute() or not python.is_file()
        or not cli.is_file() or cli.is_symlink()
        or not data_dir.is_absolute() or not outbox_root.is_absolute()
    ):
        return finish("chronik_runtime_unavailable")

    def lookup() -> tuple[str, str | None]:
        observation = knowledge_publication_readback(
            event_id, result["record_sha256"], configuration=configuration,
            read_executor=read_executor,
        )
        return observation["status"], observation["ledger_sha256"]

    # Do not recreate an outbox entry if the canonical ledger already knows
    # this identity. In particular, never enqueue a known conflicting payload.
    before, digest = lookup()
    if before == "verified":
        return finish("ledger_verified", ledger_verified=True, ledger_sha256=digest)
    if before == "conflict":
        return finish("identity_conflict", ledger_sha256=digest)

    try:
        with tempfile.TemporaryDirectory(prefix="grabowski-knowledge-") as directory:
            path = Path(directory) / "record.json"
            with path.open("xb") as handle:
                handle.write(raw)
            execution = capture_executor(
                [str(python), "-I", str(cli), "--outbox-root", str(outbox_root),
                 "capture", "--record", str(path)], repo,
            )
    except (OSError, RuntimeError, ValueError):
        return finish("capture_outcome_unknown", outcome_unknown=True)
    captured = _knowledge_cli_payload(execution, {0})
    expected_path = outbox_root / "knowledge" / (event_id[7:] + ".json")
    if (
        captured is None or captured.get("event_id") != event_id
        or captured.get("queued") is not True
        or captured.get("ledger_verified") is not False
        or type(captured.get("new")) is not bool
        or captured.get("path") != str(expected_path)
    ):
        stderr = execution.get("stderr") if isinstance(execution, dict) else None
        if (isinstance(execution, dict) and execution.get("returncode") == 2
                and execution.get("timed_out") is not True
                and stderr == "chronik-knowledge: ValueError: existing identity has different payload\n"):
            return finish("identity_conflict")
        validation_error = _knowledge_capture_validation_error(execution)
        if validation_error is not None:
            hint = _KNOWLEDGE_VALIDATION_HINTS.get(validation_error)
            return finish(
                "invalid_record", validation_error=validation_error,
                **({} if hint is None else {"validation_hint": hint}),
            )
        # No raw stderr or record content crosses the receipt boundary.
        # A nonzero exit is not proof that no outbox effect occurred.
        after, digest = lookup()
        if after == "verified":
            return finish("ledger_verified", ledger_verified=True, ledger_sha256=digest)
        if after == "conflict":
            return finish("identity_conflict", ledger_sha256=digest)
        return finish("capture_outcome_unknown", outcome_unknown=True)

    after, digest = lookup()
    if after == "verified":
        return finish("ledger_verified", queued=True, new=captured["new"],
                      ledger_verified=True, ledger_sha256=digest)
    if after == "conflict":
        return finish("identity_conflict", queued=True, ledger_sha256=digest)
    return finish(
        "queued_unverified" if after == "absent" else "queued_readback_unavailable",
        queued=True, new=captured["new"],
    )
