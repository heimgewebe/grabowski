from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time
from typing import Any, Iterator


SCHEMA_VERSION = 1
ASSERTION_VERSION = "signed-one-call-v1"
ASSERTION_AUDIENCE = "grabowski-mcp"
ASSERTION_MAX_AGE_SECONDS = 90
ASSERTION_CLOCK_SKEW_SECONDS = 30
# Historical compatibility constant for the remaining opaque mutation surfaces.
REPLAY_RETENTION_SECONDS = 900
# Only surfaces with a durable domain-owned duplicate/reconciliation contract.
# Task starts reuse normalized execution identities. Task status and logs
# reobserve the persisted task under its existing scope and mutation guards;
# terminal projection recovery is idempotent and status maintains only the
# exact owner's resources. Neither observation can launch or resume a task.
# Bureau candidate record and close use source-bound idempotency keys and
# transactional predecessor CAS.
# Terminal Bureau release binds an immutable run, terminal readback and exact
# lease lineage; a completed release is reconciled from its own result record.
DOMAIN_REPLAY_DELEGATED_TO_SEMANTICS = frozenset({
    "grabowski_task_start",
    "grabowski_task_status",
    "grabowski_task_logs",
    "grabowski_bureau_candidate_record",
    "grabowski_bureau_pickup_release",
})
CONSUMPTION_KIND = "grabowski_transport_one_call_consumption"
STATE_ROOT = Path.home() / ".local/state/grabowski/transport-one-call"
LOCK_PATH = STATE_ROOT / ".lock"
REPLAY_FILTER_FILENAME = "replay-filter-v1.bin"
REPLAY_FILTER_INTEGRITY_FILENAME = "replay-filter-v1.integrity"
REPLAY_FILTER_INTEGRITY_ROOT_FILENAME = "replay-filter-v1.integrity-root"
REPLAY_FILTER_INTEGRITY_MARKER_FILENAME = "integrity-required-v1"
REPLAY_FILTER_TRANSACTION_FILENAME = "mutation-in-progress-v1"
REPLAY_FILTER_BITS = 1 << 29  # 64 MiB of monotone replay bits.
REPLAY_FILTER_HASH_COUNT = 7
REPLAY_FILTER_HEADER_BYTES = 128
REPLAY_FILTER_BYTES = REPLAY_FILTER_BITS // 8
REPLAY_FILTER_TOTAL_BYTES = REPLAY_FILTER_HEADER_BYTES + REPLAY_FILTER_BYTES
REPLAY_FILTER_HEADER = (
    b"grabowski-transport-replay-filter-v1\n"
    + f"bits={REPLAY_FILTER_BITS}\nhashes={REPLAY_FILTER_HASH_COUNT}\n".encode("ascii")
).ljust(REPLAY_FILTER_HEADER_BYTES, b"\x00")
REPLAY_FILTER_PAGE_BYTES = 4096
REPLAY_FILTER_PAGE_COUNT = REPLAY_FILTER_BYTES // REPLAY_FILTER_PAGE_BYTES
REPLAY_FILTER_INTEGRITY_DIGEST_BYTES = hashlib.sha256().digest_size
REPLAY_FILTER_INTEGRITY_HEADER_BYTES = 256
REPLAY_FILTER_INTEGRITY_HEADER = (
    b"grabowski-transport-replay-integrity-v1\n"
    + f"page_bytes={REPLAY_FILTER_PAGE_BYTES}\npage_count={REPLAY_FILTER_PAGE_COUNT}\n".encode(
        "ascii"
    )
    + b"filter_header_sha256="
    + hashlib.sha256(REPLAY_FILTER_HEADER).hexdigest().encode("ascii")
    + b"\n"
).ljust(REPLAY_FILTER_INTEGRITY_HEADER_BYTES, b"\x00")
REPLAY_FILTER_INTEGRITY_TOTAL_BYTES = (
    REPLAY_FILTER_INTEGRITY_HEADER_BYTES
    + REPLAY_FILTER_PAGE_COUNT * REPLAY_FILTER_INTEGRITY_DIGEST_BYTES
)
REPLAY_FILTER_INTEGRITY_MARKER = b"grabowski-replay-integrity-required-v1\n"
REPLAY_FILTER_INTEGRITY_ROOT_PREFIX = b"grabowski-replay-integrity-root-v1\nsha256="
REPLAY_FILTER_INTEGRITY_ROOT_BYTES = (
    len(REPLAY_FILTER_INTEGRITY_ROOT_PREFIX) + 64 + 1
)
REPLAY_FILTER_TRANSACTION_MARKER = b"grabowski-replay-mutation-in-progress-v1\n"
LEGACY_TOMBSTONE_MAX_BYTES = 4096
LEGACY_SCOPE_DIRECTORY_MAX = 4096
LEGACY_TOMBSTONE_TOTAL_MAX = 4096
_REQUEST_ID_RE = re.compile(r"[0-9a-f]{32}\Z")
_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
_LEGACY_TOMBSTONE_NAME_RE = re.compile(r"[0-9a-f]{32}\.json\Z")


class TransportAssertionError(RuntimeError):
    """Raised when one-call transport evidence cannot be trusted."""


class TransportAssertionReplay(TransportAssertionError):
    """Raised when an already consumed signed request is presented again."""


def _canonical_bytes(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise TransportAssertionError(
            "transport assertion value is not canonical JSON"
        ) from exc


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(_canonical_bytes(value)).hexdigest()


def _text(value: Any, label: str, maximum: int = 512) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or "\x00" in value
        or len(value.encode("utf-8")) > maximum
    ):
        raise TransportAssertionError(f"{label} is invalid")
    return value


def _sha256(value: Any, label: str) -> str:
    if not isinstance(value, str) or _SHA256_RE.fullmatch(value) is None:
        raise TransportAssertionError(f"{label} must be a lowercase SHA-256")
    return value


def _request_id(value: Any) -> str:
    if not isinstance(value, str) or _REQUEST_ID_RE.fullmatch(value) is None:
        raise TransportAssertionError(
            "transport request id must be 32 lowercase hexadecimal characters"
        )
    return value


def _secret_bytes(secret: Any) -> bytes:
    if (
        not isinstance(secret, str)
        or not 16 <= len(secret.encode("ascii", errors="ignore")) <= 256
    ):
        raise TransportAssertionError("transport connector secret is invalid")
    try:
        encoded = secret.encode("ascii")
    except UnicodeEncodeError as exc:
        raise TransportAssertionError(
            "transport connector secret must be ASCII"
        ) from exc
    if b"\x00" in encoded or secret != secret.strip():
        raise TransportAssertionError("transport connector secret is invalid")
    return encoded


def canonical_arguments_sha256(arguments: Any) -> str:
    if not isinstance(arguments, dict):
        raise TransportAssertionError("mutating tool arguments must be an object")
    return _sha256_json(arguments)


def runtime_binding_sha256(binding: Any) -> str:
    if not isinstance(binding, dict):
        raise TransportAssertionError("runtime binding must be an object")
    return _sha256_json(binding)


def derive_request_id(
    *,
    secret: str,
    session_id: str,
    rpc_request_id: str,
    body_sha256: str,
) -> str:
    key = _secret_bytes(secret)
    session = session_id if isinstance(session_id, str) else ""
    rpc_id = _text(rpc_request_id, "JSON-RPC request id", 512)
    body = _sha256(body_sha256, "transport request body hash")
    material = b"\x00".join(
        (
            b"grabowski-one-call-request-id-v1",
            session.encode("utf-8", errors="strict"),
            rpc_id.encode("utf-8"),
            body.encode("ascii"),
        )
    )
    return hmac.new(key, material, hashlib.sha256).hexdigest()[:32]


def assertion_material(
    *,
    request_id: str,
    issued_at_unix: int,
    audience: str,
    tool_name: str,
    arguments_sha256: str,
    body_sha256: str,
    runtime_binding_sha256: str,
) -> dict[str, Any]:
    rid = _request_id(request_id)
    if (
        isinstance(issued_at_unix, bool)
        or not isinstance(issued_at_unix, int)
        or issued_at_unix < 0
    ):
        raise TransportAssertionError("transport assertion timestamp is invalid")
    return {
        "version": ASSERTION_VERSION,
        "request_id": rid,
        "issued_at_unix": issued_at_unix,
        "audience": _text(audience, "transport assertion audience", 128),
        "tool_name": _text(tool_name, "transport assertion tool name", 256),
        "arguments_sha256": _sha256(
            arguments_sha256, "transport assertion arguments hash"
        ),
        "body_sha256": _sha256(body_sha256, "transport assertion body hash"),
        "runtime_binding_sha256": _sha256(
            runtime_binding_sha256, "transport assertion runtime binding hash"
        ),
    }


def validate_assertion_freshness(
    *,
    issued_at_unix: int,
    now_unix: int | None = None,
) -> int:
    """Validate the shared signed-assertion clock window without consuming it."""
    if (
        isinstance(issued_at_unix, bool)
        or not isinstance(issued_at_unix, int)
        or issued_at_unix < 0
    ):
        raise TransportAssertionError("transport assertion timestamp is invalid")
    now = int(time.time()) if now_unix is None else now_unix
    if isinstance(now, bool) or not isinstance(now, int) or now < 0:
        raise TransportAssertionError(
            "transport assertion observation timestamp is invalid"
        )
    if issued_at_unix > now + ASSERTION_CLOCK_SKEW_SECONDS:
        raise TransportAssertionError(
            "transport assertion timestamp is from the future"
        )
    if now - issued_at_unix > ASSERTION_MAX_AGE_SECONDS:
        raise TransportAssertionError("transport assertion is stale")
    return now


def assertion_mac(
    *,
    secret: str,
    request_id: str,
    issued_at_unix: int,
    audience: str,
    tool_name: str,
    arguments_sha256: str,
    body_sha256: str,
    runtime_binding_sha256: str,
) -> str:
    material = assertion_material(
        request_id=request_id,
        issued_at_unix=issued_at_unix,
        audience=audience,
        tool_name=tool_name,
        arguments_sha256=arguments_sha256,
        body_sha256=body_sha256,
        runtime_binding_sha256=runtime_binding_sha256,
    )
    return hmac.new(
        _secret_bytes(secret), _canonical_bytes(material), hashlib.sha256
    ).hexdigest()


def _validate_private_directory(path: Path) -> None:
    meta = path.lstat()
    if (
        not stat.S_ISDIR(meta.st_mode)
        or stat.S_ISLNK(meta.st_mode)
        or meta.st_uid != os.getuid()
        or stat.S_IMODE(meta.st_mode) & 0o077
    ):
        raise TransportAssertionError("transport assertion state directory is unsafe")


def _fsync_directory(path: Path) -> None:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        meta = os.fstat(fd)
        if not stat.S_ISDIR(meta.st_mode):
            raise TransportAssertionError(
                "transport assertion durability target is not a directory"
            )
        os.fsync(fd)
    finally:
        os.close(fd)


def _ensure_private_directory(path: Path) -> None:
    missing: list[Path] = []
    cursor = path
    while True:
        try:
            cursor.lstat()
            break
        except FileNotFoundError:
            missing.append(cursor)
            parent = cursor.parent
            if parent == cursor:
                raise TransportAssertionError(
                    "transport assertion state directory has no existing ancestor"
                )
            cursor = parent
    for directory in reversed(missing):
        try:
            os.mkdir(directory, mode=0o700)
        except FileExistsError:
            pass
        _validate_private_directory(directory)
        # The child directory must survive a crash before any replay file can
        # become authoritative, so persist each newly introduced name edge.
        _fsync_directory(directory.parent)
    _validate_private_directory(path)


def _validate_private_file(meta: os.stat_result, label: str) -> None:
    if (
        not stat.S_ISREG(meta.st_mode)
        or meta.st_uid != os.getuid()
        or stat.S_IMODE(meta.st_mode) != 0o600
        or meta.st_nlink != 1
    ):
        raise TransportAssertionError(f"{label} is not a private regular file")


@contextmanager
def _state_lock() -> Iterator[int]:
    _ensure_private_directory(STATE_ROOT)
    flags = os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    created = False
    try:
        fd = os.open(LOCK_PATH, flags | os.O_EXCL, 0o600)
        created = True
    except FileExistsError:
        fd = os.open(LOCK_PATH, flags, 0o600)
    try:
        _validate_private_file(os.fstat(fd), "transport assertion lock")
        if created:
            os.fsync(fd)
            _fsync_directory(STATE_ROOT)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield fd
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _tombstone_path(scope_sha256: str, request_id: str) -> Path:
    scope = _sha256(scope_sha256, "transport client scope hash")
    request = _request_id(request_id)
    return STATE_ROOT / scope / f"{request}.json"


def _read_tombstone(path: Path) -> dict[str, Any] | None:
    try:
        flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    try:
        meta = os.fstat(fd)
        _validate_private_file(meta, "transport assertion replay tombstone")
        if meta.st_size > LEGACY_TOMBSTONE_MAX_BYTES:
            raise TransportAssertionError(
                "transport assertion replay tombstone exceeds size limit"
            )
        raw = os.read(fd, LEGACY_TOMBSTONE_MAX_BYTES + 1)
        if len(raw) > LEGACY_TOMBSTONE_MAX_BYTES or os.read(fd, 1):
            raise TransportAssertionError(
                "transport assertion replay tombstone exceeds size limit"
            )
    finally:
        os.close(fd)
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TransportAssertionError(
            "transport assertion replay tombstone is invalid JSON"
        ) from exc
    if not isinstance(value, dict):
        raise TransportAssertionError(
            "transport assertion replay tombstone contract mismatch"
        )
    return value


def _legacy_tombstone_inventory(
    scope_sha256: str, request_id: str
) -> list[tuple[str, Path]]:
    current_scope = _sha256(scope_sha256, "transport client scope hash")
    request = _request_id(request_id)
    candidates = [(current_scope, _tombstone_path(current_scope, request))]
    allowed_files = {
        LOCK_PATH.name,
        REPLAY_FILTER_FILENAME,
        REPLAY_FILTER_INTEGRITY_FILENAME,
        REPLAY_FILTER_INTEGRITY_ROOT_FILENAME,
        REPLAY_FILTER_INTEGRITY_MARKER_FILENAME,
        REPLAY_FILTER_TRANSACTION_FILENAME,
    }
    entries = sorted(os.scandir(STATE_ROOT), key=lambda entry: entry.name)
    if len(entries) > LEGACY_SCOPE_DIRECTORY_MAX + len(allowed_files):
        raise TransportAssertionError(
            "transport assertion legacy replay scope inventory exceeds bound"
        )
    tombstone_count = 0
    for entry in entries:
        if entry.name in allowed_files:
            continue
        if _SHA256_RE.fullmatch(entry.name) is None:
            raise TransportAssertionError(
                "transport assertion state contains an unknown entry"
            )
        try:
            meta = entry.stat(follow_symlinks=False)
        except FileNotFoundError:
            raise TransportAssertionError(
                "transport assertion legacy replay scope drifted during lookup"
            )
        if (
            not stat.S_ISDIR(meta.st_mode)
            or stat.S_ISLNK(meta.st_mode)
            or meta.st_uid != os.getuid()
            or stat.S_IMODE(meta.st_mode) & 0o077
        ):
            raise TransportAssertionError(
                "transport assertion legacy replay scope is unsafe"
            )
        tombstones = sorted(os.scandir(entry.path), key=lambda item: item.name)
        for tombstone in tombstones:
            tombstone_count += 1
            if tombstone_count > LEGACY_TOMBSTONE_TOTAL_MAX:
                raise TransportAssertionError(
                    "transport assertion legacy replay inventory exceeds bound"
                )
            if _LEGACY_TOMBSTONE_NAME_RE.fullmatch(tombstone.name) is None:
                raise TransportAssertionError(
                    "transport assertion legacy replay scope contains an unknown entry"
                )
            candidate = (entry.name, Path(tombstone.path))
            if candidate != candidates[0]:
                candidates.append(candidate)
    return candidates


def _validated_legacy_tombstone(
    value: dict[str, Any], scope_sha256: str, path: Path
) -> dict[str, str]:
    try:
        evidence = {
            "request_id": _request_id(value.get("request_id")),
            "client_scope_sha256": _sha256(
                value.get("client_scope_sha256"),
                "legacy transport client scope hash",
            ),
            "tool_name": _text(
                value.get("tool_name"), "legacy transport assertion tool name", 256
            ),
            "arguments_sha256": _sha256(
                value.get("arguments_sha256"),
                "legacy transport assertion arguments hash",
            ),
            "body_sha256": _sha256(
                value.get("body_sha256"), "legacy transport assertion body hash"
            ),
            "runtime_binding_sha256": _sha256(
                value.get("runtime_binding_sha256"),
                "legacy transport assertion runtime binding hash",
            ),
        }
    except TransportAssertionError as exc:
        raise TransportAssertionError(
            "transport assertion legacy replay tombstone contract mismatch"
        ) from exc
    if (
        evidence["client_scope_sha256"] != scope_sha256
        or path.name != f'{evidence["request_id"]}.json'
    ):
        raise TransportAssertionError(
            "transport assertion legacy replay tombstone binding mismatch"
        )
    return evidence


def _replay_filter_path() -> Path:
    return STATE_ROOT / REPLAY_FILTER_FILENAME


def _replay_filter_integrity_path() -> Path:
    return STATE_ROOT / REPLAY_FILTER_INTEGRITY_FILENAME


def _replay_filter_integrity_root_path() -> Path:
    return STATE_ROOT / REPLAY_FILTER_INTEGRITY_ROOT_FILENAME


def _replay_filter_integrity_marker_path() -> Path:
    return STATE_ROOT / REPLAY_FILTER_INTEGRITY_MARKER_FILENAME


def _replay_filter_transaction_path() -> Path:
    return STATE_ROOT / REPLAY_FILTER_TRANSACTION_FILENAME


def _replay_scope_sha256(secret: str) -> str:
    return hashlib.sha256(
        b"grabowski-one-call-replay-scope-v1\x00" + _secret_bytes(secret)
    ).hexdigest()


def _replay_filter_positions(scope_sha256: str, request_id: str) -> tuple[int, ...]:
    if REPLAY_FILTER_BITS <= 0 or REPLAY_FILTER_BITS & (REPLAY_FILTER_BITS - 1):
        raise TransportAssertionError(
            "transport replay filter size must be a power of two"
        )
    scope = bytes.fromhex(_sha256(scope_sha256, "transport client scope hash"))
    request = bytes.fromhex(_request_id(request_id))
    digest = hashlib.sha512(
        b"grabowski-replay-filter-v1\x00" + scope + request
    ).digest()
    start = int.from_bytes(digest[:8], "big")
    step = int.from_bytes(digest[8:16], "big") | 1
    mask = REPLAY_FILTER_BITS - 1
    return tuple(
        (start + index * step) & mask for index in range(REPLAY_FILTER_HASH_COUNT)
    )


def _stable_scope_replay_id(body_sha256: str, session_id: str = "") -> str:
    body = bytes.fromhex(_sha256(body_sha256, "transport assertion body hash"))
    if session_id:
        if not isinstance(session_id, str):
            raise TransportAssertionError("transport MCP session id is invalid")
        try:
            session = session_id.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise TransportAssertionError(
                "transport MCP session id is invalid"
            ) from exc
        material = (
            b"grabowski-stable-client-scope-session-body-replay-id-v2\x00"
            + session
            + b"\x00"
            + body
        )
    else:
        # Sessionless callers retain the historical fail-closed body identity.
        # This also preserves all existing durable replay bits for that path.
        material = b"grabowski-stable-client-scope-body-replay-id-v1\x00" + body
    return hashlib.sha256(material).hexdigest()[:32]


def _pread_exact(fd: int, size: int, offset: int, label: str) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    cursor = offset
    while remaining:
        chunk = os.pread(fd, remaining, cursor)
        if not chunk:
            raise TransportAssertionError(f"{label} read was short")
        chunks.append(chunk)
        remaining -= len(chunk)
        cursor += len(chunk)
    return b"".join(chunks)


def _pwrite_exact(fd: int, value: bytes, offset: int, label: str) -> None:
    view = memoryview(value)
    cursor = offset
    while view:
        written = os.pwrite(fd, view, cursor)
        if written <= 0:
            raise TransportAssertionError(f"{label} write was short")
        view = view[written:]
        cursor += written


def _replay_page_digest(page_index: int, value: bytes) -> bytes:
    if len(value) != REPLAY_FILTER_PAGE_BYTES:
        raise TransportAssertionError("transport replay filter page size mismatch")
    return hashlib.sha256(
        b"grabowski-replay-filter-page-v1\x00"
        + page_index.to_bytes(8, "big")
        + REPLAY_FILTER_HEADER
        + value
    ).digest()


def _replay_page_offset(page_index: int) -> int:
    return REPLAY_FILTER_HEADER_BYTES + page_index * REPLAY_FILTER_PAGE_BYTES


def _integrity_digest_offset(page_index: int) -> int:
    return (
        REPLAY_FILTER_INTEGRITY_HEADER_BYTES
        + page_index * REPLAY_FILTER_INTEGRITY_DIGEST_BYTES
    )


def _read_replay_page(filter_fd: int, page_index: int) -> bytes:
    return _pread_exact(
        filter_fd,
        REPLAY_FILTER_PAGE_BYTES,
        _replay_page_offset(page_index),
        "transport replay filter page",
    )


def _validate_replay_page(
    filter_fd: int, integrity_fd: int, page_index: int
) -> bytes:
    page = _read_replay_page(filter_fd, page_index)
    observed = _pread_exact(
        integrity_fd,
        REPLAY_FILTER_INTEGRITY_DIGEST_BYTES,
        _integrity_digest_offset(page_index),
        "transport replay integrity digest",
    )
    expected = _replay_page_digest(page_index, page)
    if not hmac.compare_digest(observed, expected):
        raise TransportAssertionError(
            "transport assertion replay filter integrity mismatch; state is fail-closed"
        )
    return page


def _validate_all_replay_pages(filter_fd: int, integrity_fd: int) -> None:
    for page_index in range(REPLAY_FILTER_PAGE_COUNT):
        _validate_replay_page(filter_fd, integrity_fd, page_index)


def _initialize_replay_integrity(filter_fd: int, path: Path) -> int:
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | getattr(
        os, "O_NOFOLLOW", 0
    )
    integrity_fd = os.open(path, flags, 0o600)
    try:
        _validate_private_file(
            os.fstat(integrity_fd), "transport assertion replay integrity"
        )
        digests = bytearray()
        for page_index in range(REPLAY_FILTER_PAGE_COUNT):
            digests.extend(
                _replay_page_digest(page_index, _read_replay_page(filter_fd, page_index))
            )
        os.ftruncate(integrity_fd, REPLAY_FILTER_INTEGRITY_TOTAL_BYTES)
        _pwrite_exact(
            integrity_fd,
            REPLAY_FILTER_INTEGRITY_HEADER + bytes(digests),
            0,
            "transport replay integrity initialization",
        )
        os.fsync(integrity_fd)
        return integrity_fd
    except BaseException:
        os.close(integrity_fd)
        raise


def _open_existing_replay_integrity(path: Path) -> int:
    flags = os.O_RDWR | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        meta = os.fstat(fd)
        _validate_private_file(meta, "transport assertion replay integrity")
        if meta.st_size != REPLAY_FILTER_INTEGRITY_TOTAL_BYTES:
            raise TransportAssertionError(
                "transport assertion replay integrity size mismatch"
            )
        header = _pread_exact(
            fd,
            REPLAY_FILTER_INTEGRITY_HEADER_BYTES,
            0,
            "transport replay integrity header",
        )
        if header != REPLAY_FILTER_INTEGRITY_HEADER:
            raise TransportAssertionError(
                "transport assertion replay integrity header mismatch"
            )
        return fd
    except BaseException:
        os.close(fd)
        raise


def _replay_integrity_root_value(integrity_fd: int) -> bytes:
    image = _pread_exact(
        integrity_fd,
        REPLAY_FILTER_INTEGRITY_TOTAL_BYTES,
        0,
        "transport replay integrity image",
    )
    digest = hashlib.sha256(
        b"grabowski-replay-integrity-root-v1\x00" + image
    ).hexdigest()
    return REPLAY_FILTER_INTEGRITY_ROOT_PREFIX + digest.encode("ascii") + b"\n"


def _initialize_replay_integrity_root(integrity_fd: int, path: Path) -> int:
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | getattr(
        os, "O_NOFOLLOW", 0
    )
    root_fd = os.open(path, flags, 0o600)
    try:
        _validate_private_file(
            os.fstat(root_fd), "transport assertion replay integrity root"
        )
        value = _replay_integrity_root_value(integrity_fd)
        _pwrite_exact(
            root_fd,
            value,
            0,
            "transport replay integrity root initialization",
        )
        os.ftruncate(root_fd, len(value))
        os.fsync(root_fd)
        return root_fd
    except BaseException:
        os.close(root_fd)
        raise


def _open_existing_replay_integrity_root(path: Path, integrity_fd: int) -> int:
    flags = os.O_RDWR | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    root_fd = os.open(path, flags)
    try:
        meta = os.fstat(root_fd)
        _validate_private_file(meta, "transport assertion replay integrity root")
        if meta.st_size != REPLAY_FILTER_INTEGRITY_ROOT_BYTES:
            raise TransportAssertionError(
                "transport assertion replay integrity root size mismatch"
            )
        observed = _pread_exact(
            root_fd,
            REPLAY_FILTER_INTEGRITY_ROOT_BYTES,
            0,
            "transport replay integrity root",
        )
        expected = _replay_integrity_root_value(integrity_fd)
        if not hmac.compare_digest(observed, expected):
            raise TransportAssertionError(
                "transport assertion replay integrity root mismatch; state is fail-closed"
            )
        return root_fd
    except BaseException:
        os.close(root_fd)
        raise


def _refresh_replay_integrity_root(integrity_fd: int, root_fd: int) -> None:
    value = _replay_integrity_root_value(integrity_fd)
    _pwrite_exact(
        root_fd,
        value,
        0,
        "transport replay integrity root",
    )
    os.ftruncate(root_fd, len(value))
    os.fsync(root_fd)


def _path_entry_exists(path: Path) -> bool:
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _install_integrity_marker() -> None:
    path = _replay_filter_integrity_marker_path()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | getattr(
        os, "O_NOFOLLOW", 0
    )
    fd = os.open(path, flags, 0o600)
    try:
        _validate_private_file(
            os.fstat(fd), "transport assertion replay integrity marker"
        )
        _pwrite_exact(
            fd,
            REPLAY_FILTER_INTEGRITY_MARKER,
            0,
            "transport replay integrity marker",
        )
        os.fsync(fd)
    finally:
        os.close(fd)
    _fsync_directory(STATE_ROOT)


def _require_integrity_marker() -> None:
    path = _replay_filter_integrity_marker_path()
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        meta = os.fstat(fd)
        _validate_private_file(
            meta, "transport assertion replay integrity marker"
        )
        if meta.st_size != len(REPLAY_FILTER_INTEGRITY_MARKER):
            raise TransportAssertionError(
                "transport assertion replay integrity marker size mismatch"
            )
        value = _pread_exact(
            fd,
            len(REPLAY_FILTER_INTEGRITY_MARKER),
            0,
            "transport replay integrity marker",
        )
        if value != REPLAY_FILTER_INTEGRITY_MARKER:
            raise TransportAssertionError(
                "transport assertion replay integrity marker mismatch"
            )
    finally:
        os.close(fd)


def _install_replay_transaction_marker() -> None:
    path = _replay_filter_transaction_path()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | getattr(
        os, "O_NOFOLLOW", 0
    )
    fd = os.open(path, flags, 0o600)
    try:
        _validate_private_file(
            os.fstat(fd), "transport assertion replay transaction marker"
        )
        _pwrite_exact(
            fd,
            REPLAY_FILTER_TRANSACTION_MARKER,
            0,
            "transport replay transaction marker",
        )
        os.fsync(fd)
    finally:
        os.close(fd)
    _fsync_directory(STATE_ROOT)


def _require_replay_transaction_marker() -> None:
    path = _replay_filter_transaction_path()
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        meta = os.fstat(fd)
        _validate_private_file(
            meta, "transport assertion replay transaction marker"
        )
        if meta.st_size != len(REPLAY_FILTER_TRANSACTION_MARKER):
            raise TransportAssertionError(
                "transport assertion replay transaction marker size mismatch"
            )
        value = _pread_exact(
            fd,
            len(REPLAY_FILTER_TRANSACTION_MARKER),
            0,
            "transport replay transaction marker",
        )
        if value != REPLAY_FILTER_TRANSACTION_MARKER:
            raise TransportAssertionError(
                "transport assertion replay transaction marker mismatch"
            )
    finally:
        os.close(fd)


def _clear_replay_transaction_marker() -> None:
    path = _replay_filter_transaction_path()
    _require_replay_transaction_marker()
    path.unlink()
    _fsync_directory(STATE_ROOT)


def _open_replay_filter() -> tuple[int, int, int]:
    path = _replay_filter_path()
    integrity_path = _replay_filter_integrity_path()
    integrity_root_path = _replay_filter_integrity_root_path()
    marker_path = _replay_filter_integrity_marker_path()
    transaction_path = _replay_filter_transaction_path()
    if _path_entry_exists(transaction_path):
        _require_replay_transaction_marker()
        raise TransportAssertionError(
            "transport assertion replay mutation was interrupted; state is fail-closed"
        )
    base_flags = os.O_RDWR | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    created = False
    integrity_fd = -1
    integrity_root_fd = -1
    try:
        fd = os.open(path, base_flags | os.O_CREAT | os.O_EXCL, 0o600)
        created = True
    except FileExistsError:
        fd = os.open(path, base_flags)
    try:
        meta = os.fstat(fd)
        _validate_private_file(meta, "transport assertion replay filter")
        if created:
            os.ftruncate(fd, REPLAY_FILTER_TOTAL_BYTES)
            _pwrite_exact(
                fd,
                REPLAY_FILTER_HEADER,
                0,
                "transport replay filter header",
            )
            os.fsync(fd)
        else:
            if meta.st_size != REPLAY_FILTER_TOTAL_BYTES:
                raise TransportAssertionError(
                    "transport assertion replay filter size mismatch"
                )
            header = os.pread(fd, REPLAY_FILTER_HEADER_BYTES, 0)
            if header != REPLAY_FILTER_HEADER:
                raise TransportAssertionError(
                    "transport assertion replay filter header mismatch"
                )
        integrity_exists = _path_entry_exists(integrity_path)
        integrity_root_exists = _path_entry_exists(integrity_root_path)
        marker_exists = _path_entry_exists(marker_path)
        if created:
            if integrity_exists or integrity_root_exists or marker_exists:
                raise TransportAssertionError(
                    "transport assertion replay integrity has an orphaned entry"
                )
            integrity_fd = _initialize_replay_integrity(fd, integrity_path)
            integrity_root_fd = _initialize_replay_integrity_root(
                integrity_fd, integrity_root_path
            )
            _install_integrity_marker()
        elif marker_exists:
            _require_integrity_marker()
            if not integrity_exists or not integrity_root_exists:
                raise TransportAssertionError(
                    "transport assertion replay integrity is required but missing"
                )
            integrity_fd = _open_existing_replay_integrity(integrity_path)
            integrity_root_fd = _open_existing_replay_integrity_root(
                integrity_root_path, integrity_fd
            )
        else:
            # One-time upgrade of the prior replay-filter-v1 format. The
            # current durable image becomes the migration baseline; after the
            # marker is installed, missing or corrupt metadata is never rebuilt.
            if integrity_exists:
                integrity_fd = _open_existing_replay_integrity(integrity_path)
                _validate_all_replay_pages(fd, integrity_fd)
            else:
                if integrity_root_exists:
                    raise TransportAssertionError(
                        "transport assertion replay integrity root is orphaned"
                    )
                integrity_fd = _initialize_replay_integrity(fd, integrity_path)
            if integrity_root_exists:
                integrity_root_fd = _open_existing_replay_integrity_root(
                    integrity_root_path, integrity_fd
                )
            else:
                integrity_root_fd = _initialize_replay_integrity_root(
                    integrity_fd, integrity_root_path
                )
            _install_integrity_marker()
        _fsync_directory(STATE_ROOT)
        return fd, integrity_fd, integrity_root_fd
    except BaseException:
        if integrity_root_fd >= 0:
            os.close(integrity_root_fd)
        if integrity_fd >= 0:
            os.close(integrity_fd)
        os.close(fd)
        raise


def _replay_filter_contains(scope_sha256: str, replay_id: str) -> bool:
    masks: dict[tuple[int, int], int] = {}
    for bit in _replay_filter_positions(scope_sha256, replay_id):
        byte_index = bit // 8
        page_index = byte_index // REPLAY_FILTER_PAGE_BYTES
        page_byte_index = byte_index % REPLAY_FILTER_PAGE_BYTES
        key = (page_index, page_byte_index)
        mask = 1 << (bit % 8)
        masks[key] = masks.get(key, 0) | mask

    fd, integrity_fd, integrity_root_fd = _open_replay_filter()
    try:
        pages = {
            page_index: bytearray(
                _validate_replay_page(fd, integrity_fd, page_index)
            )
            for page_index in sorted({key[0] for key in masks})
        }
        return all(
            pages[page_index][page_byte_index] & mask == mask
            for (page_index, page_byte_index), mask in masks.items()
        )
    finally:
        try:
            os.close(integrity_root_fd)
        finally:
            try:
                os.close(integrity_fd)
            finally:
                os.close(fd)


def _consume_replay_filter(
    scope_replay_ids: tuple[tuple[str, str], ...],
) -> None:
    masks_by_scope: list[dict[tuple[int, int], int]] = []
    all_masks: dict[tuple[int, int], int] = {}
    for scope_sha256, replay_id in dict.fromkeys(scope_replay_ids):
        scope_masks: dict[tuple[int, int], int] = {}
        for bit in _replay_filter_positions(scope_sha256, replay_id):
            byte_index = bit // 8
            page_index = byte_index // REPLAY_FILTER_PAGE_BYTES
            page_byte_index = byte_index % REPLAY_FILTER_PAGE_BYTES
            key = (page_index, page_byte_index)
            mask = 1 << (bit % 8)
            scope_masks[key] = scope_masks.get(key, 0) | mask
            all_masks[key] = all_masks.get(key, 0) | mask
        masks_by_scope.append(scope_masks)

    fd, integrity_fd, integrity_root_fd = _open_replay_filter()
    try:
        pages = {
            page_index: bytearray(
                _validate_replay_page(fd, integrity_fd, page_index)
            )
            for page_index in sorted({key[0] for key in all_masks})
        }
        for scope_masks in masks_by_scope:
            if all(
                pages[page_index][page_byte_index] & mask == mask
                for (page_index, page_byte_index), mask in scope_masks.items()
            ):
                raise TransportAssertionReplay(
                    "signed one-call transport request was already consumed or conservatively rejected by the durable replay filter; do not repeat the mutation; reconcile target state"
                )

        changed_pages: set[int] = set()
        for (page_index, page_byte_index), mask in all_masks.items():
            before = pages[page_index][page_byte_index]
            after = before | mask
            if after != before:
                pages[page_index][page_byte_index] = after
                changed_pages.add(page_index)
        _install_replay_transaction_marker()
        for page_index in sorted(changed_pages):
            _pwrite_exact(
                fd,
                bytes(pages[page_index]),
                _replay_page_offset(page_index),
                "transport replay filter page",
            )
        # Data is durable before its integrity record. A crash in the following
        # window yields a digest mismatch and therefore fails closed.
        os.fsync(fd)
        for page_index in sorted(changed_pages):
            _pwrite_exact(
                integrity_fd,
                _replay_page_digest(page_index, bytes(pages[page_index])),
                _integrity_digest_offset(page_index),
                "transport replay integrity digest",
            )
        # Mutation is admitted only after both replay bits and their bound
        # integrity metadata are durable. The global root makes corruption in
        # any digest record visible before an unrelated later request can run.
        os.fsync(integrity_fd)
        _refresh_replay_integrity_root(integrity_fd, integrity_root_fd)
        _clear_replay_transaction_marker()
    finally:
        try:
            os.close(integrity_root_fd)
        finally:
            try:
                os.close(integrity_fd)
            finally:
                os.close(fd)


# Exact, expiry-bound state for operations whose domain owns logical retries.
# This sibling directory deliberately does not alter the legacy inventory:
# old runtimes retain their own replay evidence on rollback. A signed request
# cannot cross source generations because its authenticated runtime binding
# includes the immutable release and repository head.
EXACT_REPLAY_MAX_BYTES = 16 * 1024 * 1024
EXACT_REPLAY_STATE_NAME = "requests.json"
EXACT_REPLAY_LOCK_ANCHOR = b"grabowski-exact-replay-v2-initialized\n"


def _exact_replay_root() -> Path:
    return STATE_ROOT.with_name(STATE_ROOT.name + "-exact-v2")


def _read_exact_replay_state(root: Path) -> dict[str, Any]:
    _validate_private_directory(root)
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(root / EXACT_REPLAY_STATE_NAME, flags)
    except FileNotFoundError as exc:
        raise TransportAssertionError("exact replay state missing from initialized root") from exc
    with os.fdopen(fd, "rb") as stream:
        _validate_private_file(os.fstat(stream.fileno()), "exact replay state")
        raw = stream.read(EXACT_REPLAY_MAX_BYTES + 1)
    if len(raw) > EXACT_REPLAY_MAX_BYTES:
        raise TransportAssertionError("exact replay state exceeds size limit")
    try:
        envelope = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TransportAssertionError("exact replay state is invalid JSON") from exc
    if not isinstance(envelope, dict) or set(envelope) != {"state", "sha256"}:
        raise TransportAssertionError("exact replay envelope mismatch")
    state = envelope["state"]
    if (
        not isinstance(state, dict)
        or set(state) != {"version", "highwater", "requests"}
        or state["version"] != 2
        or type(state["highwater"]) is not int
        or state["highwater"] < 0
        or not isinstance(state["requests"], dict)
        or any(
            _SHA256_RE.fullmatch(key) is None
            or type(expiry) is not int
            or expiry < state["highwater"]
            or expiry > state["highwater"] + ASSERTION_CLOCK_SKEW_SECONDS + ASSERTION_MAX_AGE_SECONDS
            for key, expiry in state["requests"].items()
        )
        or not isinstance(envelope["sha256"], str)
        or not hmac.compare_digest(envelope["sha256"], _sha256_json(state))
    ):
        raise TransportAssertionError("exact replay state integrity mismatch")
    return state


def _write_exact_replay_state(root: Path, state: dict[str, Any]) -> None:
    raw = _canonical_bytes({"state": state, "sha256": _sha256_json(state)})
    if len(raw) > EXACT_REPLAY_MAX_BYTES:
        raise TransportAssertionError("exact replay state capacity exceeded")
    fd, name = tempfile.mkstemp(prefix=".requests-", dir=root)
    path = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(path, root / EXACT_REPLAY_STATE_NAME)
        _fsync_directory(root)
    finally:
        path.unlink(missing_ok=True)


def _exact_replay_anchor_present(lock_fd: int) -> bool:
    # Old runtimes use this same private lock inode without reading its bytes.
    size = os.fstat(lock_fd).st_size
    if size == 0:
        return False
    if size != len(EXACT_REPLAY_LOCK_ANCHOR) or _pread_exact(
        lock_fd, size, 0, "exact replay lock anchor"
    ) != EXACT_REPLAY_LOCK_ANCHOR:
        raise TransportAssertionError("exact replay lock anchor is invalid")
    return True


def _install_exact_replay_anchor(lock_fd: int) -> None:
    _pwrite_exact(lock_fd, EXACT_REPLAY_LOCK_ANCHOR, 0, "exact replay lock anchor")
    os.fsync(lock_fd)


def _consume_exact_request(
    scope_sha256: str,
    runtime_sha256: str,
    request_id: str,
    issued_at_unix: int,
    now: int,
    lock_fd: int,
) -> None:
    """Consume one exact request under the existing cross-process state lock.

    A new authenticated runtime generation has a distinct replay namespace.
    The persisted time high-water prevents expired packets becoming fresh
    again after a wall-clock rollback, even across a process restart.
    """
    root = _exact_replay_root()
    anchored = _exact_replay_anchor_present(lock_fd)
    try:
        root.lstat()
    except FileNotFoundError:
        if anchored:
            raise TransportAssertionError("initialized exact replay state missing")
        state: dict[str, Any] = {"version": 2, "highwater": now, "requests": {}}
        initialize = True
    else:
        state = _read_exact_replay_state(root)
        if not anchored:
            # A complete, validated state may predate the anchor or survive a
            # crash before the first receipt. Persist the anchor before effect.
            _install_exact_replay_anchor(lock_fd)
        initialize = False
    effective_now = max(now, state["highwater"])
    validate_assertion_freshness(
        issued_at_unix=issued_at_unix, now_unix=effective_now
    )
    requests = {
        key: expiry for key, expiry in state["requests"].items()
        if expiry >= effective_now
    }
    key = _sha256_json({
        "scope": scope_sha256,
        "runtime": runtime_sha256,
        "request_id": request_id,
    })
    if key in requests:
        raise TransportAssertionReplay(
            "signed one-call transport request was already consumed; reconcile target state"
        )
    requests[key] = issued_at_unix + ASSERTION_MAX_AGE_SECONDS
    next_state = {"version": 2, "highwater": effective_now, "requests": requests}
    if initialize:
        # Publish the directory and its first complete state together, so a
        # crash before initialization cannot leave an authoritative empty root.
        staging = Path(tempfile.mkdtemp(prefix=".exact-replay-", dir=root.parent))
        try:
            _write_exact_replay_state(staging, next_state)
            os.rename(staging, root)
            _fsync_directory(root.parent)
            # Publish both durable witnesses before any consumption receipt.
            _install_exact_replay_anchor(lock_fd)
        finally:
            if staging.exists():
                (staging / EXACT_REPLAY_STATE_NAME).unlink(missing_ok=True)
                staging.rmdir()
    else:
        _write_exact_replay_state(root, next_state)


def _sealed_captain_merge_selector(arguments: Any) -> bool:
    """Recognize only a PR merge bound to an immutable sealed review batch.

    This is transport classification, not authorization. Captain resolves
    the batch, checks the live PR/CI, and revalidates the merge under its
    existing exact-head/base and queue guard. A local-review selector without
    a batch could resolve to a different revision on retry; keep it opaque.
    """
    if (
        not isinstance(arguments, dict)
        or set(arguments) - {
            "name", "profile", "allow_mutation", "parameters", "reason", "user_intent",
        }
        or arguments.get("name") != "captain-run"
        or arguments.get("profile") != "captain"
        or arguments.get("allow_mutation") is not True
    ):
        return False
    parameters = arguments.get("parameters")
    if (
        not isinstance(parameters, dict)
        or set(parameters) - {
            "actions", "local_repo", "prepare_pr_settlement", "allow_execution",
            "trusted_owner_mode", "autonomy_policy", "independent_review_required",
        }
        or parameters.get("allow_execution") is not True
    ):
        return False
    selector = parameters.get("prepare_pr_settlement")
    if (
        not isinstance(selector, dict)
        or set(selector) - {"review_batch_id", "actor_id", "purpose", "lease_owner_id"}
        or not isinstance(selector.get("review_batch_id"), str)
        or re.fullmatch(r"[a-f0-9]{32}", selector["review_batch_id"]) is None
    ):
        return False
    actions = parameters.get("actions")
    if not isinstance(actions, list) or len(actions) != 1:
        return False
    action = actions[0]
    if (
        not isinstance(action, dict)
        or set(action) - {
            "action", "high_impact", "role", "target", "scope", "risk",
            "target_change", "receipt_path", "irreversibility_record",
        }
        or action.get("action") != "pr-merge"
        or action.get("high_impact") is not True
        or action.get("role", "captain") != "captain"
        or action.get("target_change") is not None
    ):
        return False
    target = action.get("target")
    return bool(
        isinstance(target, dict)
        and not set(target) - {"repo", "pr", "base", "merge_method"}
        and isinstance(target.get("repo"), str)
        and target["repo"]
        and type(target.get("pr")) is int
        and target["pr"] > 0
        and isinstance(target.get("base"), str)
        and target["base"]
    )


def _replay_policy_for_call(tool_name: str, arguments: Any) -> str:
    if tool_name in DOMAIN_REPLAY_DELEGATED_TO_SEMANTICS:
        return "domain_delegated"
    if tool_name == "grip_run" and _sealed_captain_merge_selector(arguments):
        return "domain_delegated"
    # A fresh cleanup plan is a legitimate new observation. Its domain
    # revalidates the archive, checkout, recovery refs and coordination and
    # persists a short-lived plan; only the separately gated apply can remove.
    # Do not delegate apply, coercible booleans or ambiguous mixed-mode calls.
    if (
        tool_name == "grabowski_checkout_cleanup"
        and isinstance(arguments, dict)
        and not set(arguments) - {
            "repo", "checkout_path", "owner_id", "dry_run", "archive_id",
            "expected_head", "expected_branch", "expected_physical_identity",
            "plan_id", "expected_plan_sha256", "confirmation",
            "reason", "user_intent",
        }
        and all(isinstance(arguments.get(key), str) and arguments[key]
                for key in ("repo", "checkout_path", "owner_id"))
        and arguments.get("dry_run", True) is True
        and arguments.get("plan_id") is None
        and arguments.get("expected_plan_sha256") is None
        and arguments.get("confirmation", "") == ""
    ):
        return "domain_delegated"
    return "durable_transport_replay"


def consume_assertion(
    *,
    secret: str,
    client_scope_sha256: str,
    runtime_binding_sha256: str,
    asserted_runtime_binding_sha256: str,
    request_id: str,
    issued_at_unix: int,
    audience: str,
    tool_name: str,
    arguments_sha256: str,
    body_sha256: str,
    mac_sha256: str,
    session_id: str = "",
    now_unix: int | None = None,
    arguments: dict[str, Any] | None = None,
) -> dict[str, Any]:
    scope_hash = _sha256(client_scope_sha256, "transport client scope hash")
    legacy_replay_scope_hash = _replay_scope_sha256(secret)
    runtime_hash = _sha256(runtime_binding_sha256, "transport runtime binding hash")
    asserted_runtime_hash = _sha256(
        asserted_runtime_binding_sha256, "asserted transport runtime binding hash"
    )
    material = assertion_material(
        request_id=request_id,
        issued_at_unix=issued_at_unix,
        audience=audience,
        tool_name=tool_name,
        arguments_sha256=arguments_sha256,
        body_sha256=body_sha256,
        runtime_binding_sha256=asserted_runtime_hash,
    )
    if material["audience"] != ASSERTION_AUDIENCE:
        raise TransportAssertionError("transport assertion audience mismatch")
    now = validate_assertion_freshness(
        issued_at_unix=issued_at_unix,
        now_unix=now_unix,
    )
    supplied_mac = _sha256(mac_sha256, "transport assertion MAC")
    expected_mac = hmac.new(
        _secret_bytes(secret), _canonical_bytes(material), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(supplied_mac, expected_mac):
        raise TransportAssertionError("transport assertion MAC mismatch")
    if not hmac.compare_digest(asserted_runtime_hash, runtime_hash):
        raise TransportAssertionError("transport assertion runtime binding mismatch")

    if arguments is not None and not hmac.compare_digest(
        canonical_arguments_sha256(arguments), material["arguments_sha256"]
    ):
        raise TransportAssertionError("transport replay arguments digest mismatch")
    replay_policy = _replay_policy_for_call(material["tool_name"], arguments)
    with _state_lock() as lock_fd:
        if replay_policy == "domain_delegated":
            # Recheck after waiting for the cross-process lock. The initial
            # freshness test is only admission to the state lookup, not to effect.
            now = validate_assertion_freshness(
                issued_at_unix=issued_at_unix,
                now_unix=now_unix,
            )
            _consume_exact_request(
                # The enrolled connector label can change without changing
                # the credential or MAC. Bind exact packet consumption to
                # the authenticated credential namespace, not that label.
                legacy_replay_scope_hash, runtime_hash, material["request_id"],
                issued_at_unix, now, lock_fd,
            )
        else:
            for legacy_scope_hash, legacy_path in _legacy_tombstone_inventory(
                scope_hash, material["request_id"]
            ):
                existing = _read_tombstone(legacy_path)
                if existing is None:
                    continue
                legacy = _validated_legacy_tombstone(
                    existing, legacy_scope_hash, legacy_path
                )
                same_target = (
                    legacy["tool_name"] == material["tool_name"]
                    and legacy["arguments_sha256"] == material["arguments_sha256"]
                    and legacy["body_sha256"] == material["body_sha256"]
                    and legacy["runtime_binding_sha256"]
                    == material["runtime_binding_sha256"]
                )
                if legacy["request_id"] == material["request_id"]:
                    if not same_target:
                        raise TransportAssertionError(
                            "transport request id was reused for different evidence"
                        )
                    raise TransportAssertionReplay(
                        "signed one-call transport request was already consumed; do not repeat the mutation; reconcile target state"
                    )
                if (
                    replay_policy == "durable_transport_replay"
                    and legacy["body_sha256"] == material["body_sha256"]
                ):
                    same_intent = (
                        legacy["tool_name"] == material["tool_name"]
                        and legacy["arguments_sha256"] == material["arguments_sha256"]
                    )
                    if not same_intent:
                        raise TransportAssertionError(
                            "transport request body was rebound to different legacy evidence"
                        )
                    raise TransportAssertionReplay(
                        "signed one-call transport request was already consumed; do not repeat the mutation; reconcile target state"
                    )

            if session_id and _replay_filter_contains(
                scope_hash,
                _stable_scope_replay_id(material["body_sha256"]),
            ):
                raise TransportAssertionReplay(
                    "signed one-call transport request was already consumed or conservatively rejected by the durable replay filter; do not repeat the mutation; reconcile target state"
                )
            _consume_replay_filter(
                (
                    (legacy_replay_scope_hash, material["request_id"]),
                    (
                        scope_hash,
                        _stable_scope_replay_id(
                            material["body_sha256"], session_id=session_id
                        ),
                    ),
                )
            )

    receipt = {
        "schema_version": SCHEMA_VERSION,
        "kind": CONSUMPTION_KIND,
        "request_id": material["request_id"],
        "client_scope_sha256": scope_hash,
        "runtime_binding_sha256": material["runtime_binding_sha256"],
        "issued_at_unix": material["issued_at_unix"],
        "consumed_at_unix": now,
        "audience": material["audience"],
        "tool_name": material["tool_name"],
        "arguments_sha256": material["arguments_sha256"],
        "body_sha256": material["body_sha256"],
        "replay_policy": replay_policy,
    }
    receipt["receipt_sha256"] = _sha256_json(receipt)
    return {
        "schema_version": SCHEMA_VERSION,
        "state": "consumed",
        "single_use": True,
        "replay_policy": replay_policy,
        "transport_mode": ASSERTION_VERSION,
        "client_scope_sha256": scope_hash,
        "runtime_binding_sha256": material["runtime_binding_sha256"],
        "request_id": material["request_id"],
        "tool_name": material["tool_name"],
        "arguments_sha256": material["arguments_sha256"],
        "consumption_receipt_sha256": receipt["receipt_sha256"],
        "does_not_establish": [
            "application-level success of the admitted mutation",
            "human identity behind the authenticated connector",
            *(
                [
                    "application-level duplicate suppression",
                    "safe retry authority outside the durable domain semantics",
                ]
                if replay_policy == "domain_delegated"
                else ["safe replay after response loss"]
            ),
        ],
    }