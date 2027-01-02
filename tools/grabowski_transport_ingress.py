#!/usr/bin/env python3

from __future__ import annotations

import argparse
import asyncio
from contextlib import contextmanager
import fcntl
from functools import cache
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import re
import secrets
import stat
import time
from typing import Any
from urllib.parse import urlsplit

import grabowski_transport_assertion as assertion


# The root-owned drop-in is present during native profile trials. It only
# controls waiting, never the trusted selector or delivery authorization.
NATIVE_TRIAL = Path("/run/systemd/system/grabowski-operator.service.d/99-native-release-trial.conf")
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 18180
DEFAULT_UPSTREAM = "http://127.0.0.1:18181/mcp"
GREEN_UPSTREAM = "http://127.0.0.1:18182/mcp"
ROUTING_SLOTS = {
    "canonical": 18181,
    "green": 18182,
}
DEFAULT_TOKEN_FILE = (
    Path.home() / ".local/state/grabowski/transport-connectors/primary.token"
)
DEFAULT_SELECTOR_FILE = (
    Path.home()
    / ".local/state/grabowski/transport-connectors/operator-routing-selector.json"
)
DEFAULT_DEPLOYMENT_MANIFEST = (
    Path.home() / ".local/share/grabowski-mcp/deployment-manifest.json"
)
DEPLOYMENT_RELEASE_ROOT = Path.home() / ".local/share/grabowski-mcp-releases"
MAX_REQUEST_BYTES = 4 * 1024 * 1024
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_SELECTOR_BYTES = 16 * 1024
ROUTING_SELECTOR_KIND = "grabowski_transport_ingress_routing_selector"
ROUTING_SELECTOR_KEYS = frozenset(
    {
        "schema_version",
        "kind",
        "generation",
        "selected_slot",
        "upstream_port",
        "runtime_binding",
        "runtime_binding_sha256",
        "cutover_id",
        "previous_selector_sha256",
        "updated_at_unix",
        "selector_sha256",
    }
)
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
HEAD_RE = re.compile(r"[0-9a-f]{40}\Z")
TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{43,128}\Z")
HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
MANAGED_HEADER_PREFIX = "x-grabowski-"
CAPABILITY_HEADER = "X-Grabowski-Connector-Capability"
INGRESS_AUTH_HEADER = "X-Grabowski-Ingress-Auth"
INGRESS_VERSION_HEADER = "X-Grabowski-Ingress-Version"
REQUEST_ID_HEADER = "X-Grabowski-Request-Id"
REQUEST_TIMESTAMP_HEADER = "X-Grabowski-Request-Timestamp"
REQUEST_AUDIENCE_HEADER = "X-Grabowski-Request-Audience"
REQUEST_BODY_SHA256_HEADER = "X-Grabowski-Request-Body-Sha256"
RUNTIME_BINDING_SHA256_HEADER = "X-Grabowski-Runtime-Binding-Sha256"
REQUEST_MAC_HEADER = "X-Grabowski-Request-Mac"
OAUTH_PROTECTED_RESOURCE_PATH = "/.well-known/oauth-protected-resource"
OAUTH_PROTECTED_RESOURCE_MCP_PATH = "/.well-known/oauth-protected-resource/mcp"


class IngressConfigurationError(RuntimeError):
    pass


class RequestBodyTooLarge(ValueError):
    pass


def _canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(_canonical_json_bytes(value)).hexdigest()


def _validate_private_parent(path: Path, *, create: bool) -> Path:
    parent = path.parent
    if create:
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        linked = parent.lstat()
    except OSError as exc:
        raise IngressConfigurationError(
            "routing selector directory is unavailable"
        ) from exc
    if (
        stat.S_ISLNK(linked.st_mode)
        or not stat.S_ISDIR(linked.st_mode)
        or linked.st_uid != os.getuid()
        or stat.S_IMODE(linked.st_mode) & 0o077
    ):
        raise IngressConfigurationError(
            "routing selector directory must be private and owner-controlled"
        )
    resolved = parent.resolve(strict=True)
    if resolved != parent:
        raise IngressConfigurationError(
            "routing selector directory must be an exact real path"
        )
    return resolved


def _read_private_selector_bytes(path: Path) -> bytes:
    _validate_private_parent(path, create=False)
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise IngressConfigurationError("routing selector is unavailable") from exc
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != os.getuid()
            or stat.S_IMODE(before.st_mode) != 0o600
            or before.st_nlink != 1
            or before.st_size > MAX_SELECTOR_BYTES
        ):
            raise IngressConfigurationError(
                "routing selector must be one private owner-controlled regular file"
            )
        raw = os.read(descriptor, MAX_SELECTOR_BYTES + 1)
        after = os.fstat(descriptor)
        if len(raw) > MAX_SELECTOR_BYTES or os.read(descriptor, 1):
            raise IngressConfigurationError("routing selector exceeds size bound")
        if (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise IngressConfigurationError(
                "routing selector changed while being read"
            )
        return raw
    finally:
        os.close(descriptor)


def _validate_runtime_binding(value: Any) -> tuple[dict[str, str], str]:
    if not isinstance(value, dict) or set(value) != {
        "release_id",
        "repo_head",
        "registered_names_sha256",
        "agent_instructions_sha256",
    }:
        raise IngressConfigurationError("routing runtime binding shape is invalid")
    release_id = value.get("release_id")
    if (
        not isinstance(release_id, str)
        or not release_id
        or release_id.strip() != release_id
        or len(release_id.encode("utf-8")) > 512
    ):
        raise IngressConfigurationError("routing release id is invalid")
    for name in (
        "registered_names_sha256",
        "agent_instructions_sha256",
    ):
        if not isinstance(value.get(name), str) or SHA256_RE.fullmatch(value[name]) is None:
            raise IngressConfigurationError(f"routing {name} is invalid")
    repo_head = value.get("repo_head")
    if not isinstance(repo_head, str) or HEAD_RE.fullmatch(repo_head) is None:
        raise IngressConfigurationError("routing repository head is invalid")
    normalized = {
        "release_id": release_id,
        "repo_head": repo_head,
        "registered_names_sha256": value["registered_names_sha256"],
        "agent_instructions_sha256": value["agent_instructions_sha256"],
    }
    return normalized, assertion.runtime_binding_sha256(normalized)


def _validate_routing_selector(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != ROUTING_SELECTOR_KEYS:
        raise IngressConfigurationError("routing selector shape is invalid")
    if value.get("schema_version") != 1 or value.get("kind") != ROUTING_SELECTOR_KIND:
        raise IngressConfigurationError("routing selector contract is invalid")
    generation = value.get("generation")
    if (
        isinstance(generation, bool)
        or not isinstance(generation, int)
        or generation < 1
    ):
        raise IngressConfigurationError("routing selector generation is invalid")
    slot = value.get("selected_slot")
    if slot not in ROUTING_SLOTS or value.get("upstream_port") != ROUTING_SLOTS[slot]:
        raise IngressConfigurationError("routing selector target is not allowed")
    binding, binding_sha256 = _validate_runtime_binding(value.get("runtime_binding"))
    if value.get("runtime_binding_sha256") != binding_sha256:
        raise IngressConfigurationError("routing runtime binding hash mismatch")
    cutover_id = value.get("cutover_id")
    if (
        not isinstance(cutover_id, str)
        or re.fullmatch(r"[A-Za-z0-9._:@-]{1,128}", cutover_id) is None
    ):
        raise IngressConfigurationError("routing selector cutover id is invalid")
    previous = value.get("previous_selector_sha256")
    if previous is not None and (
        not isinstance(previous, str) or SHA256_RE.fullmatch(previous) is None
    ):
        raise IngressConfigurationError("routing selector predecessor hash is invalid")
    updated = value.get("updated_at_unix")
    if isinstance(updated, bool) or not isinstance(updated, int) or updated < 0:
        raise IngressConfigurationError("routing selector timestamp is invalid")
    declared = value.get("selector_sha256")
    if not isinstance(declared, str) or SHA256_RE.fullmatch(declared) is None:
        raise IngressConfigurationError("routing selector hash is invalid")
    unsigned = dict(value)
    unsigned.pop("selector_sha256")
    if _sha256_json(unsigned) != declared:
        raise IngressConfigurationError("routing selector hash mismatch")
    return {
        **value,
        "runtime_binding": binding,
        "upstream": f"http://127.0.0.1:{ROUTING_SLOTS[slot]}/mcp",
    }


def read_routing_selector(path: Path = DEFAULT_SELECTOR_FILE) -> dict[str, Any]:
    try:
        value = json.loads(_read_private_selector_bytes(path).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IngressConfigurationError("routing selector is invalid JSON") from exc
    return _validate_routing_selector(value)


def _routing_selector_fingerprint(path: Path) -> tuple[int, int, int, int, int]:
    try:
        linked = path.lstat()
    except OSError as exc:
        raise IngressConfigurationError("routing selector is unavailable") from exc
    if (
        stat.S_ISLNK(linked.st_mode)
        or not stat.S_ISREG(linked.st_mode)
        or linked.st_uid != os.getuid()
        or stat.S_IMODE(linked.st_mode) != 0o600
        or linked.st_nlink != 1
        or linked.st_size > MAX_SELECTOR_BYTES
    ):
        raise IngressConfigurationError(
            "routing selector must be one private owner-controlled regular file"
        )
    return (
        linked.st_dev,
        linked.st_ino,
        linked.st_size,
        linked.st_mtime_ns,
        linked.st_ctime_ns,
    )


def _read_routing_selector_snapshot(
    path: Path,
) -> tuple[dict[str, Any], tuple[int, int, int, int, int]]:
    before = _routing_selector_fingerprint(path)
    route = read_routing_selector(path)
    after = _routing_selector_fingerprint(path)
    if before != after:
        raise IngressConfigurationError(
            "routing selector changed while loading cached snapshot"
        )
    return route, after


@contextmanager
def _selector_lock(
    path: Path, *, exclusive: bool = True, create_parent: bool = True
):
    _validate_private_parent(path, create=create_parent)
    lock_path = path.parent / f".{path.name}.lock"
    # The publisher creates the private lock; ingress readers only need a
    # shared flock on that same inode, including on a read-only mount.
    access = (os.O_RDWR | os.O_CREAT) if exclusive else os.O_RDONLY
    flags = access | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        raise IngressConfigurationError("routing selector lock unavailable") from exc
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) != 0o600
            or metadata.st_nlink != 1
        ):
            raise IngressConfigurationError("routing selector lock is unsafe")
        fcntl.flock(
            descriptor, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        )
        yield
    finally:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)


def publish_routing_selector(
    *,
    path: Path = DEFAULT_SELECTOR_FILE,
    expected_selector_sha256: str | None,
    selected_slot: str,
    runtime_binding: dict[str, str],
    cutover_id: str,
    now_unix: int | None = None,
) -> dict[str, Any]:
    """CAS-publish one of the two fixed operator routes and verify readback."""
    if selected_slot not in ROUTING_SLOTS:
        raise IngressConfigurationError("routing selector target is not allowed")
    binding, binding_sha256 = _validate_runtime_binding(runtime_binding)
    if re.fullmatch(r"[A-Za-z0-9._:@-]{1,128}", cutover_id or "") is None:
        raise IngressConfigurationError("routing selector cutover id is invalid")
    timestamp = int(time.time()) if now_unix is None else now_unix
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp < 0:
        raise IngressConfigurationError("routing selector timestamp is invalid")
    with _selector_lock(path):
        current: dict[str, Any] | None
        try:
            current = read_routing_selector(path)
        except IngressConfigurationError as exc:
            if path.exists() or path.is_symlink():
                raise
            current = None
        observed_sha = current.get("selector_sha256") if current is not None else None
        if observed_sha != expected_selector_sha256:
            raise IngressConfigurationError("routing selector CAS precondition failed")
        material = {
            "schema_version": 1,
            "kind": ROUTING_SELECTOR_KIND,
            "generation": 1 if current is None else current["generation"] + 1,
            "selected_slot": selected_slot,
            "upstream_port": ROUTING_SLOTS[selected_slot],
            "runtime_binding": binding,
            "runtime_binding_sha256": binding_sha256,
            "cutover_id": cutover_id,
            "previous_selector_sha256": observed_sha,
            "updated_at_unix": timestamp,
        }
        payload = {**material, "selector_sha256": _sha256_json(material)}
        encoded = _canonical_json_bytes(payload) + b"\n"
        if len(encoded) > MAX_SELECTOR_BYTES:
            raise IngressConfigurationError("routing selector exceeds size bound")
        temporary = path.parent / f".{path.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
            0o600,
        )
        try:
            offset = 0
            while offset < len(encoded):
                written = os.write(descriptor, encoded[offset:])
                if written <= 0:
                    raise OSError("routing selector write made no progress")
                offset += written
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        try:
            os.replace(temporary, path)
            parent_descriptor = os.open(
                path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
            )
            try:
                os.fsync(parent_descriptor)
            finally:
                os.close(parent_descriptor)
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass
        observed = read_routing_selector(path)
        if observed.get("selector_sha256") != payload["selector_sha256"]:
            raise IngressConfigurationError("routing selector readback mismatch")
        return observed


def _read_private_token(path: Path) -> str:
    try:
        linked = os.lstat(path)
    except FileNotFoundError as exc:
        raise IngressConfigurationError(
            "transport connector token file is missing"
        ) from exc
    if (
        stat.S_ISLNK(linked.st_mode)
        or not stat.S_ISREG(linked.st_mode)
        or linked.st_uid != os.getuid()
        or stat.S_IMODE(linked.st_mode) & 0o077
        or linked.st_nlink != 1
        or linked.st_size > 256
    ):
        raise IngressConfigurationError("transport connector token file is unsafe")
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        if (
            opened.st_dev != linked.st_dev
            or opened.st_ino != linked.st_ino
            or opened.st_mode != linked.st_mode
            or opened.st_uid != linked.st_uid
            or opened.st_nlink != linked.st_nlink
        ):
            raise IngressConfigurationError(
                "transport connector token changed during open"
            )
        raw = os.read(fd, 257)
        if len(raw) > 256 or os.read(fd, 1):
            raise IngressConfigurationError(
                "transport connector token exceeds size bound"
            )
    finally:
        os.close(fd)
    try:
        token = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise IngressConfigurationError(
            "transport connector token must be ASCII"
        ) from exc
    if token.endswith("\n"):
        token = token[:-1]
    if TOKEN_RE.fullmatch(token) is None:
        raise IngressConfigurationError("transport connector token is invalid")
    return token


def _read_runtime_binding(path: Path) -> tuple[dict[str, str], str]:
    try:
        release_root = DEPLOYMENT_RELEASE_ROOT.resolve(strict=True)
        resolved = path.resolve(strict=True)
    except FileNotFoundError as exc:
        raise IngressConfigurationError("deployment manifest is unavailable") from exc
    if resolved == release_root or not resolved.is_relative_to(release_root):
        raise IngressConfigurationError(
            "deployment manifest is outside the immutable release root"
        )
    linked = resolved.lstat()
    if (
        not stat.S_ISREG(linked.st_mode)
        or linked.st_uid != os.getuid()
        or stat.S_IMODE(linked.st_mode) & 0o022
        or linked.st_nlink != 1
        or linked.st_size > MAX_MANIFEST_BYTES
    ):
        raise IngressConfigurationError("deployment manifest is unsafe")
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(resolved, flags)
    try:
        opened = os.fstat(fd)
        if (
            opened.st_dev != linked.st_dev
            or opened.st_ino != linked.st_ino
            or opened.st_mode != linked.st_mode
            or opened.st_uid != linked.st_uid
            or opened.st_nlink != linked.st_nlink
        ):
            raise IngressConfigurationError("deployment manifest changed during open")
        raw = os.read(fd, MAX_MANIFEST_BYTES + 1)
        if len(raw) > MAX_MANIFEST_BYTES or os.read(fd, 1):
            raise IngressConfigurationError("deployment manifest exceeds size bound")
    finally:
        os.close(fd)
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IngressConfigurationError("deployment manifest is invalid JSON") from exc
    if not isinstance(value, dict) or value.get("completion_status") != "complete":
        raise IngressConfigurationError("deployment manifest is incomplete")
    release_id = value.get("release_id")
    repo_head = value.get("repo_head")
    instructions = value.get("agent_instructions")
    entrypoint = value.get("entrypoint_contract")
    expected_tools = (
        entrypoint.get("expected_tools") if isinstance(entrypoint, dict) else None
    )
    if (
        not isinstance(release_id, str)
        or not release_id
        or resolved.parent.name != release_id
        or not isinstance(repo_head, str)
        or HEAD_RE.fullmatch(repo_head) is None
        or not isinstance(instructions, dict)
        or not isinstance(instructions.get("sha256"), str)
        or SHA256_RE.fullmatch(instructions["sha256"]) is None
        or not isinstance(expected_tools, list)
        or not expected_tools
        or not all(isinstance(item, str) and item for item in expected_tools)
        or len(set(expected_tools)) != len(expected_tools)
    ):
        raise IngressConfigurationError(
            "deployment manifest runtime binding is invalid"
        )
    registered_names_sha256 = hashlib.sha256(
        json.dumps(
            sorted(expected_tools),
            ensure_ascii=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    binding = {
        "release_id": release_id,
        "repo_head": repo_head,
        "registered_names_sha256": registered_names_sha256,
        "agent_instructions_sha256": instructions["sha256"],
    }
    return binding, assertion.runtime_binding_sha256(binding)


def _validate_upstream(value: str) -> str:
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise IngressConfigurationError("upstream URL is invalid") from exc
    if (
        parsed.scheme != "http"
        or parsed.hostname != "127.0.0.1"
        or port not in set(ROUTING_SLOTS.values())
        or parsed.path.rstrip("/") != "/mcp"
        or parsed.query
        or parsed.fragment
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise IngressConfigurationError(
            "upstream must be one of the two bound loopback Grabowski operators"
        )
    return value.rstrip("/")


def _forward_headers(request: Any, token: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for name, value in request.headers.items():
        lowered = name.lower()
        if (
            lowered in HOP_BY_HOP_HEADERS
            or lowered in {"host", "content-length"}
            or lowered.startswith(MANAGED_HEADER_PREFIX)
        ):
            continue
        result[name] = value
    result[CAPABILITY_HEADER] = token
    result[INGRESS_VERSION_HEADER] = assertion.ASSERTION_VERSION
    return result


FAILURE_HEADER = "x-grabowski-ingress-failure"


def _failure_headers(phase: str, status: int) -> dict[str, str]:
    # Only local constants and a fresh reference, never client-supplied IDs,
    # request material or exception text. A lost header cannot prove delivery.
    reference = secrets.token_hex(16)
    logging.getLogger(__name__).warning(
        "ingress_failure phase=%s status=%d ref=%s", phase, status, reference
    )
    return {FAILURE_HEADER: reference}


def _response_headers(response: Any) -> dict[str, str]:
    result: dict[str, str] = {}
    for name, value in response.headers.items():
        lowered = name.lower()
        if lowered in HOP_BY_HOP_HEADERS or lowered in {"content-length", FAILURE_HEADER}:
            continue
        result[name] = value
    return result


def _ingress_client_authenticated(headers: Any, token: str) -> bool:
    supplied = headers.get(INGRESS_AUTH_HEADER)
    return isinstance(supplied, str) and hmac.compare_digest(supplied, token)


def _rpc_request_id(payload: dict[str, Any]) -> str:
    if "id" not in payload or payload["id"] is None:
        raise ValueError("tools/call requires a JSON-RPC request id")
    try:
        encoded = json.dumps(
            payload["id"],
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("JSON-RPC request id is not canonical JSON") from exc
    if not encoded or len(encoded.encode("utf-8")) > 512:
        raise ValueError("JSON-RPC request id is too large")
    return encoded


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("ambiguous JSON")
    return obj


@cache
def _note_discovery_mismatch() -> None:
    # One fixed diagnostic per process. Never log client IDs or arbitrary headers.
    logging.getLogger(__name__).warning(
        "ingress_discovery_version_rejected version=2026-07-28 status=400 rpc=-32600 id=correlated"
    )


async def _discovery_error(stream: Any, request_id: str | int, version: str):
    # The legacy SDK rejects the version header before binding the request ID.
    # Preserve the 400 and error for legacy negotiation. Never retry discovery.
    buf = bytearray()
    async for chunk in stream:
        if len(buf) + len(chunk) > 4096:
            yield bytes(buf)
            yield chunk
            async for rest in stream:
                yield rest
            return
        buf.extend(chunk)
    try:
        rpc = json.loads(buf.decode(), object_pairs_hook=_unique_object)
        if (isinstance(rpc, dict) and set(rpc) == {"jsonrpc", "id", "error"}
                and rpc["jsonrpc"] == "2.0" and rpc["id"] == "server-error"):
            error = rpc["error"]
            prefix = f"Bad Request: Unsupported protocol version: {version}. Supported versions: "
            if (isinstance(error, dict) and set(error) == {"code", "message"}
                    and error["code"] == -32600 and isinstance(error["message"], str)
                    and error["message"].startswith(prefix)):
                rpc["id"] = request_id
                if version == "2026-07-28":
                    _note_discovery_mismatch()
                yield json.dumps(rpc, separators=(",", ":")).encode()
                return
    except (ValueError, RecursionError):
        pass
    yield bytes(buf)


def _error_stream(request: Any, body: bytes, upstream: Any):
    stream = upstream.aiter_raw()
    version = request.headers.get("mcp-protocol-version", "")
    if (request.method != "POST" or len(body) > 16384
            or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", version)
            or request.headers.get("mcp-method", "server/discover") != "server/discover"
            or upstream.headers.get("content-type", "").split(";")[0].strip() != "application/json"
            or any(k in upstream.headers for k in (
                "content-encoding", "etag", "digest", "content-digest", "content-md5",
            ))):
        return stream
    try:
        rpc = json.loads(body.decode(), object_pairs_hook=_unique_object)
        if (isinstance(rpc, dict) and rpc.get("jsonrpc") == "2.0"
                and rpc.get("method") == "server/discover"
                and set(rpc) <= {"jsonrpc", "method", "id", "params"}
                and isinstance(rpc.get("params", {}), dict)
                and type(rpc.get("id")) in (str, int)):
            _rpc_request_id(rpc)  # Apply the existing UTF-8 size limit.
            return _discovery_error(stream, rpc["id"], version)
    except (ValueError, RecursionError):
        pass
    return stream


def signed_tool_headers(
    *,
    token: str,
    body: bytes,
    session_id: str,
    runtime_binding_sha256: str,
    now_unix: int | None = None,
) -> dict[str, str]:
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {}
    if not isinstance(payload, dict) or payload.get("method") != "tools/call":
        return {}
    params = payload.get("params")
    if not isinstance(params, dict):
        raise ValueError("tools/call params must be an object")
    tool_name = params.get("name")
    arguments = params.get("arguments", {})
    if (
        not isinstance(tool_name, str)
        or not tool_name
        or len(tool_name.encode("utf-8")) > 256
    ):
        raise ValueError("tools/call name is invalid")
    if not isinstance(arguments, dict):
        raise ValueError("tools/call arguments must be an object")
    rpc_id = _rpc_request_id(payload)
    body_sha256 = hashlib.sha256(body).hexdigest()
    arguments_sha256 = assertion.canonical_arguments_sha256(arguments)
    request_id = assertion.derive_request_id(
        secret=token,
        session_id=session_id,
        rpc_request_id=rpc_id,
        body_sha256=body_sha256,
    )
    issued_at = int(time.time()) if now_unix is None else now_unix
    mac = assertion.assertion_mac(
        secret=token,
        request_id=request_id,
        issued_at_unix=issued_at,
        audience=assertion.ASSERTION_AUDIENCE,
        tool_name=tool_name,
        arguments_sha256=arguments_sha256,
        body_sha256=body_sha256,
        runtime_binding_sha256=runtime_binding_sha256,
    )
    return {
        REQUEST_ID_HEADER: request_id,
        REQUEST_TIMESTAMP_HEADER: str(issued_at),
        REQUEST_AUDIENCE_HEADER: assertion.ASSERTION_AUDIENCE,
        REQUEST_BODY_SHA256_HEADER: body_sha256,
        RUNTIME_BINDING_SHA256_HEADER: runtime_binding_sha256,
        REQUEST_MAC_HEADER: mac,
    }


async def _read_bounded_request_body(request: Any) -> bytes:
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not isinstance(chunk, bytes):
            raise ValueError("request body stream yielded a non-byte chunk")
        total += len(chunk)
        if total > MAX_REQUEST_BYTES:
            raise RequestBodyTooLarge("request body exceeds the size bound")
        chunks.append(chunk)
    return b"".join(chunks)


def _oauth_protected_resource_metadata(base_url: object) -> dict[str, object]:
    return {
        "resource": f"{str(base_url).rstrip('/')}/mcp",
        "resource_name": "Grabowski MCP",
        "authorization_servers": [],
        "bearer_methods_supported": [],
    }


# The private primary listener owns one expiring callback, not a work queue.
# The only payload is a lookup hint. No event method claims or completes work.
_DOT = "penny.assignment"
_DOT_FILE = DEFAULT_SELECTOR_FILE.with_name("penny-dot.json")
_DOT_SCHEMA = {
    "name": _DOT,
    "description": "A committed Penny assignment for Dot is ready for authenticated readback.",
    "delivery": ["webhook"],
    "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    "payloadSchema": {
        "type": "object", "additionalProperties": False,
        "properties": {"run_id": {"type": "string"}, "attempt": {"type": "integer"},
                       "envelope_sha256": {"type": "string"}},
        "required": ["run_id", "attempt", "envelope_sha256"],
    },
}


def _dot_storage_ready():
    # The legacy example unit can have an entirely read-only home. Do not
    # advertise subscriptions or even contact a callback in that namespace.
    try:
        parent = _validate_private_parent(_DOT_FILE, create=False)
        return (not os.statvfs(parent).f_flag & os.ST_RDONLY
                and os.access(parent, os.W_OK | os.X_OK))
    except (OSError, IngressConfigurationError):
        return False


def _dot_url(url):
    if (not isinstance(url, str) or not 1 <= len(url) <= 4096 or not url.isascii()
            or re.search(r"[\x00-\x20\x7f\\#]", url)):
        raise ValueError
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    if (parsed.scheme != "https" or parsed.port not in (443, None)
            or parsed.username is not None or not parsed.path.startswith("/")
            or parsed.path.startswith("//") or not re.fullmatch(r"[a-z0-9.-]+", host)
            or not ("." + host).endswith((".openai.com", ".chatgpt.com"))):
        raise ValueError
    return host, parsed.path + ("?" + parsed.query if parsed.query else "")


def _dot_key(key):
    import base64

    if not isinstance(key, str) or not key.startswith("whsec_") or len(key) > 100:
        raise ValueError
    raw = base64.b64decode(key[6:], validate=True)
    if not 24 <= len(raw) <= 64:
        raise ValueError
    return raw


def _dot_headers(sub, mid, body):
    import base64

    stamp = str(int(time.time()))
    signed = f"{mid}.{stamp}.".encode() + body
    mac = hmac.digest(_dot_key(sub["secret"]), signed, "sha256")
    return {"Content-Type": "application/json", "webhook-id": mid,
            "webhook-timestamp": stamp, "x-mcp-subscription-id": sub["id"],
            "webhook-signature": "v1," + base64.b64encode(mac).decode()}


_DOT_DEADLINE = 10.0


@cache
def _dot_resolver():
    from concurrent.futures import ThreadPoolExecutor

    return ThreadPoolExecutor(max_workers=1, thread_name_prefix="dot-dns")


async def _dot_exchange(sub, mid, payload):
    import httpcore
    import ipaddress
    import socket

    host, path = _dot_url(sub["url"])
    # The DNS pool is bounded independently of the short-lived callback loop.
    # A slow resolution cannot continue with a POST after cancellation.
    addresses = await asyncio.get_running_loop().run_in_executor(
        _dot_resolver(), socket.getaddrinfo, host, 443, socket.AF_INET, socket.SOCK_STREAM
    )
    if not addresses or any(not ipaddress.ip_address(a[4][0]).is_global
                            or ipaddress.ip_address(a[4][0]).is_multicast for a in addresses):
        raise ValueError
    body = _canonical_json_bytes(payload)
    headers = {"Host": host, **_dot_headers(sub, mid, body)}
    # Numeric TCP destination only. Retain the DNS name for TLS and Host.
    url = "https://" + addresses[0][4][0] + path
    async with httpcore.AsyncConnectionPool(retries=0) as pool:
        if sub["expires"] <= time.time():
            raise ValueError
        async with pool.stream("POST", url, headers=headers, content=body,
                               extensions={"sni_hostname": host}) as reply:
            if not 200 <= reply.status < 300:
                raise ValueError
            result = bytearray()
            if payload.get("type") == "verification":
                async for part in reply.aiter_stream():
                    if len(result) + len(part) > 2048:
                        raise ValueError
                    result.extend(part)
            return bytes(result)


def _dot_post(sub, mid, payload):
    # Synchronous worker only. One monotonic deadline covers resolution, TLS,
    # response headers and a slow-drip verification body.
    budget = min(_DOT_DEADLINE, sub["expires"] - time.time())
    if budget <= 0:
        raise ValueError
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(asyncio.wait_for(_dot_exchange(sub, mid, payload), budget))
    finally:
        loop.close()


def _dot_time(seconds):
    from datetime import datetime, timezone

    return datetime.fromtimestamp(seconds, timezone.utc).isoformat().replace("+00:00", "Z")


def _dot_load():
    try:
        fd = os.open(_DOT_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > 32768):
            raise ValueError
        row = json.loads(stream.read(32769))
    if (not isinstance(row, dict) or type(row.get("expires")) not in (float, int)
            or not 0 < row["expires"] <= time.time() + 86401
            or not re.fullmatch(r"sub_[a-f0-9]{32}", row.get("id", ""))):
        raise ValueError
    _dot_key(row["secret"])
    _dot_url(row["url"])
    return row


def _dot_save(row):
    import tempfile

    fd, name = tempfile.mkstemp(dir=_DOT_FILE.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(_canonical_json_bytes(row))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, _DOT_FILE)
    finally:
        Path(name).unlink(missing_ok=True)
    directory = os.open(_DOT_FILE.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _dot_locked(operation, *args):
    import fcntl

    parent = _validate_private_parent(_DOT_FILE, create=False)
    # Stable until release even as the file is replaced. Never queue a second POST.
    fd = os.open(parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current = _dot_load()
        return operation(current, *args)
    finally:
        os.close(fd)


def _dot_change(current, method, params):
    delivery = params.get("delivery") or {}
    url = delivery.get("url")
    if not _dot_storage_ready():
        raise ValueError
    if method == "events/unsubscribe":
        sid = params.get("id") or params.get("subscriptionId")
        if current and (url or sid) and (not sid or sid == current["id"]) and (
                not url or url == current["url"]):
            _DOT_FILE.unlink()
        return {}
    if (method != "events/subscribe" or params.get("name") != _DOT
            or params.get("arguments", {}) != {} or delivery.get("mode") != "webhook"):
        raise ValueError
    _dot_url(url)
    _dot_key(delivery.get("secret"))
    ttl = params.get("ttlMs", 86400000)
    if type(ttl) is not int or ttl < 1000:
        raise ValueError
    if current and current["expires"] > time.time() and current["url"] != url:
        raise ValueError
    sub = {"id": "sub_" + hashlib.sha256((_DOT + "\n" + url).encode()).hexdigest()[:32],
           "url": url, "secret": delivery["secret"],
           "expires": time.time() + min(ttl, 86400000) / 1000}
    challenge = secrets.token_urlsafe(32)
    reply = _dot_post(sub, "msg_" + secrets.token_hex(16),
                      {"type": "verification", "challenge": challenge})
    if (len(reply) > 2048 or not hmac.compare_digest(json.loads(reply)["challenge"], challenge)
            or sub["expires"] <= time.time()):
        raise ValueError
    _dot_save(sub)
    return {"id": sub["id"], "refreshBefore": _dot_time(sub["expires"]),
            "cursor": None, "truncated": False}


def _dot_assignment(status, run_id, attempt, envelope_sha256):
    co = status["coordination"]
    run = co["run"]
    bound = co["stored_lease_binding"]
    if (status["run_id"] != run_id or status["root_binding_source"] != "journal-bound"
            or status["journal_available"] is not True or co["status"] != "coordinated"
            or co["blocking"] is not False or run["run_id"] != run_id
            or run["worker_id"] != "grabowski-moneypenny-dot"
            or run["state"] != "assigned" or run["error"] is not None
            or run["external_system"] is not None or run["external_id"] is not None
            or type(run["attempt"]) is not int or run["attempt"] != attempt
            or run["envelope_sha256"] != envelope_sha256 or not run["reservations"]
            or co["lease"]["status"] != "active-bound"
            or bound["owner_id"] != "bureau-run:" + run_id or bound["task_id"] != run["task_id"]
            or not bound["lease_snapshots"]
            or bound["lease_snapshots"] != co["lease"]["binding"]["lease_snapshots"]
            or any(type(s["expires_at_unix"]) is not int or s["expires_at_unix"] <= time.time()+60
                   for s in bound["lease_snapshots"])):
        raise ValueError("Dot assignment no longer current")


def _dot_wake(run_id, attempt, envelope_sha256):
    """Private call after Penny checked its local grant. No MCP send method."""
    return _dot_locked(_dot_notify, run_id, attempt, envelope_sha256)


def _dot_status(run_id):
    from grabowski_bureau_pickup import grabowski_bureau_pickup_status

    return grabowski_bureau_pickup_status(run_id)


def _dot_reserve(data, mid):
    """One durable send intent in the existing Run journal. Never a result."""
    from grabowski_bureau_pickup import _open_run_directory, _write_bound_json

    directory, fd = _open_run_directory(data["run_id"], create=False)
    name = "penny-dot-notify-intent.json"
    try:
        try:
            os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            # Distinct contenders cannot both match the create-only preimage.
            _write_bound_json(directory / name, {
                "kind": "penny-dot-notify-intent-v1", "event_id": mid,
                "assignment": data, "nonce": secrets.token_hex(16),
            })
            return True
        return False
    finally:
        os.close(fd)


def _dot_notify(current, run_id, attempt, envelope_sha256):
    """Transport only. The local caller must verify Bureau ownership before use."""
    if not current or current["expires"] <= time.time():
        return "unavailable"
    if (not re.fullmatch(r"BUR-RUN-\d{8}T\d{6}Z-[a-f0-9]{10}", run_id, re.ASCII)
            or type(attempt) is not int or attempt < 1
            or not re.fullmatch(r"[a-f0-9]{64}", envelope_sha256)):
        raise ValueError
    data = {"run_id": run_id, "attempt": attempt, "envelope_sha256": envelope_sha256}
    mid = "penny-" + _sha256_json(data)
    _dot_assignment(_dot_status(run_id), run_id, attempt, envelope_sha256)
    if not _dot_reserve(data, mid):
        return "reconcile"
    _dot_assignment(_dot_status(run_id), run_id, attempt, envelope_sha256)
    _dot_post(current, mid, {"eventId": mid, "name": _DOT, "timestamp": _dot_time(time.time()),
                             "data": data, "cursor": None})
    return "delivered"


async def _dot_rpc(rpc):
    from starlette.responses import JSONResponse

    response = {"jsonrpc": "2.0", "id": rpc.get("id")}
    try:
        if (rpc.get("jsonrpc") != "2.0" or type(rpc.get("id")) not in (int, str)
                or not isinstance(rpc.get("params", {}), dict)):
            raise ValueError
        if rpc["method"] == "events/list":
            response["result"] = {"events": [_DOT_SCHEMA] if _dot_storage_ready() else []}
        else:
            response["result"] = await asyncio.to_thread(
                _dot_locked, _dot_change, rpc["method"], rpc["params"]
            )
    except Exception:
        # Never echo callback credentials, upstream bodies or exception strings.
        response["error"] = {"code": -32602, "message": "Dot event request refused"}
    return JSONResponse(response, headers={"Cache-Control": "no-store"})


def _dot_method(body):
    try:
        rpc = json.loads(body.decode("utf-8"), object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        return {}
    return rpc if isinstance(rpc, dict) else {}


def _with_events(raw, request_id):
    message = _dot_method(raw)
    result = message.get("result")
    if (message.get("id") != request_id or not isinstance(result, dict)
            or not isinstance(result.get("capabilities"), dict)):
        return raw
    if not _dot_storage_ready():
        return raw
    result["capabilities"]["events"] = {}
    return _canonical_json_bytes(message)


async def _dot_initialize(upstream, rpc):
    # Only intercept the bounded initialize response. Preserve SSE framing,
    # session headers, unrelated events and every non-initialize stream.
    kind = upstream.headers.get("content-type", "").split(";")[0].strip()
    if (upstream.headers.get("content-encoding", "identity") != "identity"
            or kind not in ("application/json", "text/event-stream")):
        async for part in upstream.aiter_raw():
            yield part
        return
    buf = bytearray()
    async for part in upstream.aiter_raw():
        buf.extend(part)
        if len(buf) > MAX_REQUEST_BYTES:
            raise ValueError("unbounded initialize response")
        if kind == "text/event-stream":
            while b"\n" in buf:
                line, _, rest = buf.partition(b"\n")
                buf = rest
                if line.startswith(b"data:"):
                    end = b"\r" if line.endswith(b"\r") else b""
                    line = b"data: " + _with_events(line[5:].strip(), rpc["id"]) + end
                yield bytes(line) + b"\n"
    if buf:
        yield _with_events(bytes(buf), rpc["id"]) if kind == "application/json" else bytes(buf)


class TransportIngress:
    _primary_events = False

    def __init__(
        self,
        *,
        token: str,
        selector_file: Path | None = None,
        upstream: str | None = None,
        runtime_binding_sha256: str | None = None,
    ) -> None:
        self._token = token
        self._selector_file = selector_file
        self._selector_route: dict[str, Any] | None = None
        self._selector_fingerprint: tuple[int, int, int, int, int] | None = None
        self._static_route: dict[str, Any] | None = None
        if selector_file is not None:
            if upstream is not None or runtime_binding_sha256 is not None:
                raise IngressConfigurationError(
                    "selector routing cannot be combined with a static upstream"
                )
            with _selector_lock(
                selector_file, exclusive=False, create_parent=False
            ):
                route, fingerprint = _read_routing_selector_snapshot(selector_file)
            self._selector_route = route
            self._selector_fingerprint = fingerprint
        else:
            if upstream is None or runtime_binding_sha256 is None:
                raise IngressConfigurationError(
                    "explicit static routing requires upstream and runtime binding"
                )
            if SHA256_RE.fullmatch(runtime_binding_sha256) is None:
                raise IngressConfigurationError("runtime binding digest is invalid")
            validated = _validate_upstream(upstream)
            self._static_route = {
                "upstream": validated,
                "upstream_port": urlsplit(validated).port,
                "runtime_binding_sha256": runtime_binding_sha256,
                "selected_slot": "static-test-only",
                "selector_sha256": None,
                "generation": None,
                "runtime_binding": {},
            }

    def _route(self) -> dict[str, Any]:
        if self._selector_file is not None:
            with _selector_lock(
                self._selector_file, exclusive=False, create_parent=False
            ):
                fingerprint = _routing_selector_fingerprint(self._selector_file)
                if (
                    self._selector_route is None
                    or fingerprint != self._selector_fingerprint
                ):
                    route, fingerprint = _read_routing_selector_snapshot(
                        self._selector_file
                    )
                    self._selector_route = route
                    self._selector_fingerprint = fingerprint
                return dict(self._selector_route)
        assert self._static_route is not None
        return dict(self._static_route)

    async def health(self, request: Any) -> Any:
        from starlette.responses import JSONResponse

        try:
            route = self._route()
        except IngressConfigurationError as exc:
            return JSONResponse(
                {
                    "schema_version": 2,
                    "service": "grabowski-transport-ingress",
                    "healthy": False,
                    "selector_authoritative": self._selector_file is not None,
                    "error": type(exc).__name__,
                },
                status_code=503,
                headers={"Cache-Control": "no-store"},
            )
        return JSONResponse(
            {
                "schema_version": 2,
                "service": "grabowski-transport-ingress",
                "healthy": True,
                "assertion_version": assertion.ASSERTION_VERSION,
                "runtime_binding_sha256": route["runtime_binding_sha256"],
                "release_id": route.get("runtime_binding", {}).get("release_id"),
                "repo_head": route.get("runtime_binding", {}).get("repo_head"),
                "upstream": "loopback-operator",
                "upstream_port": route["upstream_port"],
                "selected_slot": route["selected_slot"],
                "selector_authoritative": self._selector_file is not None,
                "selector_sha256": route["selector_sha256"],
                "selector_generation": route["generation"],
            },
            headers={"Cache-Control": "no-store"},
        )

    async def oauth_resource(self, request: Any) -> Any:
        from starlette.responses import JSONResponse

        return JSONResponse(
            _oauth_protected_resource_metadata(request.base_url),
            headers={"Cache-Control": "no-store"},
        )

    async def proxy(self, request: Any) -> Any:
        import httpx
        from starlette.background import BackgroundTask
        from starlette.responses import JSONResponse, StreamingResponse

        if not _ingress_client_authenticated(request.headers, self._token):
            return JSONResponse(
                {"error": "unauthorized_ingress_client"}, status_code=401
            )
        try:
            route = self._route()
        except IngressConfigurationError:
            return JSONResponse(
                {"error": "routing_selector_unavailable"}, status_code=503,
                headers={"Cache-Control": "no-store", **_failure_headers("selector", 503)},
            )
        declared_length: int | None = None
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                declared_length = int(content_length, 10)
            except ValueError:
                return JSONResponse(
                    {"error": "invalid_content_length"}, status_code=400
                )
            if declared_length < 0:
                return JSONResponse(
                    {"error": "invalid_content_length"}, status_code=400
                )
            if declared_length > MAX_REQUEST_BYTES:
                return JSONResponse({"error": "request_too_large"}, status_code=413)
        try:
            body = await _read_bounded_request_body(request)
        except RequestBodyTooLarge:
            return JSONResponse({"error": "request_too_large"}, status_code=413)
        except (TypeError, ValueError):
            return JSONResponse({"error": "invalid_request_body"}, status_code=400)
        if declared_length is not None and len(body) != declared_length:
            return JSONResponse({"error": "content_length_mismatch"}, status_code=400)
        rpc = {}
        if self._primary_events and request.method == "POST":
            rpc = _dot_method(body)
            if isinstance(rpc.get("method"), str) and rpc["method"].startswith("events/"):
                return await _dot_rpc(rpc)
        initializing = rpc.get("method") == "initialize" and "id" in rpc
        # Only the managed loopback endpoint changes during native activation.
        # Wait on a refused connection *before* any upstream delivery. A read,
        # write, protocol error, timeout or upstream response is never replayed.
        deadline = time.monotonic() + 30
        connect_timeout = None
        delays = iter((0.25, 0.5, 1, 2, 3, 4, 4, 4, 4, 4) if self._selector_file else ())
        while True:
            headers = _forward_headers(request, self._token)
            if initializing:
                headers["accept-encoding"] = "identity"
            try:
                headers.update(
                    signed_tool_headers(
                        token=self._token,
                        body=body,
                        session_id=request.headers.get("mcp-session-id", ""),
                        runtime_binding_sha256=route["runtime_binding_sha256"],
                    )
                )
            except (ValueError, assertion.TransportAssertionError) as exc:
                return JSONResponse(
                    {"error": "invalid_mcp_request", "detail": str(exc)},
                    status_code=400,
                )
            query = request.url.query
            url = route["upstream"] + (f"?{query}" if query else "")
            client = httpx.AsyncClient(
                timeout=connect_timeout,
                follow_redirects=False, trust_env=False
            )
            outbound = client.build_request(
                request.method,
                url,
                headers=headers,
                content=body if body else None,
            )
            try:
                upstream = await client.send(outbound, stream=True)
                break
            except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                await client.aclose()
                delay = next(delays, None)
                if (delay is None or isinstance(exc, httpx.ConnectTimeout)
                        or time.monotonic() + delay >= deadline or not NATIVE_TRIAL.is_file()):
                    return JSONResponse(
                        {"error": "operator_unavailable", "upstream_request_sent": False},
                        status_code=503,
                        headers={"Cache-Control": "no-store", **_failure_headers("connect", 503)},
                    )
                await asyncio.sleep(delay)
                remaining = deadline - time.monotonic()
                if remaining <= 0 or await request.is_disconnected():
                    return JSONResponse(
                        {"error": "operator_unavailable", "upstream_request_sent": False},
                        status_code=503,
                        headers={"Cache-Control": "no-store", **_failure_headers("connect", 503)},
                    )
                connect_timeout = httpx.Timeout(None, connect=remaining)
                try:
                    route = self._route()
                except IngressConfigurationError:
                    return JSONResponse(
                        {"error": "routing_selector_unavailable", "upstream_request_sent": False},
                        status_code=503,
                        headers={"Cache-Control": "no-store", **_failure_headers("selector", 503)},
                    )
            except BaseException:
                await client.aclose()
                raise

        async def close_upstream() -> None:
            await upstream.aclose()
            await client.aclose()

        response_headers = _response_headers(upstream)
        if upstream.status_code in (503, 504):
            response_headers.update(_failure_headers("upstream", upstream.status_code))
        return StreamingResponse(
            _dot_initialize(upstream, rpc) if initializing and upstream.status_code == 200
            else _error_stream(request, body, upstream) if upstream.status_code == 400
            else upstream.aiter_raw(),
            status_code=upstream.status_code,
            headers=response_headers,
            background=BackgroundTask(close_upstream),
        )


def build_app(
    *,
    primary_events: bool = False,
    token: str,
    selector_file: Path | None = None,
    upstream: str | None = None,
    runtime_binding_sha256: str | None = None,
) -> Any:
    from starlette.applications import Starlette
    from starlette.routing import Route

    ingress = TransportIngress(
        token=token,
        selector_file=selector_file,
        upstream=upstream,
        runtime_binding_sha256=runtime_binding_sha256,
    )
    ingress._primary_events = primary_events and selector_file == DEFAULT_SELECTOR_FILE
    return Starlette(
        routes=[
            Route("/_grabowski/transport-ingress", ingress.health, methods=["GET"]),
            Route(
                OAUTH_PROTECTED_RESOURCE_PATH,
                ingress.oauth_resource,
                methods=["GET"],
            ),
            Route(
                OAUTH_PROTECTED_RESOURCE_MCP_PATH,
                ingress.oauth_resource,
                methods=["GET"],
            ),
            Route("/mcp", ingress.proxy, methods=["GET", "POST", "DELETE"]),
        ]
    )


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the signed Grabowski transport ingress."
    )
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--selector-file", default=str(DEFAULT_SELECTOR_FILE))
    parser.add_argument("--token-file", default=str(DEFAULT_TOKEN_FILE))
    parser.add_argument(
        "--deployment-manifest", default=str(DEFAULT_DEPLOYMENT_MANIFEST)
    )
    return parser.parse_args()


def main() -> None:
    import uvicorn

    args = _parse_args()
    if args.host != DEFAULT_HOST:
        raise SystemExit("transport ingress must bind to 127.0.0.1")
    if not 1024 <= args.port <= 65535 or args.port == 18181:
        raise SystemExit("transport ingress port is invalid")
    token = _read_private_token(Path(args.token_file).expanduser())
    app = build_app(
        primary_events=(args.port == DEFAULT_PORT and Path(args.token_file).expanduser() == DEFAULT_TOKEN_FILE),
        token=token,
        selector_file=Path(args.selector_file).expanduser(),
    )
    uvicorn.run(
        # The user unit has TimeoutStopSec=20. Leave time to cancel pending
        # streams and finish lifespan shutdown before systemd sends SIGKILL.
        # This applies only on shutdown, never as a live tool deadline.
        app, host=args.host, port=args.port, log_level="warning", access_log=False,
        timeout_graceful_shutdown=18,
    )


if __name__ == "__main__":
    main()
