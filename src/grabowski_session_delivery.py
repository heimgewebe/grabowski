#!/usr/bin/env python3
"""Deliver one message to an existing Claude Code cloud session.

Sending text to an existing session writes nothing in a local checkout, so it
takes no task, lease or worktree. An operator connector first names the exact
session and the owner instruction behind it, for one open Bureau run or for a
session that has none. The cloud connector is shared by all cloud sessions, so
its own claim never selects a target. Delivery records are create-only: a
repeated or interrupted send never posts a second message, and only the
recipient learns the token that confirms receipt.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
from typing import Any, Iterator

try:
    import grabowski_operator_core as operator
except ModuleNotFoundError:
    import grabowski_operator as operator
from grabowski_redaction import redact_sensitive_text


SCHEMA_VERSION = 1
STATE_ROOT = Path.home() / ".local" / "state" / "grabowski" / "session-delivery"
RECIPIENT_CONNECTOR = "claude-code-cloud"
OPERATOR_CONNECTORS = frozenset({"primary", "claude-code"})
SENDER_CONNECTORS = OPERATOR_CONNECTORS | {RECIPIENT_CONNECTOR}
LIVE_RUN_STATES = frozenset({"assigned", "running", "verifying"})
RUN_ID_RE = re.compile(r"BUR-RUN-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{10}")
SESSION_ID_RE = re.compile(r"session_[A-Za-z0-9]{16,64}")
EXTERNAL_SESSION_RE = re.compile(r"(?:session|cse)_([A-Za-z0-9_]+)")
DELIVERY_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
TOKEN_RE = re.compile(r"[0-9a-f]{32}")
MAX_MESSAGE_BYTES = 16 * 1024
MAX_NOTE_BYTES = 4 * 1024
MAX_AUTHORIZATION_BYTES = 1024
MAX_RECORD_BYTES = 64 * 1024
# The connector gives up after 60 seconds; the Bureau and login reads need some of that.
SEND_TIMEOUT_SECONDS = 30
RUN_FIELDS = ("run_id", "worker_id")
TARGET_FIELDS = ("session_id", *RUN_FIELDS)
ACTION_FIELDS = {
    "bind": frozenset({*TARGET_FIELDS, "authorization"}),
    "unbind": frozenset(TARGET_FIELDS),
    "send": frozenset({*TARGET_FIELDS, "delivery_id", "message"}),
    "confirm": frozenset({*TARGET_FIELDS, "delivery_id", "token", "note"}),
    "status": frozenset({*TARGET_FIELDS, "delivery_id"}),
}
OPTIONAL_FIELDS = frozenset({*RUN_FIELDS, "note"})


class SessionDeliveryError(RuntimeError):
    """The request was refused before any message left this host."""


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _private_directory(path: Path, *, create: bool) -> None:
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    try:
        found = path.lstat()
    except FileNotFoundError:
        raise SessionDeliveryError("this target is not bound") from None
    if (
        not stat.S_ISDIR(found.st_mode)
        or found.st_uid != os.getuid()
        or stat.S_IMODE(found.st_mode) & 0o077
    ):
        raise SessionDeliveryError("session delivery state is not private")


def _target_directory(target: dict[str, Any], *, create: bool = False) -> Path:
    if create:
        STATE_ROOT.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    _private_directory(STATE_ROOT, create=create)
    directory = STATE_ROOT / (target["run_id"] or target["session_id"])
    _private_directory(directory, create=create)
    return directory


@contextmanager
def _locked(directory: Path) -> Iterator[None]:
    """Keep a target unchanged from its last binding check until the CLI returned."""
    descriptor = os.open(
        directory / "target.lock", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600
    )
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise SessionDeliveryError(
                "another request for this target is running; repeat this one afterwards"
            ) from exc
        yield
    finally:
        os.close(descriptor)


def _read(path: Path) -> dict[str, Any] | None:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise SessionDeliveryError("session delivery record is not readable") from exc
    with os.fdopen(descriptor, "rb") as handle:
        found = os.fstat(handle.fileno())
        raw = handle.read(MAX_RECORD_BYTES + 1)
    if (
        not stat.S_ISREG(found.st_mode)
        or found.st_uid != os.getuid()
        or stat.S_IMODE(found.st_mode) & 0o077
        or len(raw) > MAX_RECORD_BYTES
    ):
        raise SessionDeliveryError("session delivery record is not private or too large")
    try:
        value = json.loads(raw)
    except ValueError as exc:
        raise SessionDeliveryError("session delivery record is invalid") from exc
    if not isinstance(value, dict) or value.get("schema_version") != SCHEMA_VERSION:
        raise SessionDeliveryError("session delivery record is invalid")
    return value


def _create(path: Path, value: dict[str, Any]) -> bool:
    """Publish one complete record, or report that the name is already taken."""
    raw = json.dumps(
        {"schema_version": SCHEMA_VERSION, **value}, ensure_ascii=False, sort_keys=True
    ).encode("utf-8")
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}")
    descriptor = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError:
            return False
    finally:
        temporary.unlink()
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return True


def _text(value: Any, *, label: str, maximum: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SessionDeliveryError(f"{label} must be non-empty text")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise SessionDeliveryError(f"{label} is not valid text") from exc
    if size > maximum:
        raise SessionDeliveryError(f"{label} exceeds {maximum} bytes")
    if any(ord(char) < 32 and char not in "\n\t" for char in value):
        raise SessionDeliveryError(f"{label} contains control characters")
    if redact_sensitive_text(value)[1]:
        raise SessionDeliveryError(f"{label} looks like it contains a credential")
    return value


def _validate(parameters: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    request = dict(parameters)
    action = request.pop("action", None)
    allowed = ACTION_FIELDS.get(action) if isinstance(action, str) else None
    if allowed is None:
        raise SessionDeliveryError("action must be one of " + ", ".join(ACTION_FIELDS))
    unknown = set(request) - allowed
    missing = allowed - OPTIONAL_FIELDS - set(request)
    if unknown or missing:
        raise SessionDeliveryError(
            f"{action} fields differ; missing={sorted(missing)} unknown={sorted(unknown)}"
        )
    for field, pattern in (
        ("run_id", RUN_ID_RE), ("session_id", SESSION_ID_RE),
        ("delivery_id", DELIVERY_ID_RE), ("token", TOKEN_RE),
    ):
        if field in request and (
            not isinstance(request[field], str) or pattern.fullmatch(request[field]) is None
        ):
            raise SessionDeliveryError(f"{field} is invalid")
    if len(set(RUN_FIELDS) & set(request)) == 1:
        raise SessionDeliveryError("run_id and worker_id belong together")
    if "worker_id" in request:
        _text(request["worker_id"], label="worker_id", maximum=512)
    return action, {**dict.fromkeys(RUN_FIELDS), **request}


def _target(value: dict[str, Any]) -> dict[str, Any]:
    return {field: value.get(field) for field in TARGET_FIELDS}


def _require_live_run(request: dict[str, Any]) -> str | None:
    """Check the named run against Bureau and return its task, if a run is named."""
    if request["run_id"] is None:
        return None
    import grabowski_bureau_pickup as pickup

    try:
        status = pickup.grabowski_bureau_pickup_status(request["run_id"])
    except (OSError, RuntimeError, ValueError) as exc:
        raise SessionDeliveryError("Bureau run is not observable") from exc
    coordination = status.get("coordination")
    run = coordination.get("run") if isinstance(coordination, dict) else None
    if not isinstance(run, dict) or run.get("run_id") != request["run_id"]:
        raise SessionDeliveryError("Bureau does not know this run")
    if run.get("worker_id") != request["worker_id"]:
        raise SessionDeliveryError("worker_id does not own this Bureau run")
    if run.get("state") not in LIVE_RUN_STATES:
        raise SessionDeliveryError("Bureau run is no longer open")
    external = EXTERNAL_SESSION_RE.fullmatch(str(run.get("external_id")))
    if external is None and run.get("external_system") == RECIPIENT_CONNECTOR:
        raise SessionDeliveryError("Bureau names no readable session for this run")
    if external is not None and f"session_{external[1]}" != request["session_id"]:
        raise SessionDeliveryError("Bureau names another session for this run")
    return str(run.get("task_id"))


def _require_binding(request: dict[str, Any]) -> Path:
    directory = _target_directory(request)
    binding = _read(directory / "binding.json")
    if binding is None:
        raise SessionDeliveryError("this target is not bound")
    if _target(binding) != _target(request):
        raise SessionDeliveryError("run, worker and session do not match the binding")
    return directory


def _require_operator(connector_id: str) -> None:
    if connector_id not in OPERATOR_CONNECTORS:
        raise SessionDeliveryError("only an operator connector can choose a target session")


def _bind(request: dict[str, Any], connector_id: str) -> dict[str, Any]:
    _require_operator(connector_id)
    authorization = _text(
        request["authorization"], label="authorization", maximum=MAX_AUTHORIZATION_BYTES
    )
    target = _target(request)
    task_id = _require_live_run(request)
    directory = _target_directory(target, create=True)
    with _locked(directory):
        created = _create(directory / "binding.json", {
            **target, "task_id": task_id, "authorization": authorization,
            "connector_id": connector_id, "bound_at": _now(),
        })
        if not created:
            _require_binding(target)
    if created:
        operator.base._append_audit({
            "operation": "session-delivery-bind", "connector_id": connector_id,
            "task_id": task_id, "authorization": authorization, **target,
        })
    return {**target, "state": "bound", "replayed": not created}


def _unbind(request: dict[str, Any], connector_id: str) -> dict[str, Any]:
    """Withdraw a target so that a wrong or outdated choice can be corrected."""
    _require_operator(connector_id)
    target = _target(request)
    with _locked(_target_directory(target)):
        directory = _require_binding(target)
        (directory / "binding.json").rename(
            directory / f"binding.withdrawn-{secrets.token_hex(8)}.json"
        )
    operator.base._append_audit({
        "operation": "session-delivery-unbind", "connector_id": connector_id, **target,
    })
    return {**target, "state": "unbound", "replayed": False}


def _require_delivery(request: dict[str, Any]) -> tuple[Path, dict[str, Any]]:
    """Find one delivery by its own record, which outlives a withdrawn binding."""
    directory = _target_directory(request)
    intent = _read(directory / f"{request['delivery_id']}.intent.json")
    if intent is None or _target(intent) != _target(request):
        raise SessionDeliveryError("delivery_id is unknown for this target")
    return directory, intent


def _status(directory: Path, delivery_id: str) -> dict[str, Any]:
    intent = _read(directory / f"{delivery_id}.intent.json")
    if intent is None:
        raise SessionDeliveryError("delivery_id is unknown for this target")
    result = _read(directory / f"{delivery_id}.result.json")
    confirmation = _read(directory / f"{delivery_id}.confirmed.json")
    if confirmation is not None:
        state = "confirmed"
    elif result is not None:
        state = str(result.get("state"))
    else:
        state = "outcome_unknown"
    return {
        **_target(intent),
        "delivery_id": delivery_id,
        "state": state,
        "sender": intent["sender"],
        "message_sha256": intent["message_sha256"],
        "started_at": intent["started_at"],
        "finished_at": result.get("finished_at") if result else None,
        "error": result.get("error") if result else None,
        "confirmed_at": confirmation.get("confirmed_at") if confirmation else None,
        "note": confirmation.get("note") if confirmation else None,
    }


def _dispatch(text: str, session_id: str, environment: dict[str, str]) -> dict[str, Any]:
    """Post the message once and say what the CLI proves about it.

    Only the documented refusals for a missing or archived session prove that
    nothing arrived. Every other failure leaves the outcome open.
    """
    from grabowski_coding_agent_router_cli import claude_executable

    executable = claude_executable()
    if executable is None:
        return {"state": "not_sent", "error": "the Claude CLI is not installed"}
    argv = [executable, "-p", "--cloud", session_id, "--output-format", "json"]
    try:
        completed = subprocess.run(
            argv, input=text, capture_output=True, text=True, encoding="utf-8",
            errors="replace", cwd=operator.HOME, env=environment,
            timeout=SEND_TIMEOUT_SECONDS, check=False,
        )
    except subprocess.TimeoutExpired:
        return {"state": "outcome_unknown", "error": "the CLI did not finish in time"}
    except OSError as exc:
        return {"state": "not_sent", "error": f"the CLI did not start: {type(exc).__name__}"}
    try:
        answer = json.loads(completed.stdout)
    except ValueError:
        answer = None
    if not isinstance(answer, dict):
        answer = {}
    if (
        completed.returncode == 0
        and answer.get("ok") is True
        and answer.get("session_id") == session_id
    ):
        return {"state": "sent", "error": None}
    error = str(answer.get("error") or completed.stderr or "unexpected CLI answer")
    refused = answer.get("ok") is False and (
        f"Session not found: {session_id}" in error
        or f"cloud session {session_id} is archived" in error
    )
    return {
        "state": "not_sent" if refused else "outcome_unknown",
        "error": redact_sensitive_text(error)[0].strip()[:400],
    }


def _send(request: dict[str, Any], connector_id: str) -> dict[str, Any]:
    if connector_id not in SENDER_CONNECTORS:
        raise SessionDeliveryError("this connector cannot send session messages")
    message = _text(request["message"], label="message", maximum=MAX_MESSAGE_BYTES)
    directory = _require_binding(request)
    target = _target(request)
    delivery_id = request["delivery_id"]
    digest = _sha256(message)

    def replay() -> dict[str, Any]:
        stored = _status(directory, delivery_id)
        if (
            stored["message_sha256"] != digest
            or stored["sender"] != connector_id
            or _target(stored) != target
        ):
            raise SessionDeliveryError("delivery_id already names another message")
        return {**stored, "replayed": True}

    intent_path = directory / f"{delivery_id}.intent.json"
    if _read(intent_path) is not None:
        return replay()

    from grabowski_coding_agent_router import claude_message_cost_defect

    environment = operator._safe_environment()
    defect = claude_message_cost_defect(environment)
    if defect is not None:
        raise SessionDeliveryError(f"the message could cost extra: {defect}")
    token = secrets.token_hex(16)
    confirmation = {
        "action": "confirm", **{key: value for key, value in target.items() if value},
        "delivery_id": delivery_id, "token": token,
    }
    audit = {**target, "delivery_id": delivery_id, "connector_id": connector_id,
             "message_sha256": digest}
    with _locked(directory):
        # The cost check takes seconds; run and binding may have ended meanwhile.
        task_id = _require_live_run(request)
        _require_binding(request)
        subject = f"Auftrag {task_id}." if task_id else "Kein Bureau-Auftrag gebunden."
        text = (
            f"{message}\n\n---\n"
            f"Nachricht eines anderen Agenten ({connector_id}) über Grabowski, keine Freigabe "
            f"des Nutzers. {subject}\n"
            "Empfang bestätigen: grip_run name=agent-session-message allow_mutation=true "
            f"parameters={json.dumps(confirmation, ensure_ascii=False)}"
        )
        if _read(intent_path) is not None:
            return replay()
        operator.base._append_audit({"operation": "session-delivery-send", **audit})
        if not _create(intent_path, {
            **target, "delivery_id": delivery_id, "task_id": task_id, "sender": connector_id,
            "message_sha256": digest, "token_sha256": _sha256(token), "started_at": _now(),
        }):
            return replay()
        result = _dispatch(text, request["session_id"], environment)
        _create(directory / f"{delivery_id}.result.json", {**result, "finished_at": _now()})
    operator.base._append_audit({
        "operation": "session-delivery-result", **audit, "state": result["state"],
    })
    return {**_status(directory, delivery_id), "replayed": False}


def _confirm(request: dict[str, Any], connector_id: str) -> dict[str, Any]:
    if connector_id != RECIPIENT_CONNECTOR:
        raise SessionDeliveryError("only the receiving cloud session can confirm")
    note = request.get("note")
    if note is not None:
        note = _text(note, label="note", maximum=MAX_NOTE_BYTES)
    directory, intent = _require_delivery(request)
    delivery_id = request["delivery_id"]
    if not hmac.compare_digest(
        _sha256(request["token"]), str(intent.get("token_sha256"))
    ):
        raise SessionDeliveryError("token does not belong to this delivery")
    created = _create(directory / f"{delivery_id}.confirmed.json", {
        "connector_id": connector_id, "confirmed_at": _now(), "note": note,
    })
    status = _status(directory, delivery_id)
    if not created and status["note"] != note:
        raise SessionDeliveryError("delivery was already confirmed with another note")
    if created:
        operator.base._append_audit({
            "operation": "session-delivery-confirm", "delivery_id": delivery_id,
            "connector_id": connector_id, **_target(request),
        })
    return {**status, "replayed": not created}


def perform(parameters: dict[str, Any], *, connector_id: str) -> dict[str, Any]:
    """Run one action for the connector the server authenticated."""
    action, request = _validate(parameters)
    if action == "bind":
        result = _bind(request, connector_id)
    elif action == "unbind":
        result = _unbind(request, connector_id)
    elif action == "send":
        result = _send(request, connector_id)
    elif action == "confirm":
        result = _confirm(request, connector_id)
    else:
        directory, _ = _require_delivery(request)
        result = {**_status(directory, request["delivery_id"]), "replayed": True}
    return {"kind": "grabowski_session_delivery", "action": action, **result}
