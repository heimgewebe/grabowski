#!/usr/bin/env python3
"""Deliver one message to an existing Claude Code cloud session.

Sending text to an existing session writes nothing in a local checkout, so it
takes no task, lease or worktree. An operator connector first names the exact
session and the owner instruction behind it, for one open Bureau run or for a
session that has none. The cloud connector is shared by all cloud sessions, so
its own claim never selects a target. Delivery records are create-only: a
repeated or interrupted send never posts a second message, and only the
recipient learns the token that confirms receipt.

An operator can additionally bind a project role for FYI continuity. Resolve
reads current bindings and returns the revision to check again before sending.
"""
from __future__ import annotations

from contextlib import contextmanager, nullcontext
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
SHA256_RE = re.compile(r"[0-9a-f]{64}")
PROJECT_REPO_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,38}/[a-z0-9_.-]{1,100}")
PROJECT_ROLE_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
UTC_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
MAX_MESSAGE_BYTES = 16 * 1024
MAX_NOTE_BYTES = 4 * 1024
MAX_AUTHORIZATION_BYTES = 1024
MAX_RECORD_BYTES = 64 * 1024
# The connector gives up after 60 seconds; the Bureau and login reads need some of that.
SEND_TIMEOUT_SECONDS = 30
RUN_FIELDS = ("run_id", "worker_id")
TARGET_FIELDS = ("session_id", *RUN_FIELDS)
PROJECT_FIELDS = ("repo", "role", "provider")
ACTION_FIELDS = {
    "bind": frozenset({*TARGET_FIELDS, "authorization", "project"}),
    "unbind": frozenset(TARGET_FIELDS),
    "resolve": frozenset(PROJECT_FIELDS),
    "send": frozenset({*TARGET_FIELDS, "delivery_id", "message", "binding_sha256"}),
    "confirm": frozenset({*TARGET_FIELDS, "delivery_id", "token", "note"}),
    "status": frozenset({*TARGET_FIELDS, "delivery_id"}),
}
OPTIONAL_FIELDS = frozenset({*RUN_FIELDS, "note", "project", "binding_sha256"})


class SessionDeliveryError(RuntimeError):
    """The request was refused before any message left this host."""


def _now() -> str:
    return datetime.now(timezone.utc).strftime(UTC_FORMAT)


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


@contextmanager
def _project_lock(*, exclusive: bool) -> Iterator[None]:
    """Keep the set of project bindings stable without creating a lock file."""
    _private_directory(STATE_ROOT, create=False)
    try:
        descriptor = os.open(
            STATE_ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
        )
    except OSError as exc:
        raise SessionDeliveryError("project session bindings are not readable") from exc
    try:
        mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        try:
            fcntl.flock(descriptor, mode | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise SessionDeliveryError("another project binding request is running") from exc
        yield
    finally:
        os.close(descriptor)


def _read(path: Path) -> dict[str, Any] | None:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise SessionDeliveryError("session delivery record is not readable") from exc
    try:
        found = os.fstat(descriptor)
        if (
            not stat.S_ISREG(found.st_mode)
            or found.st_uid != os.getuid()
            or stat.S_IMODE(found.st_mode) & 0o077
            or found.st_size > MAX_RECORD_BYTES
        ):
            raise SessionDeliveryError("session delivery record is not private or too large")
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            raw = handle.read(MAX_RECORD_BYTES + 1)
    finally:
        os.close(descriptor)
    if len(raw) > MAX_RECORD_BYTES:
        raise SessionDeliveryError("session delivery record is not private or too large")
    try:
        value = json.loads(raw)
    except ValueError as exc:
        raise SessionDeliveryError("session delivery record is invalid") from exc
    if not isinstance(value, dict) or value.get("schema_version") != SCHEMA_VERSION:
        raise SessionDeliveryError("session delivery record is invalid")
    return value


def _project_time(value: Any, label: str) -> str:
    if isinstance(value, str) and len(value) == 20:
        try:
            timestamp = datetime.strptime(value, UTC_FORMAT)
        except ValueError:
            pass
        else:
            if timestamp.strftime(UTC_FORMAT) == value:
                return value
    raise SessionDeliveryError(f"{label} must be a UTC timestamp (YYYY-MM-DDTHH:MM:SSZ)")


def _project_selector(value: dict[str, Any]) -> dict[str, str]:
    for field, pattern in (("repo", PROJECT_REPO_RE), ("role", PROJECT_ROLE_RE)):
        text = value.get(field)
        if not isinstance(text, str) or pattern.fullmatch(text) is None:
            raise SessionDeliveryError(f"project {field} is invalid")
    if value["repo"].split("/")[1] in {".", ".."}:
        raise SessionDeliveryError("project repo is invalid")
    if value.get("provider") != RECIPIENT_CONNECTOR:
        raise SessionDeliveryError(f"project provider must be {RECIPIENT_CONNECTOR}")
    return {field: value[field] for field in PROJECT_FIELDS}


def _project_data(value: Any) -> dict[str, str]:
    if not isinstance(value, dict) or set(value) != {*PROJECT_FIELDS, "valid_until"}:
        raise SessionDeliveryError("project must contain repo, role, provider and valid_until")
    return {
        **_project_selector(value),
        "valid_until": _project_time(value["valid_until"], "project valid_until"),
    }


def _binding_sha256(binding: dict[str, Any]) -> str:
    return _sha256(json.dumps(binding, sort_keys=True, separators=(",", ":")))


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
        ("delivery_id", DELIVERY_ID_RE), ("token", TOKEN_RE), ("binding_sha256", SHA256_RE),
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


def _require_binding(request: dict[str, Any]) -> tuple[Path, dict[str, Any]]:
    directory = _target_directory(request)
    binding = _read(directory / "binding.json")
    if binding is None:
        raise SessionDeliveryError("this target is not bound")
    if _target(binding) != _target(request):
        raise SessionDeliveryError("run, worker and session do not match the binding")
    return directory, binding


def _require_operator(connector_id: str) -> None:
    if connector_id not in OPERATOR_CONNECTORS:
        raise SessionDeliveryError("only an operator connector can choose a target session")


def _bind(request: dict[str, Any], connector_id: str) -> dict[str, Any]:
    _require_operator(connector_id)
    authorization = _text(
        request["authorization"], label="authorization", maximum=MAX_AUTHORIZATION_BYTES
    )
    target = _target(request)
    project = _project_data(request["project"]) if "project" in request else None
    if project is not None and target["run_id"] is not None:
        raise SessionDeliveryError("project FYI bindings require a session without a Bureau run")
    bound_at = _now()
    if project is not None and project["valid_until"] <= bound_at:
        raise SessionDeliveryError("project binding has expired")
    task_id = _require_live_run(request)
    directory = _target_directory(target, create=True)
    project_lock = _project_lock(exclusive=True) if project is not None else nullcontext()
    with _locked(directory), project_lock:
        project_fields: dict[str, Any] = {}
        if project is not None:
            project_fields = {"project": project, "binding_revision": secrets.token_hex(16)}
        created = _create(directory / "binding.json", {
            **target, "task_id": task_id, "authorization": authorization,
            "connector_id": connector_id, "bound_at": bound_at, **project_fields,
        })
        if not created:
            _, existing = _require_binding(target)
            if project is not None and (
                existing.get("project") != project or existing.get("authorization") != authorization
            ):
                raise SessionDeliveryError(
                    "withdraw the existing binding before changing project authorization"
                )
    if created:
        operator.base._append_audit({
            "operation": "session-delivery-bind", "connector_id": connector_id,
            "task_id": task_id, "authorization": authorization, **target, **project_fields,
        })
    return {**target, "state": "bound", "replayed": not created}


def _unbind(request: dict[str, Any], connector_id: str) -> dict[str, Any]:
    """Withdraw a target so that a wrong or outdated choice can be corrected."""
    _require_operator(connector_id)
    target = _target(request)
    directory = _target_directory(target)
    with _locked(directory):
        _, binding = _require_binding(target)
        project_lock = _project_lock(exclusive=True) if "project" in binding else nullcontext()
        with project_lock:
            (directory / "binding.json").rename(
                directory / f"binding.withdrawn-{secrets.token_hex(8)}.json"
            )
    operator.base._append_audit({
        "operation": "session-delivery-unbind", "connector_id": connector_id, **target,
    })
    return {**target, "state": "unbound", "replayed": False}


def _provider_refused_session(error: str, session_id: str) -> bool:
    return (
        re.search(rf"Session not found: {re.escape(session_id)}(?![A-Za-z0-9_])", error)
        is not None
        or f"cloud session {session_id} is archived" in error
    )


def _known_unavailable(directory: Path, target: dict[str, Any]) -> bool:
    for path in directory.iterdir():
        if not path.name.endswith(".result.json"):
            continue
        delivery_id = path.name.removesuffix(".result.json")
        if DELIVERY_ID_RE.fullmatch(delivery_id) is None:
            continue
        result = _read(path)
        if result is None or result.get("state") != "not_sent":
            continue
        error = result.get("error")
        if isinstance(error, str) and _provider_refused_session(error, target["session_id"]):
            intent = _read(directory / f"{delivery_id}.intent.json")
            if intent is None or _target(intent) != target or intent.get("delivery_id") != delivery_id:
                raise SessionDeliveryError("project session availability evidence is invalid")
            return True
    return False


def _resolve_project(selector: dict[str, str]) -> dict[str, Any]:
    """Select one current explicit binding while the project store is locked."""
    now = _now()
    resolved = None
    unavailable: set[str] = set()
    for directory in sorted(STATE_ROOT.iterdir()):
        if SESSION_ID_RE.fullmatch(directory.name) is None:
            continue
        _private_directory(directory, create=False)
        binding = _read(directory / "binding.json")
        if binding is None or "project" not in binding:
            continue
        project = _project_data(binding["project"])
        if any(project[field] != selector[field] for field in PROJECT_FIELDS):
            continue
        target = _target({"session_id": directory.name})
        revision = binding.get("binding_revision")
        authorizer = binding.get("connector_id")
        if (
            _target(binding) != target
            or binding.get("task_id") is not None
            or not isinstance(authorizer, str)
            or authorizer not in OPERATOR_CONNECTORS
            or not isinstance(revision, str)
            or TOKEN_RE.fullmatch(revision) is None
        ):
            raise SessionDeliveryError("project session binding does not match an operator-authorized target")
        _text(binding.get("authorization"), label="authorization", maximum=MAX_AUTHORIZATION_BYTES)
        bound_at = _project_time(binding.get("bound_at"), "project bound_at")
        if bound_at > now:
            raise SessionDeliveryError("project session binding is dated in the future")
        if project["valid_until"] <= bound_at:
            raise SessionDeliveryError("project session binding has an invalid validity interval")
        if project["valid_until"] <= now:
            unavailable.add("expired")
            continue
        if _known_unavailable(directory, target):
            unavailable.add("missing or archived at provider")
            continue
        if resolved is not None:
            raise SessionDeliveryError(
                "multiple current authorized project sessions match repo, role and provider"
            )
        resolved = {
            **project,
            "session_id": directory.name,
            "binding_sha256": _binding_sha256(binding),
            "state": "resolved",
            "purpose": "fyi",
        }
    if resolved is None:
        detail = f" ({', '.join(sorted(unavailable))})" if unavailable else ""
        raise SessionDeliveryError(f"no current authorized project session matches repo, role and provider{detail}")
    return resolved


def _project_send_selector(request: dict[str, Any], binding: dict[str, Any]) -> dict[str, str] | None:
    pin = request.get("binding_sha256")
    if "project" not in binding:
        if pin is not None:
            raise SessionDeliveryError("binding_sha256 requires a project FYI binding")
        return None
    if pin != _binding_sha256(binding):
        raise SessionDeliveryError("project binding revision is missing or changed; resolve again")
    project = _project_data(binding["project"])
    return {field: project[field] for field in PROJECT_FIELDS}


def _require_resolved_target(request: dict[str, Any], selector: dict[str, str]) -> None:
    resolved = _resolve_project(selector)
    if (
        resolved["session_id"] != request["session_id"]
        or resolved["binding_sha256"] != request["binding_sha256"]
    ):
        raise SessionDeliveryError("project session or binding revision changed; resolve again")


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
        **({"binding_sha256": intent["binding_sha256"]} if "binding_sha256" in intent else {}),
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
    refused = answer.get("ok") is False and _provider_refused_session(error, session_id)
    return {
        "state": "not_sent" if refused else "outcome_unknown",
        "error": redact_sensitive_text(error)[0].strip()[:400],
    }


def _send(request: dict[str, Any], connector_id: str) -> dict[str, Any]:
    if connector_id not in SENDER_CONNECTORS:
        raise SessionDeliveryError("this connector cannot send session messages")
    message = _text(request["message"], label="message", maximum=MAX_MESSAGE_BYTES)
    directory, binding = _require_binding(request)
    selector = _project_send_selector(request, binding)
    pin = request.get("binding_sha256")
    target = _target(request)
    delivery_id = request["delivery_id"]
    digest = _sha256(message)

    def replay() -> dict[str, Any]:
        stored = _status(directory, delivery_id)
        if (
            stored["message_sha256"] != digest
            or stored["sender"] != connector_id
            or _target(stored) != target
            or stored.get("binding_sha256") != pin
        ):
            raise SessionDeliveryError("delivery_id already names another message")
        return {**stored, "replayed": True}

    intent_path = directory / f"{delivery_id}.intent.json"
    if _read(intent_path) is not None:
        return replay()
    if selector is not None:
        with _project_lock(exclusive=False):
            _require_resolved_target(request, selector)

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
    revision = {"binding_sha256": pin} if pin is not None else {}
    audit = {**target, "delivery_id": delivery_id, "connector_id": connector_id,
             "message_sha256": digest, **revision}
    project_lock = _project_lock(exclusive=False) if selector is not None else nullcontext()
    with _locked(directory), project_lock:
        # The cost check takes seconds; run and binding may have ended meanwhile.
        task_id = _require_live_run(request)
        _, current_binding = _require_binding(request)
        current_selector = _project_send_selector(request, current_binding)
        if current_selector is not None:
            _require_resolved_target(request, current_selector)
        subject = f"Auftrag {task_id}." if task_id else "Kein Bureau-Auftrag gebunden."
        if current_selector is not None:
            subject = "Projekt-FYI. Arbeitsaufträge laufen über eine eigene autorisierte Bureau-Bindung."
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
            "message_sha256": digest, "token_sha256": _sha256(token), "started_at": _now(), **revision,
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
    elif action == "resolve":
        _require_operator(connector_id)
        selector = _project_selector(request)
        with _project_lock(exclusive=False):
            result = _resolve_project(selector)
    elif action == "send":
        result = _send(request, connector_id)
    elif action == "confirm":
        result = _confirm(request, connector_id)
    else:
        directory, _ = _require_delivery(request)
        result = {**_status(directory, request["delivery_id"]), "replayed": True}
    return {"kind": "grabowski_session_delivery", "action": action, **result}
