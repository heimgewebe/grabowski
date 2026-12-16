#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import re
import os
from pathlib import Path
import stat
from typing import Any, Iterable


SCHEMA_VERSION = 2
SUPPORTED_SCHEMA_VERSIONS = frozenset({1, 2})
ENFORCEMENT_MARKER_NAME = "require-tool-policy"
ENFORCEMENT_MARKER_PAYLOAD = b"required-v1"
POLICY_SUFFIX = ".tools.json"
MAX_POLICY_BYTES = 64 * 1024
MAX_TOOL_NAME_BYTES = 256
MAX_ALLOWED_TOOLS = 512
MAX_GATEWAY_TOOLS = 8
GATEWAY_ONLY_TOOL_NAMES = frozenset({"maulwurfx_propose_finding"})


class ConnectorPolicyError(RuntimeError):
    pass


def _validate_private_root(root: Path) -> Path:
    try:
        linked = os.lstat(root)
    except FileNotFoundError as exc:
        raise ConnectorPolicyError("connector identity root is unavailable") from exc
    if (
        stat.S_ISLNK(linked.st_mode)
        or not stat.S_ISDIR(linked.st_mode)
        or linked.st_uid != os.geteuid()
        or stat.S_IMODE(linked.st_mode) & 0o077
    ):
        raise ConnectorPolicyError(
            "connector identity root must be private and owner-controlled"
        )
    resolved = root.resolve(strict=True)
    if resolved != root:
        raise ConnectorPolicyError("connector identity root must be an exact real path")
    return resolved


def _read_private_file(path: Path, *, maximum_bytes: int) -> bytes:
    _validate_private_root(path.parent)
    try:
        linked = os.lstat(path)
    except FileNotFoundError:
        raise
    if (
        stat.S_ISLNK(linked.st_mode)
        or not stat.S_ISREG(linked.st_mode)
        or linked.st_uid != os.geteuid()
        or stat.S_IMODE(linked.st_mode) & 0o077
        or linked.st_nlink != 1
        or linked.st_size > maximum_bytes
    ):
        raise ConnectorPolicyError(
            f"connector policy file is unsafe: {path.name}"
        )
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        if (
            opened.st_dev != linked.st_dev
            or opened.st_ino != linked.st_ino
            or opened.st_mode != linked.st_mode
            or opened.st_uid != linked.st_uid
            or opened.st_gid != linked.st_gid
            or opened.st_nlink != linked.st_nlink
        ):
            raise ConnectorPolicyError(
                f"connector policy changed while opening: {path.name}"
            )
        payload = os.read(descriptor, maximum_bytes + 1)
        if len(payload) > maximum_bytes or os.read(descriptor, 1):
            raise ConnectorPolicyError(
                f"connector policy exceeds size bound: {path.name}"
            )
        return payload
    finally:
        os.close(descriptor)


def enforcement_required(root: Path) -> bool:
    try:
        payload = _read_private_file(
            root / ENFORCEMENT_MARKER_NAME,
            maximum_bytes=64,
        )
    except FileNotFoundError:
        return False
    if payload != ENFORCEMENT_MARKER_PAYLOAD:
        raise ConnectorPolicyError("connector tool-policy enforcement marker is invalid")
    return True


def _validate_tool_name(value: Any) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value.strip() != value
        or len(value.encode("utf-8")) > MAX_TOOL_NAME_BYTES
        or any(character in value for character in ("\x00", "\r", "\n"))
    ):
        raise ConnectorPolicyError("connector policy contains an invalid tool name")
    return value


def _normalize_registered_tools(registered_tools: Iterable[str] | None) -> set[str] | None:
    if registered_tools is None:
        return None
    return {_validate_tool_name(item) for item in registered_tools}


def _normalize_tool_list(
    value: Any,
    *,
    label: str,
    maximum_items: int,
) -> list[str]:
    if not isinstance(value, list) or len(value) > maximum_items:
        raise ConnectorPolicyError(f"connector {label} is invalid")
    normalized = [_validate_tool_name(item) for item in value]
    if len(normalized) != len(set(normalized)):
        raise ConnectorPolicyError(f"connector {label} contains duplicates")
    return normalized


def load_policy(
    root: Path,
    connector_id: str,
    *,
    registered_tools: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Load one principal policy when the global fail-closed marker is active.

    Schema v1 is the original transport-only policy. Schema v2 may additionally
    name a very small set of gateway-local tools. Gateway-local tools never enter
    the internal MCP registry and therefore are deliberately excluded from the
    registered-tool comparison. Their names are server-owned and fixed here.

    Before migration is activated, callers retain legacy behavior. Once the
    marker exists, every enrolled connector must have an explicit policy file;
    absence or malformed content fails closed.
    """

    if not isinstance(connector_id, str) or not connector_id:
        raise ConnectorPolicyError("connector id is invalid")
    if not enforcement_required(root):
        return {
            "schema_version": SCHEMA_VERSION,
            "connector_id": connector_id,
            "mode": "legacy-unrestricted",
            "allowed_tools": None,
            "gateway_tools": [],
            "read_only_only": False,
            "enforced": False,
        }

    path = root / f"{connector_id}{POLICY_SUFFIX}"
    try:
        payload = _read_private_file(path, maximum_bytes=MAX_POLICY_BYTES)
    except FileNotFoundError as exc:
        raise ConnectorPolicyError(
            f"connector tool policy is required but missing: {connector_id}"
        ) from exc
    try:
        value = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConnectorPolicyError("connector tool policy is invalid JSON") from exc
    if not isinstance(value, dict):
        raise ConnectorPolicyError("connector tool policy shape is invalid")
    schema_version = value.get("schema_version")
    if (
        not isinstance(schema_version, int)
        or isinstance(schema_version, bool)
        or schema_version not in SUPPORTED_SCHEMA_VERSIONS
    ):
        raise ConnectorPolicyError("connector tool policy schema is unsupported")
    required_keys = {
        "schema_version",
        "connector_id",
        "mode",
        "allowed_tools",
        "read_only_only",
    }
    if schema_version == 2:
        required_keys.add("gateway_tools")
    if set(value) != required_keys:
        raise ConnectorPolicyError("connector tool policy shape is invalid")
    if value.get("connector_id") != connector_id:
        raise ConnectorPolicyError("connector tool policy identity mismatch")
    mode = value.get("mode")
    read_only_only = value.get("read_only_only")
    if not isinstance(read_only_only, bool):
        raise ConnectorPolicyError("connector read-only policy flag is invalid")
    if mode not in {"unrestricted", "allowlist"}:
        raise ConnectorPolicyError("connector tool policy mode is invalid")
    allowed = _normalize_tool_list(
        value.get("allowed_tools"),
        label="tool allowlist",
        maximum_items=MAX_ALLOWED_TOOLS,
    )
    gateway_tools = (
        _normalize_tool_list(
            value.get("gateway_tools"),
            label="gateway-tool allowlist",
            maximum_items=MAX_GATEWAY_TOOLS,
        )
        if schema_version == 2
        else []
    )
    unknown_gateway_tools = sorted(set(gateway_tools) - GATEWAY_ONLY_TOOL_NAMES)
    if unknown_gateway_tools:
        raise ConnectorPolicyError(
            "connector policy references unsupported gateway tools: "
            + ", ".join(unknown_gateway_tools)
        )
    if gateway_tools and mode != "allowlist":
        raise ConnectorPolicyError(
            "gateway-local connector tools require allowlist mode"
        )
    if mode == "unrestricted" and allowed:
        raise ConnectorPolicyError(
            "unrestricted connector policy must not carry an allowlist"
        )
    if mode == "allowlist" and not allowed:
        raise ConnectorPolicyError("connector tool allowlist must not be empty")
    if set(allowed) & set(gateway_tools):
        raise ConnectorPolicyError(
            "gateway-local tools must not appear in the internal tool allowlist"
        )
    registered = _normalize_registered_tools(registered_tools)
    if registered is not None:
        unknown = sorted(set(allowed) - registered)
        if unknown:
            raise ConnectorPolicyError(
                "connector tool policy references unknown tools: " + ", ".join(unknown)
            )
    return {
        "schema_version": schema_version,
        "connector_id": connector_id,
        "mode": mode,
        "allowed_tools": allowed,
        "gateway_tools": gateway_tools,
        "read_only_only": read_only_only,
        "enforced": True,
    }


def tool_allowed(policy: dict[str, Any], tool_name: str) -> bool:
    name = _validate_tool_name(tool_name)
    mode = policy.get("mode")
    if mode in {"legacy-unrestricted", "unrestricted"}:
        return True
    if mode != "allowlist":
        raise ConnectorPolicyError("connector tool policy mode is invalid")
    allowed = policy.get("allowed_tools")
    if not isinstance(allowed, list):
        raise ConnectorPolicyError("connector tool allowlist is invalid")
    return name in allowed


def _nabu_registration(p: dict[str, Any]) -> bool:
    obj = p.get("objective")
    criteria = p.get("acceptance")
    if (set(p) != {"obligation_id", "objective", "acceptance"}
            or not isinstance(obj, str) or not 12 <= len(obj) <= 600
            or not isinstance(criteria, list) or len(criteria) != 1
            or not isinstance(criteria[0], dict)):
        return False
    desc = criteria[0].get("description")
    if (not isinstance(desc, str) or not 12 <= len(desc) <= 500
            or criteria != [{"id": "result", "description": desc}]
            or obj.strip() != obj or desc.strip() != desc):
        return False
    digest = hashlib.sha256((obj + "\n" + desc).encode()).hexdigest()
    return p["obligation_id"] == "goo-nabu-" + digest[:20]


# The client can finish only its bounded status query. Check the immutable
# original request here; never let a caller self-classify arbitrary work.
_STATUS_OBJECTIVE_WORDS = frozenset("""
pruefe ueberpruefe kontrolliere checke ermittle bitte jetzt einmal nur den des die der
seinen seinem aktuellen lokalen status gesundheitsstatus zustand erreichbarkeit von
grabowski operators operator und wie viele anzahl registrierten registriert
mcp werkzeuge tools bereitstehen sind berichte ob er ohne systemaenderungen vorzunehmen
""".split())
_STATUS_ACCEPTANCE_WORDS = frozenset("""
fertig wenn status und toolanzahl werkzeuganzahl healthy wert belegt sind
stehen fest erfolg erfolgreich die der registrierten mcp werkzeuge
tools anzahl ist belegbar beweise nachgewiesen berichtet
""".split())


def _status_words(value: str) -> set[str] | None:
    if not isinstance(value, str) or not value or len(value) > 260:
        return None
    value = value.casefold().translate(str.maketrans({
        "ä": "ae", "ö": "oe", "ü": "ue", "ß": "ss",
    }))
    if re.fullmatch(r"[a-z0-9 ,.!?\-]+", value) is None:
        return None
    return set(re.findall(r"[a-z0-9]+", value))


def _bounded_operator_status_request(objective: str, acceptance: str) -> bool:
    """Never guess authority to run non-status work from spoken text."""
    o, a = _status_words(objective), _status_words(acceptance)
    return bool(
        o and a and len(acceptance) <= 180
        and o <= _STATUS_OBJECTIVE_WORDS and a <= _STATUS_ACCEPTANCE_WORDS
        and o & {"pruefe", "ueberpruefe", "kontrolliere", "checke", "ermittle"}
        and o & {"status", "gesundheitsstatus", "zustand", "erreichbarkeit"}
        and o & {"werkzeuge", "tools"}
        and a & {"healthy", "status"}
        and a & {"werkzeuganzahl", "toolanzahl", "werkzeuge", "tools"}
        # A measured Healthy value may be false. Never auto-complete a
        # predicate that requires the operator to BE healthy.
        and ("healthy" not in a or ("wert" in a and "ist" not in a))
        and ("belegt" in a or {"stehen", "fest"} <= a)
    )



def _nabu_status_close(p: dict[str, Any], status_reader: Any) -> bool:
    from grabowski_operator_obligation import (
        _read_private_json, _record_path, _validate_open_record,
    )
    oid = p.get("obligation_id")
    if not isinstance(oid, str) or not re.fullmatch(r"goo-nabu-[a-f0-9]{20}", oid):
        return False
    record, _ = _read_private_json(_record_path(oid, "open.json"))
    _validate_open_record(record, expected_id=oid)
    original = {key: record[key] for key in ("obligation_id", "objective", "acceptance")}
    if not _nabu_registration(original) or not _bounded_operator_status_request(
        original["objective"], original["acceptance"][0]["description"]
    ):
        return False
    status = status_reader()
    observed = {"healthy": status["healthy"],
                "registered_tools": status["tool_contract"]["registered_tool_count"]}
    digest = hashlib.sha256(json.dumps(observed, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return (p == {
        "obligation_id": oid, "outcome": "completed",
        "closure_classification": {"convergence_required": False, "reason": "process_only"},
        "evidence": [{"acceptance_id": "result", "status": "passed", "source": "runtime",
                      "reference": "grabowski_status:minimal", "sha256": digest}],
    } and p["closure_classification"]["convergence_required"] is False)


def _nabu_browser(a: dict[str, Any]) -> bool:
    argv = a.get("argv")
    prefix = ["/run/current-system/sw/bin/kstart", "--desktopfile", "nabu-chatgpt",
              "--", "/home/alex/.nix-profile/bin/google-chrome", "--profile-directory=Default"]
    if (not isinstance(argv, list) or argv[:-1] != prefix
            or a != {"argv": argv, "host": "heim-pc", "runtime_seconds": 60,
                     "resource_keys": [], "resume_policy": "never"}):
        return False
    url = argv[-1]
    return isinstance(url, str) and (
        url in ("https://chatgpt.com/", "https://chatgpt.com/?mode=voice")
        or re.fullmatch(
            r"https://chatgpt\.com/\?prompt=(?:[A-Za-z0-9._~-]|%[A-F0-9]{2})+"
            r"(?:&nabu_ts=[0-9]{10}&nabu_nonce=[0-9a-f]{24}&nabu_sig=[0-9a-f]{64})?", url
        ) is not None and len(url) <= 4800 + len("https://chatgpt.com/?prompt=")
    )


def nabu_allowed(name: str, arguments: Any, status_reader: Any, *, nested: bool = False) -> bool:
    """Check both the carrier and its exact domain target. Never recurse twice."""
    if not isinstance(arguments, dict):
        return False
    a = {k: v for k, v in arguments.items() if k not in ("reason", "user_intent")}
    if name == "grabowski_status":
        return a == {"view": "minimal"}
    if name == "grabowski_task_list":
        return a == {"view": "minimal", "limit": 5}
    if name == "grabowski_task_status":
        return set(a) == {"task_id"} and isinstance(a["task_id"], str) and bool(
            re.fullmatch(r"[a-zA-Z0-9-]{8,64}", a["task_id"]))
    if name == "grabowski_task_start":
        return _nabu_browser(a)
    if name != "grip_run" or set(a) != {"name", "parameters", "allow_mutation"}:
        return False
    grip, p, write = a["name"], a["parameters"], a["allow_mutation"]
    if not isinstance(p, dict) or type(write) is not bool:
        return False
    if grip == "operator-obligation-status":
        oid = p.get("obligation_id")
        return (not write and set(p) == {"obligation_id"} and isinstance(oid, str)
                and bool(re.fullmatch(r"goo-[a-z0-9][a-z0-9-]{7,79}", oid)))
    if grip == "operator-obligation-open":
        return write and _nabu_registration(p)
    if grip == "operator-obligation-close":
        return write and _nabu_status_close(p, status_reader)
    if nested or grip != "transport-roundtrip":
        return False
    keys = {"action", "target_tool_name", "target_arguments"}
    if p.get("action") == "execute":
        keys.add("challenge_receipt_sha256")
        receipt = p.get("challenge_receipt_sha256")
        if not isinstance(receipt, str) or not re.fullmatch(r"[a-f0-9]{64}", receipt):
            return False
    elif p.get("action") != "begin":
        return False
    target, args = p.get("target_tool_name"), p.get("target_arguments")
    if set(p) != keys or not nabu_allowed(target, args, status_reader, nested=True):
        return False
    return write is (target == "grabowski_task_start" or (
        target == "grip_run" and args.get("allow_mutation") is True
    ))
