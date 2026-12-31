"""Read-only, evidence-bound full-ledger Chronik search through the installed Grabowski MCP.

This adapter invokes the canonical Chronik release. It neither copies historical
events nor builds a second index; CLI integrity and snapshot-bound cursors remain
authoritative. Callers must not treat historical evidence as live system truth.
"""
from __future__ import annotations

import contextvars
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
import time
from typing import Any, Callable

FILTER_NAMES = (
    "event_id", "repo", "host", "component", "subject_component", "kind",
    "operation", "task_class", "outcome", "pr_number", "bureau_task_id",
    "run_id", "task_id", "since", "until", "keyword",
)
MAX_LIMIT = 20
MAX_OUTPUT_BYTES = 1024 * 1024
SHA = re.compile(r"[0-9a-f]{64}\Z")
Executor = Callable[[list[str], Path], dict[str, Any]]
# Only these Chronik CLIs may run in the read-only search sandbox.
READ_ONLY_CLIS = ("chronik_search.py", "knowledge_ledger.py")
KNOWLEDGE_LIMIT = 20
# A knowledge ledger normally grows by dozens of records a day. A newest record
# older than this most likely means a stalled import or an outdated copy.
KNOWLEDGE_STALE_AFTER_HOURS = 24
USAGE_LINE_PREFIX = "grabowski-chronik-search-usage "
# Internal callers (the agent bootstrap) mark their searches so usage lines
# separate automatic lookups from searches an agent requested explicitly.
USAGE_CALLER: contextvars.ContextVar[str] = contextvars.ContextVar(
    "grabowski_chronik_usage_caller", default="mcp_tool")
KNOWLEDGE_SELECTORS = (
    "repo", "host", "keyword", "knowledge_type", "component",
    "epistemic_status", "since", "until", "current_only", "event_id",
    "pr_number", "task_id", "service", "cursor",
)


def _sha(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _failure(code: str) -> dict[str, Any]:
    return {
        "kind": "grabowski_chronik_full_search", "schema_version": 1,
        "available": False, "historical_only": True,
        "failure_code": code, "events": [],
        "does_not_establish": ["current runtime state", "successful deployment", "unrecorded events"],
    }


def _selectors(values: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(values, dict) or set(values) != set(FILTER_NAMES):
        raise ValueError("Chronik selectors must bind every supported field")
    normalized: dict[str, Any] = {}
    for name in FILTER_NAMES:
        value = values[name]
        if name == "pr_number":
            if value is not None and (type(value) is not int or not 1 <= value <= 2_147_483_647):
                raise ValueError("pr_number must be a positive integer")
        elif value is not None:
            if not isinstance(value, str) or not value.strip() or len(value) > 500 or "\x00" in value:
                raise ValueError("invalid selector " + name)
            if name in {"since", "until"}:
                try:
                    timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
                except ValueError as exc:
                    raise ValueError(
                        f"{name} must be an ISO 8601 timestamp with timezone, "
                        "e.g. 2026-11-05T00:00:00+01:00"
                    ) from exc
                if timestamp.tzinfo is None or timestamp.utcoffset() is None:
                    raise ValueError(
                        f"{name} must be an ISO 8601 timestamp with timezone, "
                        "e.g. 2026-11-05T00:00:00+01:00"
                    )
        normalized[name] = value
    if all(value is None or value == "" for value in normalized.values()):
        raise ValueError("at least one historical selector required")
    return normalized


def _validate(payload: Any, filters: dict[str, Any], limit: int) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("Chronik search response is not an object")
    if (
        payload.get("schema_version") != "chronik-agent-search.v1"
        or payload.get("query") != filters
        or payload.get("query_sha256") != _sha(filters)
        or payload.get("historical_only") is not True
        or payload.get("result_scope") != "complete_committed_agent_ledger_snapshot"
        or payload.get("search_exhaustive") is not True
        or not isinstance(payload.get("does_not_establish"), list)
        or type(payload.get("has_more")) is not bool
    ):
        raise ValueError("Chronik search contract mismatch")
    events = payload.get("events")
    count = payload.get("matching_count")
    remaining = payload.get("remaining_from_cursor")
    if (not isinstance(events, list) or len(events) > limit
        or type(payload.get("returned")) is not int or payload["returned"] != len(events)
        or type(count) is not int or count < len(events)
        or type(remaining) is not int or remaining < len(events)
        or (payload["has_more"] and (not events or remaining <= len(events)))
        or (not payload["has_more"] and payload.get("next_cursor") is not None)
        or (payload["has_more"] and (
            not isinstance(payload.get("next_cursor"), str)
            or not 1 <= len(payload["next_cursor"]) <= 4096
        ))):
        raise ValueError("Chronik pagination receipt mismatch")
    snap = payload.get("ledger_snapshot")
    if (not isinstance(snap, dict) or snap.get("domain") != "agent.ledger"
        or snap.get("integrity_valid") is not True
        or snap.get("invalid_record_count") != 0
        or type(snap.get("valid_record_count")) is not int
        or type(snap.get("total_record_count")) is not int
        or snap["valid_record_count"] != snap["total_record_count"]
        or not isinstance(snap.get("sha256"), str)
        or not SHA.fullmatch(snap["sha256"])):
        raise ValueError("Chronik ledger is invalid or unbound")
    seen: set[str] = set()
    for item in events:
        if not isinstance(item, dict) or not isinstance(item.get("event"), dict):
            raise ValueError("Chronik event receipt shape mismatch")
        event = item["event"]
        eid = event.get("event_id")
        if (not isinstance(eid, str) or eid in seen
            or item.get("event_id") != eid
            or item.get("event_ref") != "chronik:agent.ledger:" + eid
            or item.get("canonical_event_sha256") != _sha(event)):
            raise ValueError("Chronik event payload is not hash-bound")
        seen.add(eid)
    return payload


def read_only_search_argv(
    argv: list[str], repository: Path, data_dir: Path,
) -> list[str]:
    """Confine the selected Chronik CLI to read-only source and ledger mounts.

    The existing Grabowski bubblewrap runner supplies a private /tmp and no
    host-writable mounts. The optional historical search must not inherit
    the normal operator subprocess's access to the host filesystem.
    """
    from grabowski_agent_sandbox import minimal_sandbox_argv, require_bwrap

    if (
        not repository.is_absolute() or not data_dir.is_absolute()
        or repository.is_symlink() or data_dir.is_symlink()
        or not repository.is_dir() or not data_dir.is_dir()
        or len(argv) < 2 or argv[1] not in {
            str(repository / "tools" / name) for name in READ_ONLY_CLIS
        }
    ):
        raise ValueError("Chronik sandbox source/data identity invalid")
    runtime_python = Path(argv[0])
    if not runtime_python.is_absolute() or not runtime_python.is_file():
        raise ValueError("Chronik sandbox Python unavailable")
    # The serving Grabowski process may run from a release-local virtualenv,
    # not directly from /nix/store. Its pyvenv.cfg and site-packages must be
    # readable without giving the subprocess host write permissions.
    venv = runtime_python.parent.parent
    virtualenv = (
        not runtime_python.is_relative_to(Path("/nix/store"))
        and runtime_python.parent.name == "bin"
        and (venv / "pyvenv.cfg").is_file()
    )
    if not virtualenv and not (
        runtime_python.is_relative_to(Path("/nix/store"))
        or runtime_python.is_relative_to(Path("/usr"))
    ):
        raise ValueError("Chronik sandbox Python is not a trusted runtime")
    mount_paths = (repository, data_dir, *((venv,) if virtualenv else ()))
    parents = {
        ancestor for path in mount_paths
        for ancestor in path.parents
        if str(ancestor) not in {"/", "/dev", "/proc", "/usr", "/etc", "/tmp", "/nix"}
        and not ancestor.is_relative_to(Path("/nix"))
    }
    readonly = ((data_dir, data_dir),) + (((venv, venv),) if virtualenv else ())
    command = minimal_sandbox_argv(
        workspace=repository,
        command=argv,
        workspace_writable=False,
        extra_read_only=readonly,
        extra_directories=tuple(sorted(
            parents, key=lambda path: (len(path.parts), str(path)),
        )),
    )
    command[0] = str(require_bwrap())
    return command


def query(
    *, selectors: dict[str, Any], limit: int = 10, cursor: str | None = None,
    configuration: dict[str, Any], executor: Executor,
) -> dict[str, Any]:
    """Read the complete committed ledger, rejecting truncated/invalid evidence."""
    filters = _selectors(selectors)
    if type(limit) is not int or not 1 <= limit <= MAX_LIMIT:
        raise ValueError("limit must be between 1 and 20")
    if cursor is not None and (not isinstance(cursor, str) or not cursor or len(cursor) > 4096):
        raise ValueError("invalid cursor")
    if not configuration.get("available"):
        return _failure(str(configuration.get("reason") or "chronik_unavailable"))
    repo = Path(configuration["repository"])
    cli = repo / "tools" / "chronik_search.py"
    python = Path(configuration["python"])
    data_dir = Path(configuration["data_dir"])
    if (not repo.is_absolute() or not repo.is_dir()
        or not cli.is_file() or cli.is_symlink()
        or not python.is_absolute() or not python.is_file()
        or not data_dir.is_dir()):
        return _failure("chronik_full_search_runtime_unavailable")
    argv = [str(python), str(cli), "--data-dir", str(data_dir), "search"]
    for name, value in filters.items():
        if value is not None and value != "":
            argv.extend(("--" + name.replace("_", "-"), str(value)))
    argv.extend(("--limit", str(limit)))
    if cursor is not None:
        argv.extend(("--cursor", cursor))
    result = executor(argv, repo)
    if isinstance(result, dict) and result.get("returncode") != 0:
        stderr = result.get("stderr")
        if isinstance(stderr, str) and "stale search cursor: ledger changed" in stderr:
            return _failure("chronik_cursor_stale_restart_from_first_page")
        if (result.get("returncode") == 2 and isinstance(stderr, str)
            and stderr.startswith("chronik-search: unsupported operation")):
            # Invalid caller filter, not a Chronik CLI or ledger outage.
            return _failure("chronik_full_search_unsupported_operation")
    if (not isinstance(result, dict) or result.get("returncode") != 0
        or result.get("timed_out") is True
        or result.get("stdout_truncated") is True):
        return _failure("chronik_full_search_cli_failed")
    try:
        raw = result.get("stdout")
        if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_OUTPUT_BYTES:
            raise ValueError("search output missing or too large")
        data = _validate(json.loads(raw), filters, limit)
    except (ValueError, TypeError, KeyError, json.JSONDecodeError):
        return _failure("chronik_full_search_contract_failed")
    return {
        "kind": "grabowski_chronik_full_search", "schema_version": 1,
        "available": True, "historical_only": True,
        "query": filters, "query_sha256": data["query_sha256"], "returned": data["returned"],
        "matching_count": data["matching_count"], "has_more": data["has_more"],
        "next_cursor": data["next_cursor"], "events": data["events"],
        "ledger_snapshot": data["ledger_snapshot"],
        "search_exhaustive": True, "result_scope": data["result_scope"],
        "does_not_establish": data["does_not_establish"],
        "result_sha256": _sha(data),
    }


def record_usage(result: Any, *, ledger: str, caller: str, selectors: dict[str, Any],
                 stream: Any = None) -> None:
    """Emit one journal line per Chronik search so actual recall use can be counted.

    Writes no host file: the line goes to the process stderr, which systemd
    already captures (`journalctl ... | grep grabowski-chronik-search-usage`).
    Records selector names, never their values. A usage line can never
    change or fail the search result itself.
    """
    try:
        data = result if isinstance(result, dict) else {}
        related = data.get("related_search") or {}
        line = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "ledger": ledger, "caller": caller,
            "selectors": sorted(k for k, v in selectors.items()
                                if v not in (None, "", False)),
            "available": data.get("available") is True,
            "failure_code": data.get("failure_code"),
            "returned": data.get("returned"),
            "matching_count": data.get("matching_count"),
            "keyword_mode": (data.get("keyword_match") or {}).get("mode"),
            "related_hints": len(related.get("hints") or []),
            "stale": (data.get("snapshot_freshness") or {}).get("stale"),
        }
        pending = data.get("pending_import")
        if isinstance(pending, dict):
            line["pending_import"] = {"status": pending.get("status"),
                                      "age_seconds": pending.get("age_seconds")}
        fallback = data.get("cross_ledger_fallback")
        if isinstance(fallback, dict):
            line["fallback"] = {
                "ledger": fallback.get("ledger"),
                "available": fallback.get("available"),
                "failure_code": fallback.get("failure_code"),
                "matching_count": fallback.get("matching_count"),
                "returned": fallback.get("returned"),
                "elapsed_ms": fallback.get("elapsed_ms"),
                "context_bytes": fallback.get("context_bytes"),
            }
        out = sys.stderr if stream is None else stream
        out.write(USAGE_LINE_PREFIX + json.dumps(line, sort_keys=True) + "\n")
        out.flush()
    except Exception:  # noqa: BLE001 - telemetry must never break a read
        return


# Cross-ledger fallback: a complete, error-free zero result in agent.ledger is
# checked once in knowledge.ledger, but only when every bound selector has an
# exact counterpart there. Filters are never dropped to make a query fit. The
# reverse direction was measured in production (0 of 54 hits in 24 h) and removed.
CROSS_LEDGER_LIMIT = 5
AGENT_TO_KNOWLEDGE = {
    "event_id": "event_id", "repo": "repo", "host": "host",
    "subject_component": "component", "pr_number": "pr_number",
    "task_id": "task_id", "since": "since", "until": "until", "keyword": "keyword",
}
# Longer than the slowest import seen in production (13 min; timer: 2 min).
PENDING_IMPORT_DELAYED_AFTER_SECONDS = 1800


def cross_ledger_selectors(selectors: dict[str, Any]) -> dict[str, Any] | None:
    """Map bound agent.ledger selectors to knowledge.ledger, or None if any would be lost."""
    bound = {k: v for k, v in selectors.items() if v not in (None, "", False)}
    if not bound or not set(bound) <= set(AGENT_TO_KNOWLEDGE):
        return None
    mapped = {AGENT_TO_KNOWLEDGE[k]: v for k, v in bound.items()}
    if "pr_number" in mapped and not mapped.get("repo"):
        return None
    if "event_id" in mapped and len(mapped) != 1:
        # The knowledge reader resolves an ID only on its own.
        return None
    if not mapped.keys() - {"since", "until"}:
        return None
    return mapped


def cross_ledger_eligible(result: Any, *, caller: str, cursor: Any) -> bool:
    """Only a complete, available zero result from an explicit tool call qualifies."""
    return (
        caller != "agent_bootstrap" and not cursor
        and isinstance(result, dict) and result.get("available") is True
        and result.get("matching_count") == 0 and result.get("returned") == 0
        and not result.get("events")
    )


def attach_cross_ledger_fallback(
    result: dict[str, Any], *, selectors: dict[str, Any],
    caller: str, cursor: Any, run_other: Callable[[dict[str, Any], int], dict[str, Any]],
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Return an agent.ledger result plus a separate block with knowledge.ledger's answer.

    The primary result keeps its fields, counts and hash. The fallback carries
    its own origin, query and hash so an agent never mistakes where a hit came
    from. Any fallback error stays inside the block.
    """
    if not cross_ledger_eligible(result, caller=caller, cursor=cursor):
        return result
    mapped = cross_ledger_selectors(selectors)
    if mapped is None:
        return result
    started = clock()
    try:
        found = run_other(mapped, CROSS_LEDGER_LIMIT)
    except Exception as exc:  # noqa: BLE001 - a fallback can never break the primary answer
        found = {"available": False, "failure_code": "cross_ledger_" + type(exc).__name__}
    elapsed_ms = round((clock() - started) * 1000)
    found = found if isinstance(found, dict) else {"available": False,
                                                   "failure_code": "cross_ledger_invalid"}
    block: dict[str, Any] = {
        "ledger": "knowledge.ledger", "trigger": "primary_complete_zero_match",
        "primary_ledger": "agent.ledger", "query": mapped,
        "available": found.get("available") is True,
        "failure_code": found.get("failure_code"),
        "matching_count": found.get("matching_count"),
        "returned": found.get("returned"),
        "has_more": found.get("has_more"),
        "events": found.get("events") or [],
        "result_sha256": found.get("result_sha256"),
        "elapsed_ms": elapsed_ms,
        "does_not_establish": [
            "a match in the requested ledger", "current runtime state",
            "successful deployment",
        ],
    }
    if block["available"] and block["matching_count"]:
        block["next_action"] = (
            "These records come from knowledge.ledger, not agent.ledger. "
            "Repeat the search with ledger=knowledge.ledger to page or refine."
        )
    block["context_bytes"] = len(json.dumps(block, ensure_ascii=False,
                                            separators=(",", ":")).encode("utf-8"))
    return {**result, "cross_ledger_fallback": block}


def attach_pending_import(
    result: dict[str, Any], *, selectors: dict[str, Any],
    captured_at: Callable[[str], float | None], now: float | None = None,
) -> dict[str, Any]:
    """Explain an empty exact knowledge ID lookup whose record still awaits import.

    captured_at reads the existing capture outbox: the record's capture time, or
    None when it holds no valid record with this ID. The primary result stays a
    miss; an unreadable outbox adds nothing instead of a guess.
    """
    bound = {k: v for k, v in selectors.items() if v not in (None, "", False)}
    if set(bound) != {"event_id"} or not cross_ledger_eligible(
            result, caller="mcp_tool", cursor=None):
        return result
    try:
        captured = captured_at(bound["event_id"])
    except (OSError, ValueError, RecursionError):
        return result
    if captured is None:
        return result
    age = max(0, round((time.time() if now is None else now) - captured))
    delayed = age > PENDING_IMPORT_DELAYED_AFTER_SECONDS
    return {**result, "pending_import": {
        "status": "import_delayed" if delayed else "captured_not_imported",
        "event_id": bound["event_id"],
        "captured_at": datetime.fromtimestamp(captured, timezone.utc).isoformat(
            timespec="seconds"),
        "age_seconds": age,
        "next_action": (
            "Check chronik-outbox-import.service: this record waits far longer than usual."
            if delayed else
            "The record is captured. Do not publish it again; the import timer runs about "
            "every 2 minutes, then repeat this lookup if you need ledger proof."
        ),
        "does_not_establish": ["ledger membership", "a successful later import"],
    }}


def snapshot_freshness(snapshot: dict[str, Any], *, now: float | None = None) -> dict[str, Any] | None:
    """Age of the newest knowledge record, when the Chronik reader reports it."""
    latest = snapshot.get("latest_event_ts") if isinstance(snapshot, dict) else None
    if not isinstance(latest, str):
        return None
    try:
        at = datetime.fromisoformat(latest.replace("Z", "+00:00"))
    except ValueError:
        return None
    if at.tzinfo is None:
        return None
    age = max(0.0, ((time.time() if now is None else now) - at.timestamp()) / 3600)
    result = {"latest_event_ts": latest, "age_hours": round(age, 1),
              "stale": age > KNOWLEDGE_STALE_AFTER_HOURS}
    if result["stale"]:
        result["next_action"] = (
            "Treat this knowledge snapshot as outdated: check the Chronik import "
            "or the snapshot refresh before relying on missing recent records."
        )
    return result


def _knowledge_failure(code: str) -> dict[str, Any]:
    return {
        "kind": "grabowski_chronik_knowledge_search", "schema_version": 1,
        "available": False, "historical_only": True,
        "failure_code": code, "events": [],
        "does_not_establish": [
            "current runtime state", "successful deployment", "unrecorded knowledge",
        ],
    }


def _validate_knowledge(payload: Any, limit: int) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("Chronik knowledge response is not an object")
    events = payload.get("events")
    snap = payload.get("ledger_snapshot")
    if (
        payload.get("schema_version") != "chronik-knowledge-search.v1"
        or payload.get("historical_only") is not True
        or type(payload.get("matching_count")) is not int
        or type(payload.get("has_more")) is not bool
        or not isinstance(events, list) or len(events) > limit
        or payload.get("returned") != len(events)
        or payload["matching_count"] < len(events)
    ):
        raise ValueError("Chronik knowledge search contract mismatch")
    if (not isinstance(snap, dict) or snap.get("domain") != "knowledge.ledger"
        or snap.get("integrity_valid") is not True
        or type(snap.get("record_count")) is not int
        or not isinstance(snap.get("sha256"), str)
        or not SHA.fullmatch(snap["sha256"])):
        raise ValueError("Chronik knowledge ledger is invalid or unbound")
    seen: set[str] = set()
    for item in events:
        event = item.get("event") if isinstance(item, dict) else None
        if (not isinstance(event, dict)
            or event.get("kind") != "knowledge.insight.published.v1"
            or not isinstance(event.get("event_id"), str)
            or event["event_id"] in seen
            or not isinstance(event.get("subject"), dict)
            or not isinstance(event.get("statement"), str)
            or not isinstance(item.get("superseded_by"), list)):
            raise ValueError("Chronik knowledge event shape mismatch")
        for key in ("superseded_by", "refuted_by", "confirmed_by", "amended_by"):
            ids = item.get(key, [])
            if (not isinstance(ids, list) or not all(_knowledge_id(i) for i in ids)
                    or event["event_id"] in ids or len(set(ids)) != len(ids)):
                raise ValueError("invalid incoming knowledge relation")
        seen.add(event["event_id"])
    if "next_cursor" in payload:
        cursor = payload["next_cursor"]
        if ((cursor is not None and (not isinstance(cursor, str)
                or not re.fullmatch(r"[a-f0-9]{64}:[1-9][0-9]{0,9}", cursor)))
                or payload["has_more"] != (cursor is not None)):
            raise ValueError("invalid knowledge page binding")
    return payload


def _knowledge_id(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", value) is not None


def _knowledge_lookup(data: Any, event_id: str, rc: int) -> dict[str, Any]:
    """Project the native get result without turning a failed lookup into a miss."""
    if (not isinstance(data, dict) or data.get("event_id") != event_id
            or data.get("found") is not (rc == 0)):
        raise ValueError("unbound knowledge lookup")
    event = data["event"]
    newer = data["superseded_by"]
    if (not isinstance(newer, list) or not all(_knowledge_id(x) for x in newer)
            or event_id in newer or len(newer) != len(set(newer))):
        raise ValueError("invalid knowledge successors")
    if rc == 0:
        if not isinstance(event, dict) or event.get("event_id") != event_id:
            raise ValueError("wrong knowledge event")
    elif event is not None or newer:
        raise ValueError("inconsistent knowledge miss")
    links = {k: data[k] for k in ("refuted_by", "confirmed_by", "amended_by") if k in data}
    items = [{"event": event, "superseded_by": newer, **links}] if rc == 0 else []
    return {
        "schema_version": "chronik-knowledge-search.v1",
        "historical_only": data["historical_only"],
        "ledger_snapshot": data["ledger_snapshot"],
        "events": items, "matching_count": len(items),
        "returned": len(items), "has_more": False,
    }


def _related_query(filters: dict[str, Any]) -> dict[str, Any] | None:
    """Translate a narrow diagnostic phrase into one native search, preserving filters."""
    keyword = filters.get("keyword", "")
    words = set(re.findall(r"[^\W_]+", keyword.casefold()))
    if len(words) < 2 or filters.get("cursor"):
        return None
    if "python" in words:
        if words & {"abi", "versionskonflikt", "inkompatibel", "incompatible", "mismatch"}:
            return {**filters, "keyword": "Python-ABI"}
        if (words & {"fehlt", "fehlend", "fehlende", "missing"}
                and words & {"abhängigkeiten", "abhängigkeit", "modul", "module", "dependencies", "dependency"}):
            return {**filters, "keyword": "ModuleNotFoundError"}
    if filters.get("repo") and words & {"journal", "journale", "ledger", "backup", "sicherung"}:
        if any(w.startswith(("wiederherstell", "wiederhergestell", "restor")) for w in words):
            return {**filters, "keyword": "restore"}
    if (filters.get("repo") and words & {"warum", "wieso", "why", "blockiert"}
            and any(w.startswith(("import", "rollout", "auslieferung", "deployment")) for w in words)):
        return {**filters, "keyword": "blockiert"}
    previous = any(re.fullmatch(r"(?:vorig|vorherig|letzt)(?:e|er|es|en|em)", w) for w in words)
    if (words & {"release", "deployment", "auslieferung", "version"}
            and (previous or words & {"previous", "prior", "rollback"})):
        scoped = dict(filters)
        if "chronik" in words:
            if scoped.get("repo", "heimgewebe/chronik") != "heimgewebe/chronik":
                return None
            scoped["repo"] = "heimgewebe/chronik"
        if scoped.get("repo"):
            return {**scoped, "keyword": "release"}
    return None


def _related_hints(result: dict[str, Any], literal_ids: set[str]) -> dict[str, Any]:
    """Rank the bounded native page only. Keep the original result digest for lookup."""
    if not result.get("available"):
        return result
    term = result["query"]["keyword"].casefold()
    ranked = []
    for item in result["events"]:
        event = item["event"]
        if event["event_id"] in literal_ids or not _knowledge_id(event["event_id"]):
            continue
        if (item.get("refuted_by") or item.get("superseded_by")
                or event.get("epistemic_status") in {"refuted", "superseded"}):
            continue
        statement = event["statement"]
        anchor = re.search(r"(?<!\w)" + re.escape(term) + r"(?!\w)", statement, re.I)
        if not anchor:
            continue
        score = 1
        if term == "release":
            if not re.search(
                r"\b(previous|prior|rollback|replaced|switched|gewechselt|vorherig\w*|vorig\w*|abgelöst)\b",
                statement, re.I,
            ):
                continue
            score += bool(re.search(r"\b[0-9a-f]{7,40}\b", statement))
        elif term == "restore":
            if not re.search(r"\b(?:backup|restic|ledger|snapshot|sicherung)\b", statement, re.I):
                continue
            score += bool(re.search(r"\b(?:verify|verified|verifiziert)\b", statement, re.I))
            score += "agent.ledger" in statement and "knowledge.ledger" in statement
        elif term == "blockiert":
            if not re.search(r"\b(?:release|deploy\w*|rollout|import\w*)\b", statement, re.I):
                continue
            score += "release" in statement.casefold()
        elif term == "python-abi":
            score += bool(re.search(r"interpreter|cpython|python[- ]?3\.", statement, re.I))
        else:
            # A diagnostic in another sentence is not evidence for this mention.
            nearby = (
                statement[max(0, anchor.start() - 85):anchor.start()].rsplit(". ", 1)[-1]
                + statement[anchor.start():anchor.end() + 100].split(". ", 1)[0]
            )
            score += bool(re.search(r"python|import|no module named", nearby, re.I))
            score += bool(re.search(
                r"failed|fails|scheiter\w*|liefert|no module named|traceback", nearby, re.I,
            ))
        start = max(0, anchor.start() - 70)
        ranked.append((score, {
            "event_id": event["event_id"], "epistemic_status": event.get("epistemic_status"),
            "subject": event["subject"], "superseded_by": item["superseded_by"],
            "excerpt": statement[start:start + 200],
        }))
    ranked.sort(key=lambda pair: pair[0], reverse=True)
    return {
        "available": True, "historical_only": True, "query": result["query"],
        "ledger_snapshot": result["ledger_snapshot"], "source_sha256": result["result_sha256"],
        "candidate_count": result["matching_count"], "inspected": result["returned"],
        "hints": [hint for _, hint in ranked[:3]],
        "complete": False,
    }


# The secondary has the same Chronik library as its refresh job, but no
# repository CLI. Import it only in the isolated child, never in the operator.
_SNAPSHOT_QUERY = """
import json, os, sys
os.environ['CHRONIK_DATA_DIR'] = '/data'
sys.path.insert(0, sys.argv[1])
import knowledge_ledger as ledger
options = json.loads(sys.argv[2])
if 'event_id' in options:
    result = ledger.get(options['event_id'])
    print(json.dumps(result))
    sys.exit(0 if result['found'] else 3)
try:
    result = ledger.search(**options)
except ValueError as exc:
    print("chronik-knowledge: ValueError: " + str(exc), file=sys.stderr)
    sys.exit(2)
print(json.dumps(result))
"""


def snapshot_search_argv(options: str) -> list[str]:
    """Bind the existing private knowledge copy without mounting any writer state."""
    from grabowski_agent_sandbox import minimal_sandbox_argv, require_bwrap

    root = Path.home() / ".local/state/chronik-readonly"
    data = root / "current"
    venv = root / "reader-python313"
    readers = list(root.glob("snapshot-*/reader"))
    if len(readers) != 1:
        raise ValueError("ambiguous or missing Chronik reader")
    reader = readers[0]
    for path in (root, reader, venv, data, reader / "knowledge_ledger.py",
                 data / "knowledge.ledger.jsonl"):
        if path.resolve(strict=True) != path:
            raise ValueError("unexpected Chronik snapshot link")
    if root.stat().st_mode & 0o077:
        raise ValueError("Chronik snapshot must be private")
    command = minimal_sandbox_argv(
        workspace=reader, workspace_writable=False,
        extra_read_only=((data, Path("/data")), (venv, Path("/venv"))),
        command=["/venv/bin/python", "-I", "-B", "-c", _SNAPSHOT_QUERY,
                 str(reader), options],
    )
    command[:1] = [str(require_bwrap()), "--unshare-net"]
    return command


def knowledge_query(
    *, selectors: dict[str, Any], limit: int = 10,
    configuration: dict[str, Any], executor: Executor,
) -> dict[str, Any]:
    """Keep literal results intact. Related hits carry their own snapshot and query."""
    exact = _knowledge_query(
        selectors=selectors, limit=limit, configuration=configuration, executor=executor,
    )
    if not exact.get("available") or exact["returned"] >= limit:
        return exact
    related = _related_query(exact["query"])
    if not related or related == exact["query"]:
        return exact
    alternate = _knowledge_query(
        selectors=related, limit=KNOWLEDGE_LIMIT,
        configuration=configuration, executor=executor,
    )
    alternate = _related_hints(alternate, {item["event"]["event_id"] for item in exact["events"]})
    if alternate.get("available"):
        alternate["hints"] = alternate["hints"][:limit - exact["returned"]]
    return {
        **exact, "related_search": alternate,
        "does_not_establish": [
            *exact["does_not_establish"], "semantic equivalence or complete recall",
        ],
        "result_sha256": _sha({"literal": exact["result_sha256"], "related_search": alternate}),
    }


def _knowledge_query(
    *, selectors: dict[str, Any], limit: int = 10,
    configuration: dict[str, Any], executor: Executor,
) -> dict[str, Any]:
    """Read semantic knowledge (causes, repairs, decisions) from knowledge.ledger.

    Uses native Chronik knowledge search selectors, without a second index.
    The result is historical evidence, never a current-state claim.
    """
    if not isinstance(selectors, dict) or not set(selectors) <= set(KNOWLEDGE_SELECTORS):
        raise ValueError("unsupported Chronik knowledge selector")
    filters = {}
    for name, value in selectors.items():
        if value is None or value == "":
            continue
        if name == "pr_number":
            if type(value) is not int or value < 1 or not selectors.get("repo"):
                raise ValueError("positive knowledge pr_number requires repo")
            filters[name] = value
            continue
        if name == "current_only":
            if type(value) is not bool:
                raise ValueError("current_only must be a boolean")
            if value:
                filters[name] = True
            continue
        if not isinstance(value, str) or len(value) > 200 or "\x00" in value:
            raise ValueError("invalid knowledge selector " + name)
        filters[name] = value
    event_id = filters.get("event_id")
    if event_id and (len(filters) != 1 or not _knowledge_id(event_id)):
        raise ValueError("event_id requires one exact knowledge ID and no other filter")
    if not filters.keys() - {"current_only", "cursor"}:
        raise ValueError("at least one knowledge selector required")
    if type(limit) is not int or not 1 <= limit <= KNOWLEDGE_LIMIT:
        raise ValueError("limit must be between 1 and 20")
    if configuration.get("snapshot_only") is True:
        options = filters if event_id else {**filters, "limit": limit}
        result = executor([json.dumps(options)], Path.home())
    else:
        if not configuration.get("available"):
            return _knowledge_failure(str(configuration.get("reason") or "chronik_unavailable"))
        repo = Path(configuration["repository"])
        cli = repo / "tools" / "knowledge_ledger.py"
        python = Path(configuration["python"])
        data_dir = Path(configuration["data_dir"])
        if (not repo.is_absolute() or not repo.is_dir()
            or not cli.is_file() or cli.is_symlink()
            or not python.is_absolute() or not python.is_file()
            or not data_dir.is_dir()):
            return _knowledge_failure("chronik_knowledge_runtime_unavailable")
        argv = [str(python), str(cli), "--data-dir", str(data_dir)]
        if event_id:
            argv.extend(("get", "--event-id", event_id))
        else:
            argv.append("search")
            for name, value in filters.items():
                flag = "--" + name.replace("_", "-")
                if name == "current_only":
                    argv.append(flag)
                else:
                    argv.extend((flag, str(value)))
            argv.extend(("--limit", str(limit)))
        result = executor(argv, repo)
    rc = result.get("returncode") if isinstance(result, dict) else None
    if (type(rc) is not int or not (rc == 0 or (event_id and rc == 3))
        or result.get("timed_out") is True
        or result.get("stdout_truncated") is True):
        # A page is bound to the exact filters and ledger snapshot. Never splice
        # records from a fresh search into an earlier result set.
        if (filters.get("cursor") and type(rc) is int and rc == 2
            and result.get("stdout") == "" and result.get("timed_out") is False
            and result.get("stdout_truncated") is False
            and result.get("stderr_truncated") is False
            and result.get("stderr") in (
                "chronik-knowledge: ValueError: invalid or stale knowledge cursor\n",
                "chronik-knowledge: ValueError: knowledge cursor past end\n",
            )):
            return {
                **_knowledge_failure("chronik_knowledge_cursor_rejected"),
                "next_action": "Discard earlier pages and restart the intended search without cursor.",
            }
        stderr = result.get("stderr") if isinstance(result, dict) else None
        prefix = "chronik-knowledge: ValueError: unsupported "
        if (type(rc) is int and rc == 2 and isinstance(stderr, str)
                and stderr.startswith(prefix) and result.get("stderr_truncated") is False):
            # Caller input error (e.g. unknown knowledge_type), not a reader outage.
            return {
                **_knowledge_failure("chronik_knowledge_invalid_selector"),
                "detail": stderr[len("chronik-knowledge: ValueError: "):].strip()[:300],
            }
        return _knowledge_failure("chronik_knowledge_cli_failed")
    try:
        raw = result.get("stdout")
        if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_OUTPUT_BYTES:
            raise ValueError("knowledge output missing or too large")
        payload = json.loads(raw)
        if event_id:
            payload = _knowledge_lookup(payload, event_id, rc)
        data = _validate_knowledge(payload, limit)
        if filters.get("current_only"):
            hidden = data.get("hidden_superseded")
            if type(hidden) is not int or hidden < 0:
                raise ValueError("invalid hidden knowledge count")
            refuted = data.get("hidden_refuted")
            if type(refuted) is not int or refuted < 0:
                raise ValueError("unverified counterevidence coverage")
            if any(item["superseded_by"] or item.get("refuted_by")
                   or item["event"].get("epistemic_status") in {"superseded", "refuted"}
                   for item in data["events"]):
                raise ValueError("inactive event in current knowledge")
        for key in ("repo", "pr_number", "task_id", "service"):
            if key == "repo" and "pr_number" not in filters:
                continue
            if key in filters and any(row["event"]["subject"].get(key) != filters[key]
                                      for row in data["events"]):
                raise ValueError("knowledge target mismatch")
    except (ValueError, TypeError, KeyError, json.JSONDecodeError):
        return _knowledge_failure("chronik_knowledge_contract_failed")
    return {
        "kind": "grabowski_chronik_knowledge_search", "schema_version": 1,
        "available": True, "historical_only": True, "query": filters,
        **({"hidden_superseded": data["hidden_superseded"],
            "hidden_refuted": data["hidden_refuted"]} if filters.get("current_only") else {}),
        "next_cursor": data.get("next_cursor"),
        "returned": data["returned"], "matching_count": data["matching_count"],
        "has_more": data["has_more"], "events": data["events"],
        "ledger_snapshot": data["ledger_snapshot"],
        **({"keyword_match": data["keyword_match"]}
           if isinstance(data.get("keyword_match"), dict) else {}),
        **({"hidden_routine": data["hidden_routine"]}
           if type(data.get("hidden_routine")) is int and data["hidden_routine"] else {}),
        **({"snapshot_freshness": freshness}
           if (freshness := snapshot_freshness(data["ledger_snapshot"])) else {}),
        "does_not_establish": [
            "current runtime state", "successful deployment", "unrecorded knowledge",
        ],
        "result_sha256": _sha(data),
    }