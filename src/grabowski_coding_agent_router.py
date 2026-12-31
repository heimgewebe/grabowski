from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import math
import os
import re
from pathlib import Path
import stat
import sys
from typing import Any

import grabowski_operator_core as operator
import grabowski_current_work as current_work

mcp = operator.mcp
READ_ONLY = operator.READ_ONLY

CATALOG_ENV = "GRABOWSKI_CODING_AGENT_CATALOG"
CATALOG_OVERRIDE_ENV = "GRABOWSKI_CODING_AGENT_CATALOG_OVERRIDE"
STATE_ENV = "GRABOWSKI_CODING_AGENT_ROUTER_STATE"
CLAUDE_AUTH_ROOT_ENV = "GRABOWSKI_CLAUDE_AUTH_ROOT"
CLAUDE_CREDENTIAL_COMMITMENT_KIND = "grabowski.claude_credential_commitment"
CLAUDE_CREDENTIAL_COMMITMENT_DOMAIN = "grabowski.claude-credential-commitment.v1"
CLAUDE_CREDENTIAL_COMMITMENT_MAX_AGE_SECONDS = 600
CLAUDE_CREDENTIAL_MAX_BYTES = 64 * 1024
MAX_CATALOG_BYTES = 512 * 1024
MAX_STATE_BYTES = 16 * 1024 * 1024
CATALOG_FRESHNESS_SECONDS = 3600
GROK_AUTH_EXPIRY_MARGIN_SECONDS = 30
ANTIGRAVITY_GEMINI_QUOTA_SOURCE = "agy-usage-json"
ANTIGRAVITY_GEMINI_WINDOWS = {"gemini-weekly": "weekly", "gemini-5h": "5h"}
QUALITY_DIMENSIONS = (
    "coding",
    "debugging",
    "review",
    "architecture",
    "reliability",
    "speed",
    "context",
    "autonomy",
)
CLAUDE_PLAN_TYPES = {"pro", "max", "team", "enterprise"}
QUALITY_CLASSES = {"S", "A", "B", "C", "HARNESS", "CONTROLLER"}
EFFORT_LEVELS = {"low", "medium", "high", "xhigh", "max"}
PAID_ONLY_MODEL_IDS = frozenset({"claude-fable-5"})
VERIFICATION_POLICIES = frozenset({"deterministic", "self_review", "independent_review", "competition"})
MANDATORY_INDEPENDENT_VERIFICATION_TASK_CLASSES = frozenset(
    {"architecture", "complex-patch", "deep-debug", "migration"}
)
MANDATORY_INDEPENDENT_VERIFICATION_RISK_FLAGS = frozenset(
    {
        "concurrency",
        "cross_repo",
        "data_migration",
        "deployment",
        "destructive",
        "high-risk",
        "privilege",
        "runtime",
        "schema",
        "security",
        "security-sensitive",
    }
)
SECURITY_REVIEW_RISK_FLAGS = frozenset({"privilege", "security", "security-sensitive"})
SENSITIVE_EXTERNAL_REVIEW_RISK_FLAGS = frozenset(
    {"credential", "customer-data", "private-context", "secrets", "user_data"}
)
CANONICAL_ROUTING_RISK_FLAGS = frozenset(
    set(MANDATORY_INDEPENDENT_VERIFICATION_RISK_FLAGS)
    | set(SENSITIVE_EXTERNAL_REVIEW_RISK_FLAGS)
    | {"external_api", "prior-attempt-failed", "public-context"}
)
POOL_STATUSES = {
    "unknown",
    "available",
    "constrained",
    "cooldown",
    "exhausted",
    "blocked",
}
DYNAMIC_POOL_FIELDS = frozenset(
    {
        "status",
        "remaining_ratio",
        "reset_at",
        "cooldown_until",
        "active_sessions",
        "used_tasks",
        "verified_at",
        "updated_at",
        "last_success_at",
        "blocked_reason",
    }
)
DYNAMIC_POOL_TIME_FIELDS = frozenset(
    {"reset_at", "cooldown_until", "verified_at", "updated_at", "last_success_at"}
)


class CodingAgentRouterError(ValueError):
    pass


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc) if parsed.tzinfo is not None else None
    except (OverflowError, ValueError):
        return None


def _canonical_sha256(value: Any) -> str:
    payload = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _credential_commitment_sha256_from_digest(credential_sha256: str, nonce: str) -> str:
    return _canonical_sha256(
        {
            "domain": CLAUDE_CREDENTIAL_COMMITMENT_DOMAIN,
            "nonce": nonce,
            "credential_sha256": credential_sha256,
        }
    )


def _read_canonical_claude_credential() -> tuple[bytes, os.stat_result]:
    auth_root = Path(
        os.environ.get(CLAUDE_AUTH_ROOT_ENV, str(Path.home() / ".claude"))
    ).expanduser()
    if not auth_root.is_absolute() or auth_root.is_symlink():
        raise CodingAgentRouterError("canonical Claude auth root is invalid")
    path = auth_root / ".credentials.json"
    try:
        before = path.lstat()
    except OSError as exc:
        raise CodingAgentRouterError("canonical Claude credential is unavailable") from exc
    mode = stat.S_IMODE(before.st_mode)
    if (
        stat.S_ISLNK(before.st_mode)
        or not stat.S_ISREG(before.st_mode)
        or before.st_uid != os.getuid()
        or before.st_nlink != 1
        or mode & 0o077
        or before.st_size <= 0
        or before.st_size > CLAUDE_CREDENTIAL_MAX_BYTES
    ):
        raise CodingAgentRouterError("canonical Claude credential identity is invalid")
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise CodingAgentRouterError("canonical Claude credential could not be opened safely") from exc
    try:
        opened = os.fstat(descriptor)
        identity = (
            before.st_dev, before.st_ino, before.st_mode, before.st_uid, before.st_gid,
            before.st_nlink, before.st_size, before.st_mtime_ns,
        )
        opened_identity = (
            opened.st_dev, opened.st_ino, opened.st_mode, opened.st_uid, opened.st_gid,
            opened.st_nlink, opened.st_size, opened.st_mtime_ns,
        )
        if opened_identity != identity:
            raise CodingAgentRouterError("canonical Claude credential changed before read")
        chunks: list[bytes] = []
        remaining = CLAUDE_CREDENTIAL_MAX_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(remaining, 64 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        after = os.fstat(descriptor)
        after_identity = (
            after.st_dev, after.st_ino, after.st_mode, after.st_uid, after.st_gid,
            after.st_nlink, after.st_size, after.st_mtime_ns,
        )
        if after_identity != identity:
            raise CodingAgentRouterError("canonical Claude credential changed during read")
    finally:
        os.close(descriptor)
    data = b"".join(chunks)
    if len(data) != before.st_size or len(data) > CLAUDE_CREDENTIAL_MAX_BYTES:
        raise CodingAgentRouterError("canonical Claude credential changed or exceeds its bound")
    return data, before


def _claude_credential_commitment() -> dict[str, Any]:
    base = {
        "schema_version": 1,
        "kind": CLAUDE_CREDENTIAL_COMMITMENT_KIND,
        "credential_digest_public": False,
        "source": "canonical-claude-auth-root",
        "max_age_seconds": CLAUDE_CREDENTIAL_COMMITMENT_MAX_AGE_SECONDS,
        "does_not_establish": [
            "credential contents",
            "credential validity",
            "provider availability",
            "remaining provider quota",
            "provider execution authority",
        ],
    }
    try:
        data, metadata = _read_canonical_claude_credential()
    except CodingAgentRouterError:
        return {
            **base,
            "status": "unavailable",
            "reason_code": "canonical_credential_unavailable_or_invalid",
        }
    nonce = os.urandom(16).hex()
    credential_sha256 = hashlib.sha256(data).hexdigest()
    generated_at = _utc_now().replace(microsecond=0).isoformat().replace("+00:00", "Z")
    return {
        **base,
        "status": "ready",
        "nonce": nonce,
        "commitment_sha256": _credential_commitment_sha256_from_digest(
            credential_sha256, nonce
        ),
        "generated_at": generated_at,
        "bytes": len(data),
        "mode": oct(stat.S_IMODE(metadata.st_mode)),
    }


def _strict_bool(value: Any, label: str) -> bool:
    if not isinstance(value, bool):
        raise CodingAgentRouterError(f"{label} must be boolean")
    return value


def _read_json_object(
    path: Path,
    *,
    label: str,
    max_bytes: int,
    required: bool = True,
) -> dict[str, Any]:
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError:
        if required:
            raise CodingAgentRouterError(f"{label} does not exist") from None
        return {}
    except OSError as exc:
        raise CodingAgentRouterError(f"cannot open {label}: {exc}") from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise CodingAgentRouterError(f"{label} must be a regular file")
        if before.st_size < 0 or before.st_size > max_bytes:
            raise CodingAgentRouterError(f"{label} exceeds the size limit")
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, 64 * 1024))
            if not chunk:
                raise CodingAgentRouterError(f"{label} ended before its declared size")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise CodingAgentRouterError(f"{label} grew while being read")
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    identity_before = (
        before.st_dev,
        before.st_ino,
        before.st_size,
        before.st_mtime_ns,
        before.st_ctime_ns,
    )
    identity_after = (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
        after.st_ctime_ns,
    )
    if identity_before != identity_after:
        raise CodingAgentRouterError(f"{label} changed while being read")
    try:
        value = json.loads(b"".join(chunks).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CodingAgentRouterError(f"{label} is not valid UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise CodingAgentRouterError(f"{label} root must be an object")
    return value


def _deployment_catalog_path() -> Path:
    module_path = Path(__file__).resolve()
    environment_prefix = Path(sys.prefix).resolve()
    if (
        sys.prefix != sys.base_prefix
        and module_path.is_relative_to(environment_prefix)
    ):
        return environment_prefix.parent / "config" / "coding-agent-catalog.json"
    return module_path.parent.parent / "config" / "coding-agent-catalog.json"


def _catalog_selection() -> tuple[Path, str]:
    configured = os.environ.get(CATALOG_ENV)
    override_enabled = os.environ.get(CATALOG_OVERRIDE_ENV) == "1"
    if configured and override_enabled:
        return Path(configured).expanduser(), "environment-override"
    return _deployment_catalog_path(), "deployment_catalog"


def _catalog_path() -> Path:
    return _catalog_selection()[0]


def _state_path() -> Path:
    configured = os.environ.get(STATE_ENV)
    if configured:
        return Path(configured).expanduser()
    return (
        Path.home()
        / ".local"
        / "state"
        / "grabowski"
        / "coding-agent-router"
        / "state.json"
    )


def _route_map(catalog: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {route["id"]: route for route in catalog["routes"]}


_PERMISSION_MODE_FLAGS = ("--permission-mode", "--approval-mode")


def _validated_route_argv_prefix(route: dict[str, Any]) -> list[str]:
    argv = route.get("argv_prefix")
    identifier = route.get("id")
    label = identifier if isinstance(identifier, str) and identifier else "route"
    if (
        not isinstance(argv, list)
        or not argv
        or any(not isinstance(argument, str) or not argument for argument in argv)
    ):
        raise CodingAgentRouterError(f"{label}: invalid argv_prefix")
    return argv


def _route_option_values(route: dict[str, Any], flag: str) -> list[str]:
    argv = _validated_route_argv_prefix(route)
    identifier = route.get("id")
    label = identifier if isinstance(identifier, str) and identifier else "route"
    values: list[str] = []
    for index, argument in enumerate(argv):
        if argument == flag:
            if index + 1 >= len(argv) or argv[index + 1].startswith("-"):
                raise CodingAgentRouterError(f"{label}: {flag} is missing a value")
            values.append(argv[index + 1])
        elif argument.startswith(f"{flag}="):
            value = argument.split("=", 1)[1]
            if not value:
                raise CodingAgentRouterError(f"{label}: {flag} has an empty value")
            values.append(value)
    return values


def _validate_codex_review_launch_contract(route: dict[str, Any]) -> None:
    if not (
        route.get("enabled") is True
        and route.get("review_only") is True
        and route.get("harness") == "codex"
    ):
        return
    identifier = route.get("id")
    label = identifier if isinstance(identifier, str) and identifier else "route"
    if _route_option_values(route, "--sandbox") != ["read-only"]:
        raise CodingAgentRouterError(
            f"{label}: enabled Codex review_only route must bind exactly one --sandbox read-only"
        )


def _route_permission_mode(route: dict[str, Any]) -> str | None:
    raw_argv = route.get("argv_prefix")
    if route.get("controller") is True and (raw_argv is None or raw_argv == []):
        return None
    argv = _validated_route_argv_prefix(route)
    identifier = route.get("id")
    label = identifier if isinstance(identifier, str) and identifier else "route"
    modes: list[str] = []
    for index, argument in enumerate(argv):
        for flag in _PERMISSION_MODE_FLAGS:
            if argument == flag:
                if index + 1 >= len(argv) or argv[index + 1].startswith("-"):
                    raise CodingAgentRouterError(f"{label}: {flag} is missing a value")
                modes.append(argv[index + 1])
            elif argument.startswith(f"{flag}="):
                value = argument.split("=", 1)[1]
                if not value:
                    raise CodingAgentRouterError(f"{label}: {flag} has an empty value")
                modes.append(value)
    distinct_modes = set(modes)
    if len(distinct_modes) > 1:
        raise CodingAgentRouterError(f"{label}: conflicting permission modes")
    return modes[0] if modes else None


def _route_uses_plan_mode(route: dict[str, Any]) -> bool:
    return _route_permission_mode(route) == "plan"


def _review_task_class_set(catalog: dict[str, Any]) -> frozenset[str]:
    return frozenset(
        task_class
        for task_class, task in catalog["task_classes"].items()
        if isinstance(task, dict) and task.get("independent_review") is True
    )


def _route_task_partitions(
    route: dict[str, Any],
    catalog: dict[str, Any],
    review_task_classes: frozenset[str] | None = None,
) -> tuple[list[str], list[str]]:
    review_classes = (
        _review_task_class_set(catalog)
        if review_task_classes is None
        else review_task_classes
    )
    task_classes = route.get("task_classes", [])
    contrast_capabilities = [
        task_class for task_class in task_classes if task_class not in review_classes
    ]
    review_capabilities = [
        task_class for task_class in task_classes if task_class in review_classes
    ]
    return contrast_capabilities, review_capabilities


def _route_capabilities_from_partitions(
    route: dict[str, Any],
    contrast_capabilities: list[str],
    review_capabilities: list[str],
) -> dict[str, Any]:
    controller = route.get("controller") is True
    contrast_only = route.get("contrast_only") is True
    review_only = route.get("review_only") is True
    direct_capable = controller
    scoped_writer_capable = bool(route.get("task_classes")) and not controller and not review_only
    contrast_capable = bool(contrast_capabilities) and not controller and not review_only
    review_capable = (
        bool(review_capabilities)
        and not controller
        and review_only
        and not contrast_only
    )
    primary_review_authority = (
        review_capable and route.get("primary_review_authority") is True
    )
    if direct_capable:
        route_role = "controller"
        authority_role = "controller"
    elif scoped_writer_capable:
        route_role = "scoped-writer"
        authority_role = "scoped_writer"
    elif review_capable:
        route_role = "reviewer"
        authority_role = "reviewer"
    else:
        route_role = "observer"
        authority_role = "observer"
    advisory_modes = []
    if contrast_capable:
        advisory_modes.append("contrast")
    if review_capable:
        advisory_modes.append("review")
    return {
        "route_role": route_role,
        "authority_role": authority_role,
        "agent_roles": [authority_role],
        "advisory_modes": advisory_modes,
        "contrast_only": contrast_only,
        "review_only": review_only,
        "direct_capable": direct_capable,
        "scoped_writer_capable": scoped_writer_capable,
        "writer_capable": direct_capable or scoped_writer_capable,
        "contrast_capable": contrast_capable,
        "review_capable": review_capable,
        "primary_review_authority": primary_review_authority,
        "writer_capabilities": list(route.get("task_classes", [])) if direct_capable or scoped_writer_capable else [],
        "contrast_capabilities": contrast_capabilities if contrast_capable else [],
        "review_capabilities": review_capabilities if review_capable else [],
    }


def _route_capabilities(
    route: dict[str, Any],
    catalog: dict[str, Any],
    review_task_classes: frozenset[str] | None = None,
) -> dict[str, Any]:
    contrast_capabilities, review_capabilities = _route_task_partitions(
        route, catalog, review_task_classes
    )
    return _route_capabilities_from_partitions(
        route, contrast_capabilities, review_capabilities
    )

def _route_derivations(catalog: dict[str, Any]) -> dict[str, dict[str, Any]]:
    review_task_classes = _review_task_class_set(catalog)
    return {
        route["id"]: {
            "permission_mode": _route_permission_mode(route),
            "capabilities": _route_capabilities(
                route, catalog, review_task_classes
            ),
        }
        for route in catalog["routes"]
    }


def _validate_catalog(catalog: dict[str, Any]) -> dict[str, Any]:
    if catalog.get("schema_version") != 2:
        raise CodingAgentRouterError("catalog schema_version must be 2")
    if catalog.get("kind") != "coding-agent-catalog":
        raise CodingAgentRouterError("catalog kind is invalid")
    required_types = {
        "policy": dict,
        "models": dict,
        "harnesses": dict,
        "quota_pools": dict,
        "task_classes": dict,
        "routes": list,
    }
    for key, expected_type in required_types.items():
        if not isinstance(catalog.get(key), expected_type):
            raise CodingAgentRouterError(f"catalog {key} has an invalid type")
    route_ids: set[str] = set()
    allowed_route_task_classes = (
        set(catalog["task_classes"])
        | set(catalog["policy"].get("controller_owned_task_classes", []))
        | {"general"}
    )
    review_task_classes = _review_task_class_set(catalog)
    route_capabilities_by_id: dict[str, dict[str, Any]] = {}
    for route in catalog["routes"]:
        if not isinstance(route, dict):
            raise CodingAgentRouterError("catalog route must be an object")
        identifier = route.get("id")
        if not isinstance(identifier, str) or not identifier or identifier in route_ids:
            raise CodingAgentRouterError("catalog route id is invalid or duplicated")
        route_ids.add(identifier)
        if route.get("model") not in catalog["models"]:
            raise CodingAgentRouterError(f"{identifier}: unknown model")
        if route.get("harness") not in catalog["harnesses"]:
            raise CodingAgentRouterError(f"{identifier}: unknown harness")
        pools = route.get("quota_pools")
        if (
            not isinstance(pools, list)
            or not pools
            or any(pool not in catalog["quota_pools"] for pool in pools)
        ):
            raise CodingAgentRouterError(f"{identifier}: invalid quota pools")
        route_task_classes = route.get("task_classes")
        if not isinstance(route_task_classes, list) or any(
            not isinstance(task_class, str)
            or task_class not in allowed_route_task_classes
            for task_class in route_task_classes
        ):
            raise CodingAgentRouterError(f"{identifier}: invalid task classes")
        if not isinstance(route.get("independence_group"), str):
            raise CodingAgentRouterError(f"{identifier}: missing independence group")
        forbidden_risk_flags = route.get("forbidden_risk_flags", [])
        if (
            not isinstance(forbidden_risk_flags, list)
            or len(forbidden_risk_flags) > 20
            or len(forbidden_risk_flags) != len(set(forbidden_risk_flags))
            or any(
                not isinstance(flag, str) or not flag or len(flag) > 64
                for flag in forbidden_risk_flags
            )
        ):
            raise CodingAgentRouterError(
                f"{identifier}: forbidden_risk_flags must be a unique list of valid risk flags"
            )
        required_any_risk_flags = route.get("required_any_risk_flags", [])
        if (
            not isinstance(required_any_risk_flags, list)
            or len(required_any_risk_flags) > 20
            or len(required_any_risk_flags) != len(set(required_any_risk_flags))
            or any(
                not isinstance(flag, str) or not flag or len(flag) > 64
                for flag in required_any_risk_flags
            )
        ):
            raise CodingAgentRouterError(
                f"{identifier}: required_any_risk_flags must be a unique list of valid risk flags"
            )
        permission_mode = _route_permission_mode(route)
        if "writer_only" in route:
            raise CodingAgentRouterError(
                f"{identifier}: writer_only is retired; use contrast_only or review_only"
            )
        for role_flag in (
            "contrast_only",
            "review_only",
            "paid_only",
            "experimental_quality_floor_bypass",
            "primary_review_authority",
            "session_bound",
        ):
            if role_flag in route and not isinstance(route[role_flag], bool):
                raise CodingAgentRouterError(
                    f"{identifier}: {role_flag} must be a boolean"
                )
        if "requires_live_model_inventory" in route and (
            route["requires_live_model_inventory"] is not True
            or route.get("harness") != "codex"
            or route.get("paid_only") is True
        ):
            raise CodingAgentRouterError(
                f"{identifier}: live model inventory requires a subscription Codex route"
            )
        _validate_codex_review_launch_contract(route)
        if (route.get("session_bound") is True) != (route["harness"] == "claude-code-cloud"):
            raise CodingAgentRouterError(
                f"{identifier}: session_bound and the claude-code-cloud harness require each other"
            )
        surface = CLAUDE_HARNESS_SURFACES.get(route["harness"])
        if surface is not None and CLAUDE_EVENT_SURFACES[surface][0] not in pools:
            raise CodingAgentRouterError(f"{identifier}: route must use its own surface quota pool")
        if route.get("model") in PAID_ONLY_MODEL_IDS:
            if route.get("paid_only") is not True:
                raise CodingAgentRouterError(
                    f"{identifier}: paid-only model route must declare paid_only=true"
                )
            argv_prefix = route.get("argv_prefix")
            if not isinstance(argv_prefix, list):
                raise CodingAgentRouterError(
                    f"{identifier}: paid-only model route argv_prefix is invalid"
                )
            try:
                model_index = argv_prefix.index("--model")
            except ValueError as exc:
                raise CodingAgentRouterError(
                    f"{identifier}: paid-only model route must bind --model explicitly"
                ) from exc
            if (
                model_index + 1 >= len(argv_prefix)
                or argv_prefix[model_index + 1] != route.get("model")
            ):
                raise CodingAgentRouterError(
                    f"{identifier}: paid-only model route --model must match route model"
                )
        if route.get("contrast_only") is True and route.get("review_only") is True:
            raise CodingAgentRouterError(
                f"{identifier}: contrast_only and review_only are mutually exclusive"
            )
        if route.get("contrast_only") is True and permission_mode == "plan":
            raise CodingAgentRouterError(
                f"{identifier}: contrast-only route cannot use plan mode"
            )
        if permission_mode == "plan" and route.get("review_only") is not True:
            raise CodingAgentRouterError(
                f"{identifier}: plan-mode route must be review_only"
            )
        contrast_task_classes, route_review_task_classes = _route_task_partitions(
            route, catalog, review_task_classes
        )
        capabilities = _route_capabilities_from_partitions(
            route, contrast_task_classes, route_review_task_classes
        )
        route_capabilities_by_id[identifier] = capabilities
        if route.get("controller") is True and (
            route.get("contrast_only") is True or route.get("review_only") is True
        ):
            raise CodingAgentRouterError(
                f"{identifier}: controller route cannot be contrast_only or review_only"
            )
        if route.get("contrast_only") is True and (
            not contrast_task_classes or route_review_task_classes
        ):
            raise CodingAgentRouterError(
                f"{identifier}: contrast_only route must have contrast tasks and no review tasks"
            )
        if route.get("review_only") is True and (
            not route_review_task_classes or contrast_task_classes
        ):
            raise CodingAgentRouterError(
                f"{identifier}: review_only route must have review tasks and no contrast tasks"
            )
        if (
            route.get("enabled") is True
            and route.get("controller") is not True
            and not (
                capabilities["scoped_writer_capable"]
                or capabilities["contrast_capable"]
                or capabilities["review_capable"]
            )
        ):
            raise CodingAgentRouterError(
                f"{identifier}: enabled external route has no scoped-writer, review or contrast capability"
            )

        quality_class = route.get("quality_class")
        if quality_class not in QUALITY_CLASSES:
            raise CodingAgentRouterError(f"{identifier}: invalid quality class")
        base_quality_rank = route.get("base_quality_rank")
        if (
            isinstance(base_quality_rank, bool)
            or not isinstance(base_quality_rank, (int, float))
            or not math.isfinite(float(base_quality_rank))
        ):
            raise CodingAgentRouterError(f"{identifier}: invalid base quality rank")
        effort = route.get("effort")
        if effort is not None and effort not in EFFORT_LEVELS:
            raise CodingAgentRouterError(f"{identifier}: invalid effort")
        affinity = route.get("task_affinity", {})
        if not isinstance(affinity, dict):
            raise CodingAgentRouterError(f"{identifier}: invalid task affinity")
        for task_class, weight in affinity.items():
            if task_class not in catalog["task_classes"]:
                raise CodingAgentRouterError(
                    f"{identifier}: unknown affinity task class"
                )
            if (
                isinstance(weight, bool)
                or not isinstance(weight, (int, float))
                or not math.isfinite(float(weight))
            ):
                raise CodingAgentRouterError(f"{identifier}: invalid affinity weight")
    for model_id, model in catalog["models"].items():
        if not isinstance(model, dict):
            raise CodingAgentRouterError(f"{model_id}: model must be an object")
        quality = model.get("quality")
        if not isinstance(quality, dict):
            raise CodingAgentRouterError(f"{model_id}: quality is missing")
        for dimension in QUALITY_DIMENSIONS:
            value = quality.get(dimension)
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or not 0 <= value <= 10
            ):
                raise CodingAgentRouterError(
                    f"{model_id}: invalid quality dimension {dimension}"
                )
    for pool_id, pool in catalog["quota_pools"].items():
        if not isinstance(pool, dict):
            raise CodingAgentRouterError(f"{pool_id}: pool must be an object")
        parent = pool.get("parent_pool")
        if parent is not None and parent not in catalog["quota_pools"]:
            raise CodingAgentRouterError(f"{pool_id}: unknown parent pool")
        marginal_cost = pool.get("marginal_cost_usd")
        if marginal_cost is not None and (
            isinstance(marginal_cost, bool)
            or not isinstance(marginal_cost, (int, float))
            or not math.isfinite(float(marginal_cost))
            or float(marginal_cost) < 0
        ):
            raise CodingAgentRouterError(f"{pool_id}: invalid marginal cost")
        if not isinstance(pool.get("cost_mode"), str) or not pool["cost_mode"]:
            raise CodingAgentRouterError(f"{pool_id}: invalid cost mode")
        if not isinstance(pool.get("payg_fallback_allowed"), bool):
            raise CodingAgentRouterError(f"{pool_id}: invalid PAYG policy")
        max_concurrency = pool.get("max_concurrency")
        if (
            isinstance(max_concurrency, bool)
            or not isinstance(max_concurrency, int)
            or max_concurrency < 0
        ):
            raise CodingAgentRouterError(f"{pool_id}: invalid max concurrency")
        reserve_floor = pool.get("reserve_floor")
        if reserve_floor is not None and (
            isinstance(reserve_floor, bool)
            or not isinstance(reserve_floor, (int, float))
            or not math.isfinite(float(reserve_floor))
            or not 0 <= float(reserve_floor) <= 1
        ):
            raise CodingAgentRouterError(f"{pool_id}: invalid reserve floor")
        freshness = pool.get("freshness_seconds")
        if freshness is not None and (
            isinstance(freshness, bool)
            or not isinstance(freshness, int)
            or freshness <= 0
        ):
            raise CodingAgentRouterError(f"{pool_id}: invalid freshness window")
        owner_enabled = pool.get("owner_enabled")
        if owner_enabled is not None and not isinstance(owner_enabled, bool):
            raise CodingAgentRouterError(f"{pool_id}: invalid owner-enabled policy")
        blocked_reason = pool.get("blocked_reason")
        if blocked_reason is not None and (
            not isinstance(blocked_reason, str) or not blocked_reason.strip()
        ):
            raise CodingAgentRouterError(f"{pool_id}: invalid blocked reason")
    for pool_id in catalog["quota_pools"]:
        seen: set[str] = set()
        current: str | None = pool_id
        while current is not None:
            if current in seen:
                raise CodingAgentRouterError(f"{pool_id}: cyclic parent pool")
            seen.add(current)
            current = catalog["quota_pools"][current].get("parent_pool")
    controller = catalog["policy"].get("controller_route")
    routes = _route_map(catalog)
    if controller not in routes or routes[controller].get("controller") is not True:
        raise CodingAgentRouterError("catalog controller route is invalid")
    direct_policy = catalog["policy"].get("direct_work_policy")
    if not isinstance(direct_policy, dict):
        raise CodingAgentRouterError("catalog direct_work_policy is missing")
    if direct_policy.get("canonical_primary") != controller:
        raise CodingAgentRouterError(
            "catalog direct_work_policy canonical_primary must equal controller_route"
        )
    required_direct_booleans = {
        "direct_implementation_required": False,
        "applies_to_all_implementation_sizes": True,
        "external_primary_writer_forbidden": False,
        "external_primary_reviewer_forbidden": True,
        "capacity_fallback_to_external_writer": True,
        "contrast_requires_explicit_request": True,
        "delegated_scoped_writers_allowed": True,
        "controller_integration_required": True,
    }
    for key, expected in required_direct_booleans.items():
        if direct_policy.get(key) is not expected:
            raise CodingAgentRouterError(
                f"catalog direct_work_policy {key} must be {str(expected).lower()}"
            )
    if direct_policy.get("external_agent_roles") != ["scoped_writer", "reviewer", "observer"]:
        raise CodingAgentRouterError(
            "catalog direct_work_policy external_agent_roles must be scoped_writer, reviewer and observer"
        )
    if direct_policy.get("single_mutating_writer_scope") != "overlapping-resource-lane":
        raise CodingAgentRouterError(
            "catalog direct_work_policy single_mutating_writer_scope is invalid"
        )
    roles = catalog["policy"].get("agent_roles")
    if not isinstance(roles, dict) or set(roles) != {"controller", "scoped_writer", "reviewer", "observer"}:
        raise CodingAgentRouterError("catalog agent_roles must define the four canonical authority roles")
    if catalog["policy"].get("automatic_execution_authorized") is not True:
        raise CodingAgentRouterError(
            "catalog automatic_execution_authorized must be true for the owner mandate"
        )
    if catalog["policy"].get("automatic_execution_authorization_scope") != "trusted-owner-or-explicit-mandate":
        raise CodingAgentRouterError(
            "catalog automatic execution scope is invalid"
        )
    if direct_policy.get("operator_ownership_semantics") != "controller-accountability-not-exclusive-execution":
        raise CodingAgentRouterError(
            "catalog operator ownership semantics are invalid"
        )
    if direct_policy.get("contrast_authority") != "advisory_only":
        raise CodingAgentRouterError(
            "catalog direct_work_policy contrast authority must be advisory_only"
        )
    if direct_policy.get("review_authority") != "advisory_until_operator_verification":
        raise CodingAgentRouterError(
            "catalog direct_work_policy review authority is invalid"
        )
    primary_review_route_exceptions = direct_policy.get("primary_review_route_exceptions", [])
    if (
        not isinstance(primary_review_route_exceptions, list)
        or any(not isinstance(item, str) or not item for item in primary_review_route_exceptions)
        or len(primary_review_route_exceptions) != len(set(primary_review_route_exceptions))
    ):
        raise CodingAgentRouterError(
            "catalog direct_work_policy primary_review_route_exceptions is invalid"
        )
    primary_review_exception_set = set(primary_review_route_exceptions)
    flagged_primary_review_routes = {
        route_id
        for route_id, route in routes.items()
        if route.get("primary_review_authority") is True
    }
    if primary_review_exception_set != flagged_primary_review_routes:
        raise CodingAgentRouterError(
            "catalog primary review authority flags must exactly match primary_review_route_exceptions"
        )
    for route_id in primary_review_exception_set:
        route = routes[route_id]
        task_classes = route.get("task_classes", [])
        if (
            route.get("review_only") is not True
            or route.get("contrast_only") is True
            or not task_classes
            or any(
                catalog["task_classes"][task_class].get("independent_review") is not True
                for task_class in task_classes
            )
        ):
            raise CodingAgentRouterError(
                f"{route_id}: primary review authority requires a review-only route"
            )
        if route.get("critical_eligible") is not True:
            raise CodingAgentRouterError(
                f"{route_id}: primary review authority requires critical_eligible=true"
            )
    required_operator_ownership = {
        "state-inspection",
        "planning",
        "implementation",
        "tests",
        "review",
        "integration",
        "merge",
        "deployment",
        "closeout",
    }
    operator_owns = direct_policy.get("operator_owns")
    if (
        not isinstance(operator_owns, list)
        or set(operator_owns) != required_operator_ownership
        or len(operator_owns) != len(required_operator_ownership)
    ):
        raise CodingAgentRouterError(
            "catalog direct_work_policy operator_owns is incomplete or duplicated"
        )
    if set(routes[controller].get("task_classes", [])) != allowed_route_task_classes:
        raise CodingAgentRouterError(
            "catalog controller route must own every authoritative task class"
        )
    top_contrast_routes = catalog["policy"].get("frontier_model_policy", {}).get(
        "top_contrast_routes"
    )
    if not isinstance(top_contrast_routes, list) or not top_contrast_routes:
        raise CodingAgentRouterError("catalog top_contrast_routes is missing")
    for route_id in top_contrast_routes:
        route = routes.get(route_id)
        if (
            route is None
            or route.get("enabled") is not True
            or route.get("paid_only") is True
            or not route_capabilities_by_id.get(route_id, {}).get(
                "contrast_capable", False
            )
        ):
            raise CodingAgentRouterError(
                f"catalog top contrast route {route_id} is invalid or paid-only"
            )
    paid_contrast_routes = catalog["policy"].get("frontier_model_policy", {}).get(
        "paid_contrast_routes", []
    )
    if not isinstance(paid_contrast_routes, list):
        raise CodingAgentRouterError("catalog paid_contrast_routes is invalid")
    for route_id in paid_contrast_routes:
        route = routes.get(route_id)
        if (
            route is None
            or route.get("enabled") is not True
            or route.get("paid_only") is not True
            or not route_capabilities_by_id.get(route_id, {}).get(
                "contrast_capable", False
            )
        ):
            raise CodingAgentRouterError(
                f"catalog paid contrast route {route_id} is invalid"
            )
    if catalog["policy"].get("paid_routes_require_explicit_authorization") is not True:
        raise CodingAgentRouterError(
            "catalog paid_routes_require_explicit_authorization must be true"
        )
    if (
        catalog["policy"].get("zero_marginal_cost_only") is not True
        or catalog["policy"].get("zero_marginal_cost_only_scope")
        != "automatic-and-legacy-provider-only-routes"
    ):
        raise CodingAgentRouterError(
            "catalog zero-marginal cost scope is invalid"
        )
    explicit_paid_exceptions = catalog["policy"].get(
        "explicit_paid_route_exceptions"
    )
    if explicit_paid_exceptions != paid_contrast_routes:
        raise CodingAgentRouterError(
            "catalog explicit paid route exceptions must equal paid_contrast_routes"
        )
    return {
        "valid": True,
        "catalog_sha256": _canonical_sha256(catalog),
        "model_count": len(catalog["models"]),
        "harness_count": len(catalog["harnesses"]),
        "quota_pool_count": len(catalog["quota_pools"]),
        "route_count": len(catalog["routes"]),
        "enabled_external_route_count": sum(
            1
            for route in catalog["routes"]
            if route.get("enabled") and not route.get("controller")
        ),
    }


def _load_catalog_selection(
    path: Path, source: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    catalog = _read_json_object(
        path,
        label="coding-agent catalog",
        max_bytes=MAX_CATALOG_BYTES,
    )
    validation = _validate_catalog(catalog)
    validation["catalog_source"] = source
    validation["catalog_path"] = str(path)
    return catalog, validation


def _load_catalog() -> tuple[dict[str, Any], dict[str, Any]]:
    return _load_catalog_selection(*_catalog_selection())


def coding_agent_catalog_health() -> dict[str, Any]:
    """Return bounded semantic health for the exact catalog selected by the router."""
    path, source = _catalog_selection()
    try:
        _catalog, validation = _load_catalog_selection(path, source)
    except (OSError, CodingAgentRouterError) as exc:
        return {
            "ready": False,
            "source": source,
            "path": str(path),
            "error_type": type(exc).__name__,
            "error": str(exc)[:512],
        }
    return {
        "ready": True,
        "source": validation["catalog_source"],
        "path": validation["catalog_path"],
        **validation,
    }

def _load_state() -> dict[str, Any]:
    state = _read_json_object(
        _state_path(),
        label="coding-agent router state",
        max_bytes=MAX_STATE_BYTES,
        required=False,
    )
    if not state:
        return {}
    if state.get("schema_version") != 2:
        raise CodingAgentRouterError("router state schema_version must be 2")
    for key in ("catalog", "pools", "routes", "history"):
        if not isinstance(state.get(key, {}), dict):
            raise CodingAgentRouterError(f"router state {key} must be an object")
    for collection in ("pools", "routes"):
        for entry_id, entry in state.get(collection, {}).items():
            if not isinstance(entry_id, str) or not isinstance(entry, dict):
                raise CodingAgentRouterError(
                    f"router state {collection} entries must be named objects"
                )
    return state


def _load_optional_advisory_state() -> tuple[dict[str, Any], str | None]:
    try:
        return _load_state(), None
    except (OSError, CodingAgentRouterError) as exc:
        return {}, type(exc).__name__


def _grok_auth_identity_sha256(marker: dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(
            marker, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
    ).hexdigest()


def _grok_missing_auth_file_identity() -> str:
    return _grok_auth_identity_sha256({"state": "missing"})


def _grok_auth_directory_metadata_marker(
    metadata: os.stat_result,
) -> dict[str, int] | None:
    safe = (
        stat.S_ISDIR(metadata.st_mode)
        and metadata.st_uid == os.getuid()
        and metadata.st_nlink >= 1
        and stat.S_IMODE(metadata.st_mode) & 0o022 == 0
    )
    if not safe:
        return None
    return {
        "device": metadata.st_dev,
        "inode": metadata.st_ino,
        "mode": stat.S_IMODE(metadata.st_mode),
        "uid": metadata.st_uid,
        "gid": metadata.st_gid,
        "nlink": metadata.st_nlink,
    }


def _grok_auth_metadata_identity(metadata: os.stat_result) -> str | None:
    safe = (
        stat.S_ISREG(metadata.st_mode)
        and metadata.st_uid == os.getuid()
        and metadata.st_nlink == 1
        and stat.S_IMODE(metadata.st_mode) & 0o077 == 0
    )
    if not safe:
        return None
    return _grok_auth_identity_sha256(
        {
            "state": "present",
            "device": metadata.st_dev,
            "inode": metadata.st_ino,
            "mode": stat.S_IMODE(metadata.st_mode),
            "uid": metadata.st_uid,
            "nlink": metadata.st_nlink,
            "size": metadata.st_size,
            "mtime_ns": metadata.st_mtime_ns,
            "ctime_ns": metadata.st_ctime_ns,
        }
    )


def _grok_auth_storage_metadata_identity(
    directory_metadata: os.stat_result,
    auth_metadata: os.stat_result,
) -> str | None:
    directory_marker = _grok_auth_directory_metadata_marker(directory_metadata)
    if directory_marker is None:
        return None
    auth_identity = _grok_auth_metadata_identity(auth_metadata)
    if auth_identity is None:
        return None
    return _grok_auth_identity_sha256(
        {
            "state": "present",
            "directory": directory_marker,
            "auth_file_identity_sha256": auth_identity,
        }
    )


def _grok_auth_file_identity(*, home: Path | None = None) -> str | None:
    """Bind readiness to safe non-secret auth path identity metadata."""
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        return None
    base = home or Path.home()
    directory_flags = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
    file_flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    descriptors: list[int] = []

    def directory_identity(metadata: os.stat_result) -> tuple[int, ...]:
        return (
            metadata.st_dev,
            metadata.st_ino,
            metadata.st_mode,
            metadata.st_uid,
            metadata.st_gid,
            metadata.st_nlink,
        )

    def auth_identity(metadata: os.stat_result) -> tuple[int, ...]:
        return (
            metadata.st_dev,
            metadata.st_ino,
            metadata.st_mode,
            metadata.st_uid,
            metadata.st_nlink,
            metadata.st_size,
            metadata.st_mtime_ns,
            metadata.st_ctime_ns,
        )

    try:
        descriptors.append(os.open(str(base), directory_flags))
        home_metadata = os.fstat(descriptors[-1])
        if not stat.S_ISDIR(home_metadata.st_mode) or home_metadata.st_uid != os.getuid():
            return None
        home_fd = descriptors[-1]
        descriptors.append(os.open(".grok", directory_flags, dir_fd=home_fd))
        grok_fd = descriptors[-1]
        grok_before = os.fstat(grok_fd)
        if _grok_auth_directory_metadata_marker(grok_before) is None:
            return None
        try:
            descriptors.append(os.open("auth.json", file_flags, dir_fd=grok_fd))
        except FileNotFoundError:
            grok_after = os.fstat(grok_fd)
            linked_grok = os.stat(".grok", dir_fd=home_fd, follow_symlinks=False)
            if (
                directory_identity(grok_before) != directory_identity(grok_after)
                or directory_identity(grok_after) != directory_identity(linked_grok)
                or _grok_auth_directory_metadata_marker(grok_after) is None
            ):
                return None
            return _grok_missing_auth_file_identity()
        auth_metadata = os.fstat(descriptors[-1])
        grok_after = os.fstat(grok_fd)
        linked_grok = os.stat(".grok", dir_fd=home_fd, follow_symlinks=False)
        linked_auth = os.stat("auth.json", dir_fd=grok_fd, follow_symlinks=False)
        if (
            directory_identity(grok_before) != directory_identity(grok_after)
            or directory_identity(grok_after) != directory_identity(linked_grok)
            or auth_identity(auth_metadata) != auth_identity(linked_auth)
        ):
            return None
        return _grok_auth_storage_metadata_identity(grok_after, auth_metadata)
    except FileNotFoundError:
        return _grok_missing_auth_file_identity()
    except OSError:
        return None
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def _state_catalog_fresh(
    state: dict[str, Any], *, require_grok_auth_identity: bool = True,
) -> bool:
    catalog_state = state.get("catalog", {})
    observed = _parse_time(catalog_state.get("observed_at"))
    if observed is None:
        return False
    age = (_utc_now() - observed).total_seconds()
    if not 0 <= age <= CATALOG_FRESHNESS_SECONDS:
        return False
    if not require_grok_auth_identity:
        # A Codex-only sandbox has no reason to read Grok's private auth
        # directory. Preserve timestamp and catalog identity checks while
        # letting route-specific callers ignore that unrelated credential.
        return True
    providers = catalog_state.get("providers")
    # Freshness is not a structural validator. Preserve malformed-state
    # classification for the normal router validation path, and permit bounded
    # partial probes that intentionally do not report Grok at all. A snapshot
    # that *does* report Grok must be bound to the current auth-file identity.
    if not isinstance(providers, dict):
        return True
    if "grok" not in providers:
        return True
    grok = providers["grok"]
    if not isinstance(grok, dict):
        return True
    stored_identity = grok.get("auth_file_identity_sha256")
    if stored_identity is None:
        return (
            grok.get("authenticated") is False
            and grok.get("entitlement_verified") is False
            and isinstance(grok.get("status"), str)
            and bool(grok["status"])
        )
    current_identity = _grok_auth_file_identity()
    return (
        isinstance(stored_identity, str)
        and len(stored_identity) == 64
        and isinstance(current_identity, str)
        and len(current_identity) == 64
        and stored_identity == current_identity
    )


def _physical_pool_occupancy() -> dict[str, Any]:
    """Observe live agent occupancy without exporting process command lines."""
    try:
        payload = operator._current_user_process_payload()
        if payload.get("returncode") not in (None, 0):
            raise CodingAgentRouterError("process inventory command failed")
        parsed = current_work.parse_processes(payload)
        if (
            parsed.get("truncated") is True
            or parsed.get("errors")
            or parsed.get("coding_agent_argv_partial_count", 0) > 0
        ):
            raise CodingAgentRouterError("process inventory is incomplete")
    except (
        AttributeError,
        CodingAgentRouterError,
        current_work.CurrentWorkProjectionError,
        OSError,
        RuntimeError,
        TypeError,
        ValueError,
    ) as exc:
        return {
            "status": "unavailable",
            "error_type": type(exc).__name__,
            "tracked_provider_pools": sorted(
                current_work.PHYSICAL_CODING_AGENT_PROVIDER_POOLS
            ),
            "provider_pool_sessions": {},
            "provider_pool_lifecycle_sessions": {},
        }
    return {
        "status": "current",
        "observed_at_unix": payload.get("observed_at_unix"),
        "tracked_provider_pools": sorted(
            current_work.PHYSICAL_CODING_AGENT_PROVIDER_POOLS
        ),
        "provider_pool_sessions": parsed["provider_pool_sessions"],
        "provider_pool_lifecycle_sessions": parsed[
            "provider_pool_lifecycle_sessions"
        ],
        "lifecycle_counts": parsed["lifecycle_counts"],
        "strong_identity_count": parsed["strong_identity_count"],
        "identity_partial_count": parsed["identity_partial_count"],
    }


def project_antigravity_gemini_quota(buckets: Any, *, now: datetime) -> dict[str, Any] | None:
    """Use both native Gemini buckets and the reset of the tighter bucket."""
    if not isinstance(buckets, list) or len(buckets) != len(ANTIGRAVITY_GEMINI_WINDOWS):
        return None
    windows = {}
    for bucket in buckets:
        if not isinstance(bucket, dict):
            return None
        bucket_id = bucket.get("id")
        if (not isinstance(bucket_id, str) or bucket_id not in ANTIGRAVITY_GEMINI_WINDOWS
                or bucket_id in windows or bucket.get("window") != ANTIGRAVITY_GEMINI_WINDOWS[bucket_id]):
            return None
        remaining = bucket.get("remaining_fraction")
        reset = _parse_time(bucket.get("reset_time"))
        if (type(remaining) not in (int, float) or not 0 <= remaining <= 1
                or reset is None or reset <= now):
            return None
        windows[bucket_id] = (float(remaining), reset)

    limiting = max(windows, key=lambda bucket_id: (-windows[bucket_id][0], windows[bucket_id][1]))
    remaining, reset = windows[limiting]
    return {
        "buckets": [
            {"id": bucket_id, "window": ANTIGRAVITY_GEMINI_WINDOWS[bucket_id],
             "remaining_fraction": ratio, "reset_time": resets_at.isoformat()}
            for bucket_id, (ratio, resets_at) in sorted(windows.items())
        ],
        "limiting_window": limiting,
        "remaining_ratio": remaining,
        "reset_at": reset.isoformat(),
        "status": "exhausted" if remaining == 0 else "available",
    }


def _antigravity_gemini_observation(
    catalog: dict[str, Any], state: dict[str, Any], *, now: datetime,
) -> dict[str, Any] | None:
    if (state.get("catalog_sha256") != _canonical_sha256(catalog)
            or not _state_catalog_fresh(state, require_grok_auth_identity=False)):
        return None
    providers = state["catalog"].get("providers")
    provider = providers.get("antigravity") if isinstance(providers, dict) else None
    if not isinstance(provider, dict) or provider.get("authenticated") is not True:
        return None
    observation = provider.get("gemini_quota")
    if not isinstance(observation, dict) or observation.get("source") != ANTIGRAVITY_GEMINI_QUOTA_SOURCE:
        return None
    observed_at = _parse_time(observation.get("observed_at"))
    if observed_at is None or not 0 <= (now - observed_at).total_seconds() <= CATALOG_FRESHNESS_SECONDS:
        return None
    quota = project_antigravity_gemini_quota(observation.get("buckets"), now=now)
    if quota is None:
        return None
    return {**quota, "source": ANTIGRAVITY_GEMINI_QUOTA_SOURCE, "observed_at": observed_at.isoformat()}


def _effective_pool(
    pool_id: str,
    catalog: dict[str, Any],
    state: dict[str, Any],
) -> dict[str, Any]:
    static_pool = dict(catalog["quota_pools"][pool_id])
    runtime_pool = state.get("pools", {}).get(pool_id, {})
    if not isinstance(runtime_pool, dict):
        return {**static_pool, "_state_error": "pool state must be an object"}
    unexpected = sorted(set(runtime_pool) - DYNAMIC_POOL_FIELDS)
    if unexpected:
        return {
            **static_pool,
            "_state_error": f"pool state contains forbidden fields: {unexpected}",
        }
    pool = dict(static_pool)
    for field in DYNAMIC_POOL_FIELDS - {"blocked_reason"}:
        if field in runtime_pool:
            pool[field] = runtime_pool[field]
    runtime_blocked_reason = runtime_pool.get("blocked_reason")
    if runtime_blocked_reason is not None:
        if (
            not isinstance(runtime_blocked_reason, str)
            or not runtime_blocked_reason.strip()
        ):
            return {**static_pool, "_state_error": "runtime blocked reason is invalid"}
        pool["runtime_blocked_reason"] = runtime_blocked_reason.strip()
    status = pool.get("status", "unknown")
    if status not in POOL_STATUSES:
        return {**static_pool, "_state_error": "pool status is invalid"}
    for field in DYNAMIC_POOL_TIME_FIELDS:
        if field in runtime_pool and _parse_time(runtime_pool[field]) is None:
            return {**static_pool, "_state_error": f"{field} is not valid RFC3339 time"}
    active_sessions = pool.get("active_sessions", 0)
    if (
        isinstance(active_sessions, bool)
        or not isinstance(active_sessions, int)
        or active_sessions < 0
    ):
        return {**static_pool, "_state_error": "active_sessions is invalid"}
    pool["state_active_sessions"] = active_sessions
    physical = state.get("_physical_pool_occupancy")
    physical_pool_is_tracked = False
    if physical is not None:
        if not isinstance(physical, dict):
            return {
                **static_pool,
                "_state_error": "physical coding-agent occupancy is invalid",
            }
        tracked_pools = physical.get("tracked_provider_pools")
        if (
            not isinstance(tracked_pools, list)
            or any(not isinstance(item, str) or not item for item in tracked_pools)
        ):
            return {
                **static_pool,
                "_state_error": "physical coding-agent tracked pools are invalid",
            }
        physical_pool_is_tracked = pool_id in tracked_pools
    if physical_pool_is_tracked:
        if physical.get("status") != "current":
            return {
                **static_pool,
                "_state_error": "physical coding-agent occupancy is unavailable",
            }
        lifecycle_by_pool = physical.get("provider_pool_lifecycle_sessions", {})
        if not isinstance(lifecycle_by_pool, dict):
            return {
                **static_pool,
                "_state_error": "physical coding-agent occupancy is invalid",
            }
        lifecycle = lifecycle_by_pool.get(
            pool_id, {"active": 0, "protected": 0, "unbound": 0}
        )
        if not isinstance(lifecycle, dict):
            return {
                **static_pool,
                "_state_error": "physical pool lifecycle occupancy is invalid",
            }
        counts: dict[str, int] = {}
        for lifecycle_state in ("active", "protected", "unbound"):
            value = lifecycle.get(lifecycle_state, 0)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                return {
                    **static_pool,
                    "_state_error": "physical pool lifecycle occupancy is invalid",
                }
            counts[lifecycle_state] = value
        observed_physical = sum(counts.values())
        protected_for_admission = counts["protected"]
        active_sessions_source = "advisory-active-max-plus-protected-and-unbound"
        if (
            pool_id == "openai-agentic"
            and protected_for_admission == int(static_pool["max_concurrency"])
            and protected_for_admission > 0
        ):
            # ``max_concurrency`` is a local managed-admission cap for this pool,
            # not a provider-attested maximum. If protected interactive Codex
            # shells alone exactly fill that cap, discount exactly one so they
            # cannot permanently starve managed work. Counts above the cap stay
            # fully conservative rather than widening this exception.
            protected_for_admission -= 1
            active_sessions_source = (
                "advisory-active-max-plus-one-protected-discount-and-unbound"
            )
        effective_active = (
            max(active_sessions, counts["active"])
            + protected_for_admission
            + counts["unbound"]
        )
        pool["observed_physical_sessions"] = observed_physical
        pool["physical_lifecycle_sessions"] = counts
        pool["active_sessions"] = effective_active
        pool["active_sessions_source"] = active_sessions_source
    else:
        pool["active_sessions"] = active_sessions
        pool["active_sessions_source"] = "advisory-state-only"
    used_tasks = pool.get("used_tasks")
    if used_tasks is not None and (
        isinstance(used_tasks, bool)
        or not isinstance(used_tasks, int)
        or used_tasks < 0
    ):
        return {**static_pool, "_state_error": "used_tasks is invalid"}
    remaining = pool.get("remaining_ratio")
    if remaining is not None and (
        isinstance(remaining, bool)
        or not isinstance(remaining, (int, float))
        or not math.isfinite(float(remaining))
        or not 0 <= float(remaining) <= 1
    ):
        return {**static_pool, "_state_error": "remaining_ratio is invalid"}
    boundary = _parse_time(
        pool.get("reset_at") if status == "exhausted" else pool.get("cooldown_until")
    )
    if (
        status in {"exhausted", "cooldown"}
        and boundary is not None
        and boundary <= _utc_now()
    ):
        status = "unknown"
    # A reset ends the observation, it does not replenish observed credit.
    # Do not silently relax a block or a cooldown when dropping stale ratios.
    now = _utc_now()
    reset = _parse_time(pool.get("reset_at"))
    verified = _parse_time(pool.get("verified_at"))
    ttl = min(CATALOG_FRESHNESS_SECONDS, int(pool.get("freshness_seconds", CATALOG_FRESHNESS_SECONDS)))
    if ((reset is not None and reset <= now)
            or (verified is not None and not 0 <= (now - verified).total_seconds() <= ttl)):
        pool.pop("remaining_ratio", None)
        if status != "exhausted":
            pool.pop("reset_at", None)
        if status in {"available", "constrained"}:
            status = "unknown"
    if pool_id in CLAUDE_EVENT_POOLS and status not in {"exhausted", "blocked", "cooldown"}:
        # Every use re-checks the evidence behind the ratio, not only its age.
        defect = _claude_measurement_defect(pool_id, state)
        if defect is not None:
            pool.pop("remaining_ratio", None)
            pool.pop("reset_at", None)
            if status in {"available", "constrained"}:
                status = "unknown"
            pool["_quota_defect"] = defect
    if pool_id == "antigravity-gemini" and status not in {"exhausted", "blocked", "cooldown"}:
        observation = _antigravity_gemini_observation(catalog, state, now=now)
        if observation is None:
            for field in ("remaining_ratio", "reset_at", "verified_at"):
                pool.pop(field, None)
            status = "unknown"
            pool["_quota_defect"] = "no_current_gemini_usage"
        else:
            for field in ("remaining_ratio", "reset_at"):
                pool[field] = observation[field]
            pool["verified_at"] = observation["observed_at"]
            pool["_quota_observation"] = observation
            status = observation["status"]
    pool["status"] = status
    return pool


def _claude_read_only_review_route(route: dict[str, Any]) -> bool:
    return (
        route.get("harness") == "claude"
        and route.get("review_only") is True
        and _route_uses_plan_mode(route)
    )


def _claude_cost_defect(route: dict[str, Any], state: dict[str, Any]) -> str | None:
    """Say why a local Claude route could cost extra; an unknown quota never does."""
    if route.get("harness") != "claude":
        return None
    if route.get("paid_only") is True:
        return "route bills paid usage credits"
    review_only = _claude_read_only_review_route(route)
    defect = _claude_account_cost_defect(state, review_only=review_only)
    if defect is not None or review_only:
        return defect
    if CLAUDE_EXACT_MODEL_RE.fullmatch(_configured_model_arg(route) or "") is None:
        return "route names a model alias instead of an exact model"
    return None


def _claude_review_pool_denied(pool_id: str, catalog: dict[str, Any], state: dict[str, Any]) -> bool:
    pool = _effective_pool(pool_id, catalog, state)
    return bool(pool.get("blocked_reason") or pool.get("status") in {"exhausted", "blocked", "cooldown"})


def _claude_account_cost_defect(
    state: dict[str, Any], *, review_only: bool = False,
) -> str | None:
    """Say why the signed-in account could be billed beyond its plan."""
    probed = state.get("catalog")
    providers = probed.get("providers") if isinstance(probed, dict) else None
    claude = providers.get("claude") if isinstance(providers, dict) else None
    auth = claude.get("auth") if isinstance(claude, dict) else None
    if (review_only and isinstance(auth, dict)
            and auth.get("logged_in") is True
            and auth.get("auth_method") == "oauth_token"
            and auth.get("subscription_type") in (None, "pro", "max")
            and isinstance(auth.get("dedicated_owner_cost_binding_sha256"), str)):
        try:
            from grabowski_coding_agent_router_cli import claude_dedicated_cost_binding
            if (claude_dedicated_cost_binding()
                    == auth["dedicated_owner_cost_binding_sha256"]):
                return None
        except Exception:
            pass
    if (
        not isinstance(auth, dict)
        or auth.get("logged_in") is not True
        or auth.get("auth_method") != "claude.ai"
        or auth.get("subscription_type") not in {"pro", "max"}
    ):
        return "subscription login is not proven"
    if auth.get("usage_credits_off_confirmed") is not True:
        return "usage credits are not confirmed off for this account"
    return None


def _claude_billing_override(names: Any) -> str | None:
    """Name the first variable that can select another login, provider or model."""
    found = sorted(
        str(name) for name in names
        if name == "CLAUDE_CONFIG_DIR" or str(name).startswith(CLAUDE_BILLING_ENV_PREFIXES)
    )
    return f"{found[0]} overrides the subscription login" if found else None


def _claude_settings_cost_defect(path: Path) -> str | None:
    """Check one Claude settings file for another login; never report its values."""
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_CLAUDE_SETTINGS_BYTES + 1)
        settings = json.loads(raw) if len(raw) <= MAX_CLAUDE_SETTINGS_BYTES else None
    except (FileNotFoundError, NotADirectoryError):
        return None
    except (OSError, ValueError, RecursionError):
        return "Claude settings are not readable"
    environment = settings.get("env", {}) if isinstance(settings, dict) else None
    if not isinstance(environment, dict):
        return "Claude settings are not readable"
    if settings.get("fastMode", False) is not False:
        return "fast mode bills usage credits"
    if "apiKeyHelper" in settings:
        return "apiKeyHelper overrides the subscription login"
    return _claude_billing_override(environment)


def _claude_config_cost_defect(cwd: str | None) -> str | None:
    """Check persisted choices that `claude auth status` does not report.

    A print-mode run applies project settings without a trust dialog. The local
    file belongs to the repository root, for a worktree to the main checkout.
    """
    root = Path(os.environ.get(CLAUDE_AUTH_ROOT_ENV, str(operator.HOME / ".claude")))
    if cwd is None or not Path(cwd).is_absolute() or not root.is_absolute():
        return "Claude settings locations are not known"
    if (operator.HOME / ".config" / "anthropic").exists():
        return "an Anthropic profile can replace the subscription login"
    if CLAUDE_MANAGED_SETTINGS_ROOT.exists():
        return "managed Claude settings are not checked"
    # A task uses the login of the home folder even where reviews use another root.
    folders = [root, operator.HOME / ".claude"]
    try:
        start = Path(cwd).resolve()
        for folder in (start, *start.parents):
            folders.append(folder / ".claude")
            pointer = folder / ".git"
            if pointer.is_file():
                gitdir = folder / pointer.read_text(encoding="utf-8").removeprefix("gitdir:").strip()
                common = gitdir / "commondir"
                if common.is_file():
                    shared = gitdir / common.read_text(encoding="utf-8").strip()
                    folders.append(shared.resolve().parent / ".claude")
    except (OSError, ValueError, RuntimeError):
        return "Claude settings are not readable"
    return next(filter(None, (
        _claude_settings_cost_defect(folder / name)
        for folder in folders for name in ("settings.json", "settings.local.json")
    )), None)


def _claude_login_cost_defect(
    routes: list[dict[str, Any]], *, review: bool = False
) -> str | None:
    """Repeat the login check for the account that would run now.

    The probed state can be an hour old, and the account can change in between.
    Reading the sign-in status starts no model.
    """
    try:
        from grabowski_coding_agent_router_cli import claude_current_auth

        auth = claude_current_auth(review=review)
    except Exception:
        return "current Claude login is not observable"
    current = {"catalog": {"providers": {"claude": {"auth": auth}}}}
    return next(filter(None, (_claude_cost_defect(route, current) for route in routes)), None)


def claude_review_cost_defect(command: list[str], cwd: str) -> str | None:
    """Recheck the bound login, costs and candidate admission just before launch."""
    catalog, validation = _load_catalog()
    routes = [
        route for route in catalog["routes"]
        if route.get("harness") == "claude" and route.get("enabled") is True
        and _route_prefix_matches_command(command, route.get("argv_prefix"))
    ]
    if not routes:
        return "no enabled catalog route matches this review"
    if any(_unqualified_claude_review(route, catalog) for route in routes):
        if len(routes) != 1:
            return "ambiguous qualification route"
        state, status, _ = _current_contrast_state(catalog, validation, require_grok_auth_identity=False)
        if state is None:
            return f"qualification requires a current catalog: {status}"
        route = routes[0]
        available, reason = _route_available(route, catalog, state)
        if not available:
            return reason
        if defect := _claude_cost_defect(route, state):
            return defect
        for pool_id in _route_quota_pools(route, catalog):
            allowed, _, _, execution = _pool_gate(pool_id, catalog, state, critical=False)
            if not (allowed and execution):
                return "qualification pool admission denied"
    else:
        state = _load_state()
    if any(
        _paid_overage_possible(pool_id, state)
        for route in routes for pool_id in _route_quota_pools(route, catalog)
    ):
        return "provider did not exclude paid overage"
    # Never permit a directly launched review to bypass a known quota denial.
    for route in routes:
        for pool_id in _route_quota_pools(route, catalog):
            if _claude_review_pool_denied(pool_id, catalog, state):
                return "review pool is exhausted or blocked"
    try:
        from grabowski_agent_sandbox import claude_headless_settings_path
        dedicated = claude_headless_settings_path() is not None
    except Exception:
        return "Claude dedicated login selection is unavailable"
    if dedicated:
        # The existing periodic catalog probe has observed firstParty OAuth
        # on this exact generation. Its owner still controls provider billing.
        # Do not make a second provider auth/billing call for each review.
        if (state.get("catalog_sha256") != validation["catalog_sha256"]
                or not _state_catalog_fresh(state, require_grok_auth_identity=False)):
            return "dedicated review requires current bound catalog observation"
        if not all(_claude_read_only_review_route(route) for route in routes):
            return "dedicated token is permitted only for read-only review"
        for route in routes:
            defect = _claude_cost_defect(route, state)
            if defect is not None:
                return defect
        # Existing project config may still be visible in the RO workspace;
        # preserve the local override guard until the native sandbox excludes it.
        return _claude_config_cost_defect(cwd)
    return _claude_config_cost_defect(cwd) or _claude_login_cost_defect(routes, review=True)


def claude_message_cost_defect(environment: dict[str, str]) -> str | None:
    """Say why a message to a cloud session could cost extra.

    The message starts no local model, but the session it reaches runs on the
    account that is signed in here.
    """
    if _paid_overage_possible("claude-pro", _load_state()):
        return "provider did not exclude paid overage"
    defect = _claude_billing_override(environment) or _claude_config_cost_defect(
        str(operator.HOME)
    )
    if defect is not None:
        return defect
    try:
        from grabowski_coding_agent_router_cli import claude_current_auth

        auth = claude_current_auth(review=False)
    except Exception:
        return "current Claude login is not observable"
    return _claude_account_cost_defect({"catalog": {"providers": {"claude": {"auth": auth}}}})


def _claude_launch_cost_defect(extra_argv: list[str], cwd: str | None) -> str | None:
    """Check what a transient user unit really inherits and what follows the route prefix.

    Units started by systemd-run take the user manager's environment, not ours.
    Only variable names are inspected; values never leave this function.
    """
    for item in extra_argv:
        if item == "--":
            break
        if item.split("=", 1)[0] in CLAUDE_COST_OPTIONS:
            return f"{item.split('=', 1)[0]} can change the billed model or login"
    try:
        shown = operator._run(
            ["systemctl", "--user", "show-environment"], cwd=operator.HOME,
            timeout_seconds=5, max_output_bytes=256 * 1024,
        )
    except (OSError, RuntimeError, ValueError):
        return "launch environment is not observable"
    if (
        shown.get("returncode") != 0 or shown.get("timed_out") is True
        or shown.get("stdout_truncated") is True
    ):
        return "launch environment is not observable"
    names = {line.split("=", 1)[0] for line in str(shown.get("stdout", "")).splitlines()}
    return _claude_billing_override(names) or _claude_config_cost_defect(cwd)


def _pool_gate(
    pool_id: str,
    catalog: dict[str, Any],
    state: dict[str, Any],
    *,
    critical: bool,
) -> tuple[bool, list[str], float, bool]:
    if pool_id == "openrouter-ox-alpha-preview":
        return False, ["retired Ox Alpha preview pool"], 0.0, False
    pool = _effective_pool(pool_id, catalog, state)
    reasons: list[str] = []
    execution_eligible = True
    if pool.get("_state_error"):
        return False, [f"invalid pool state: {pool['_state_error']}"], 0.0, False
    marginal_cost = pool.get("marginal_cost_usd")
    if (
        isinstance(marginal_cost, bool)
        or not isinstance(marginal_cost, (int, float))
        or float(marginal_cost) != 0
    ):
        return False, ["cost is unknown or non-zero"], 0.0, False
    if pool.get("payg_fallback_allowed") is not False:
        return False, ["PAYG fallback is not forbidden"], 0.0, False
    # A signed-in account or a metered API with a zero nominal price
    # does not establish a free entitlement, even with ample quota.
    mode = pool.get("cost_mode")
    if mode not in ("subscription_included", "temporary-free-account", "local-compute"):
        return False, ["no verified zero-cost billing mode"], 0.0, False
    if pool_id == "grok-com" and mode != "subscription_included":
        return False, ["Grok requires subscription-included billing"], 0.0, False
    if mode != "subscription_included" and (
        pool.get("automatic_overage", False) is not False
        or pool.get("credits_allowed", False) is not False
    ):
        return False, ["overage or purchased credits not excluded"], 0.0, False
    if mode == "subscription_included":
        if pool.get("automatic_overage") is not False:
            return False, ["automatic subscription overage is not forbidden"], 0.0, False
        if pool.get("credits_allowed") is not False:
            return False, ["purchased subscription credits are not forbidden"], 0.0, False
    if pool.get("blocked_reason"):
        return False, [str(pool["blocked_reason"])], 0.0, False
    if pool.get("runtime_blocked_reason"):
        return False, [str(pool["runtime_blocked_reason"])], 0.0, False
    if pool.get("owner_enabled") is False:
        return False, ["owner disabled this pool"], 0.0, False
    if pool.get("status") in {"blocked", "exhausted", "cooldown"}:
        return False, [f"pool status {pool.get('status')}"], 0.0, False
    if _paid_overage_possible(pool_id, state):
        return False, ["provider did not exclude paid overage"], 0.0, False
    if pool["active_sessions"] >= int(pool.get("max_concurrency", 1)):
        return False, ["pool concurrency is saturated"], 0.0, False
    if mode == "temporary-free-account":
        verified = _parse_time(pool.get("verified_at"))
        freshness = int(pool.get("freshness_seconds", 86400))
        age = (_utc_now() - verified).total_seconds() if verified is not None else None
        if age is None or not 0 <= age <= freshness:
            return (
                False,
                ["temporary-free evidence is stale or future-dated"],
                0.0,
                False,
            )
    remaining = pool.get("remaining_ratio")
    if (
        isinstance(remaining, (int, float))
        and not isinstance(remaining, bool)
        and 0 <= float(remaining) <= 1
    ):
        floor = float(pool.get("reserve_floor", 0))
        if float(remaining) <= floor and not critical:
            return False, [f"reserve floor reached ({floor:.2f})"], 0.0, False
        reasons.append(f"remaining={float(remaining):.2f}")
        return True, reasons, 1.0 - float(remaining), execution_eligible
    reasons.append("quota is opaque")
    if pool.get("unknown_execution") == "advisory-only":
        execution_eligible = False
    return True, reasons, 0.55, execution_eligible


def _configured_model_arg(route: dict[str, Any]) -> str | None:
    argv = route.get("argv_prefix", [])
    if not isinstance(argv, list):
        return None
    for index, item in enumerate(argv[:-1]):
        if item in {"--model", "-m"}:
            return str(argv[index + 1])
    return None


def _claude_subscription_route_authenticated(auth: dict[str, Any]) -> bool:
    if auth.get("logged_in") is not True:
        return False
    auth_method = auth.get("auth_method")
    subscription_type = auth.get("subscription_type")
    if auth_method == "claude.ai":
        return subscription_type in CLAUDE_PLAN_TYPES
    if auth_method == "oauth_token":
        return subscription_type is None or subscription_type in CLAUDE_PLAN_TYPES
    return False


def _review_inventory(provider: Any) -> dict[str, Any]:
    """Never advertise expired reused inventory as a current model observation."""
    inventory = provider.get("review_model_inventory") if isinstance(provider, dict) else None
    if not isinstance(inventory, dict):
        return {"status": "unverified"}
    # A legacy, pre-cache probe is a full observation bounded by the existing
    # one-hour catalog freshness. New timed inventories have their own age.
    if inventory.get("status") == "observed" and any(
        field in inventory for field in (
            "inventory_observed_at", "inventory_reused", "account_binding_sha256",
        )
    ):
        from grabowski_codex_preflight import reusable_model_inventory

        if not reusable_model_inventory(inventory, inventory.get("account_binding_sha256")):
            return {"status": "unavailable", "reason": "model_inventory_stale_or_unbound",
                    "models": {}, "unconfigured_models": []}
    return inventory


def _unqualified_claude_review(route: dict[str, Any], catalog: dict[str, Any]) -> bool:
    verified = catalog.get("quota_pools", {}).get("claude-pro", {}).get("included_models_live_verified", [])
    return (route.get("harness") == "claude" and route.get("review_only") is True
            and route.get("paid_only") is not True and route.get("quota_pools") == ["claude-pro"]
            and (not isinstance(verified, list) or route.get("model") not in verified))


def _bound_claude_qualification(route: dict[str, Any], state: dict[str, Any]) -> bool:
    """Role evidence never replaces live picker, cost, pool or execution checks."""
    record = state.get("routes", {}).get(route.get("id"))
    proof = record.get("review_qualification") if isinstance(record, dict) else None
    if not isinstance(proof, dict) or not _claude_read_only_review_route(route):
        return False
    inventory = _review_inventory(state.get("catalog", {}).get("providers", {}).get("claude"))
    binding = inventory.get("account_binding_sha256")
    model = _configured_model_arg(route)
    models = inventory.get("models")
    efforts = models.get(model) if isinstance(models, dict) else None
    receipt = proof.get("receipt_sha256")
    return (inventory.get("status") == "observed" and isinstance(binding, str)
            and isinstance(inventory.get("cli_version"), str)
            and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", inventory["cli_version"]) is not None
            # The probe invalidates cached inventories on a client change.
            # The receipt records the original version, not a version pin.
            and proof.get("account_binding_sha256") == binding
            and proof.get("route_sha256") == _canonical_sha256(route)
            and proof.get("model") == model and isinstance(efforts, list)
            and route.get("effort") in efforts and isinstance(receipt, str)
            and re.fullmatch(r"[a-f0-9]{64}", receipt) is not None)


def _route_available(
    route: dict[str, Any],
    catalog: dict[str, Any],
    state: dict[str, Any],
) -> tuple[bool, str]:
    harness = route["harness"]
    if harness == "claude-code-cloud":
        return False, CLOUD_ROUTE_REASON
    live_catalog = state.get("catalog", {})
    harness_state = live_catalog.get("harnesses", {}).get(harness, {})
    if harness_state.get("available") is not True:
        return False, "harness is unavailable"
    providers = live_catalog.get("providers", {})
    model_id = route["model"]
    model_arg = _configured_model_arg(route)
    if harness == "codex" and model_id not in providers.get("codex", {}).get(
        "models", []
    ):
        return False, "Codex model is absent"
    if harness == "codex" and route.get("requires_live_model_inventory") is True:
        inventory = _review_inventory(providers.get("codex"))
        if (
            not isinstance(inventory, dict)
            or inventory.get("status") != "observed"
            or inventory.get("remote_usage_authenticated") is not True
        ):
            return False, "Codex route requires authenticated live model inventory"
        observed = inventory.get("models")
        efforts = observed.get(model_id) if isinstance(observed, dict) else None
        if (
            model_arg != model_id
            or not isinstance(efforts, list)
            or route.get("effort") not in efforts
        ):
            return False, "Codex model or effort is absent from authenticated inventory"
    if harness == "codex" and route.get("review_only") is True:
        inventory = _review_inventory(providers.get("codex"))
        if isinstance(inventory, dict) and inventory.get("status") == "unavailable":
            if inventory.get("reason") in {
                "chatgpt_auth_unavailable", "provider_auth_mismatch",
                "workspace_identity_unavailable", "credential_workspace_mismatch",
                "remote_usage_unavailable", "remote_usage_denied", "remote_quota_exhausted",
            } or inventory.get("rpc_error_kind") in {
                "credential_rejected", "provider_auth_rejected", "provider_rate_limited",
            }:
                return False, "Codex dedicated reviewer authentication or usage is unavailable"
        if isinstance(inventory, dict) and inventory.get("status") == "observed":
            observed = inventory.get("models")
            if not isinstance(observed, dict) or model_arg != model_id or model_id not in observed:
                return False, "Codex exact reviewer model is absent from observed inventory"
            efforts = observed[model_id]
            if not isinstance(efforts, list) or route.get("effort") not in efforts:
                return False, "Codex reviewer effort is absent from observed inventory"
    if harness == "claude":
        auth = providers.get("claude", {}).get("auth", {})
        if not _claude_subscription_route_authenticated(auth):
            return False, "Claude plan authentication is unavailable"
    if harness == "antigravity":
        antigravity = providers.get("antigravity")
        if not isinstance(antigravity, dict) or antigravity.get("authenticated") is not True:
            return False, "Antigravity authenticated metadata is unavailable"
        observed_models = antigravity.get("models")
        if not isinstance(observed_models, list) or model_id not in observed_models:
            return False, "Antigravity model is absent"
        observed_model_args = antigravity.get("model_args")
        if not isinstance(observed_model_args, list):
            return False, "Antigravity route model identity is unverified"
        if model_arg not in observed_model_args:
            return False, "Antigravity route model is absent"
    if harness == "opencode":
        opencode = providers.get("opencode", {})
        quota_pools = route.get("quota_pools", [])
        if (
            isinstance(quota_pools, list)
            and "opencode-free" in quota_pools
            and opencode.get("free_model_verified") is not True
        ):
            return False, "OpenCode free model entitlement is unverified"
        if model_arg not in opencode.get("models", []):
            return False, "OpenCode model is absent"
    if harness == "openhands":
        openhands = providers.get("openhands", {})
        if openhands.get("authenticated") is not True:
            return False, "OpenHands authenticated model is unavailable"
        if openhands.get("approval_mode") != "always-approve":
            return False, "OpenHands always-approve contract is unavailable"
    if harness == "grok":
        grok = providers.get("grok", {})
        if not isinstance(grok, dict) or grok.get("logged_in") is not True:
            return False, "Grok authentication is unavailable"
        binding = grok.get("account_binding_sha256")
        if (
            grok.get("entitlement_verified") is not True
            or grok.get("subscription_tier") != "SuperGrok"
            or grok.get("auth_status") != "valid"
            or not isinstance(binding, str)
            or re.fullmatch(r"[0-9a-f]{64}", binding) is None
        ):
            return False, "Grok SuperGrok entitlement is unverified"
        expires_at = grok.get("entitlement_expires_at_unix")
        if (
            type(expires_at) is not int
            or expires_at <= _utc_now().timestamp() + GROK_AUTH_EXPIRY_MARGIN_SECONDS
        ):
            return False, "Grok entitlement expiry is missing or no longer current"
        models = grok.get("models")
        if model_arg != model_id or not isinstance(models, list) or model_arg not in models:
            return False, "Grok model is absent"
    if (
        harness == "jules"
        and providers.get("jules", {}).get("authenticated") is not True
    ):
        return False, "Jules authentication is unavailable"
    if (
        harness == "cline"
        and providers.get("cline", {})
        .get("config", {})
        .get("free_entitlement_verified")
        is not True
    ):
        return False, "Cline free entitlement is unverified"
    if harness in {"qwen-code", "aider", "goose"}:
        local_names = providers.get("ollama", {}).get("models", [])
        expected = {
            "qwen2.5-coder-14b": "qwen2.5-coder:14b",
            "qwen2.5-coder-7b-32k": "qwen2.5-coder-32k:7b",
            "qwen2.5-coder-7b": "qwen2.5-coder:7b",
        }.get(model_id)
        if expected is not None and expected not in local_names:
            return False, "local model is absent"
    if harness == "codex" and route.get("review_only") is True:
        inventory = _review_inventory(providers.get("codex"))
        if not isinstance(inventory, dict) or inventory.get("status") != "observed":
            return True, "configured Codex reviewer fallback; exact pre-inference preflight required"
        return True, "exact reviewer model and effort observed in authenticated Codex inventory"
    if harness == "claude":
        if route.get("review_only") is True and route.get("paid_only") is not True:
            inventory = _review_inventory(providers.get("claude"))
            if _unqualified_claude_review(route, catalog):
                models = inventory.get("models")
                efforts = models.get(model_arg) if isinstance(models, dict) else None
                if (inventory.get("status") != "observed" or not isinstance(efforts, list)
                        or not isinstance(model_arg, str) or model_arg != model_id.replace(".", "-")
                        or route.get("effort") not in efforts or not _route_uses_plan_mode(route)):
                    return False, "qualification requires an exact local reviewer and effort"
                if _bound_claude_qualification(route, state):
                    return True, "exact reviewer qualified on this subscription"
                return True, "explicit review qualification only"
            if isinstance(inventory, dict) and inventory.get("status") == "observed":
                aliases = inventory.get("aliases", {})
                pending = inventory.get("qualification_required", [])
                if isinstance(aliases, dict) and isinstance(pending, list):
                    for family in ("opus", "sonnet"):
                        if isinstance(model_arg, str) and model_arg.startswith("claude-" + family + "-"):
                            newest = aliases.get(family)
                            if newest != model_arg or newest in pending:
                                return True, "configured exact Claude reviewer fallback; current family picker requires qualification"
                            return True, "Claude family picker matches configured exact reviewer; execution entitlement remains unverified"
            return True, "configured exact Claude reviewer fallback; current family picker unavailable"
        return True, "Claude subscription authenticated; exact model execution not established by probe"
    return True, "live catalog route is available"


def _bounded_number(value: Any, *, default: float = 0.0) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    numeric = float(value)
    return numeric if math.isfinite(numeric) else default


def _scoped_route_history(
    route_id: str,
    task_class: str,
    state: dict[str, Any],
    *,
    comparison_scope: str = "route-and-task-class",
) -> tuple[dict[str, Any], str]:
    route_state = state.get("routes", {}).get(route_id, {})
    if comparison_scope != "route-and-task-class":
        return {}, "unsupported-comparison-scope"
    if not isinstance(route_state, dict):
        return {}, "route+task-class"
    by_task = route_state.get("by_task_class", {})
    if isinstance(by_task, dict) and isinstance(by_task.get(task_class), dict):
        return by_task[task_class], "route+task-class"
    return {}, "route+task-class"


def _outcome_adjustment(
    route_id: str,
    task_class: str,
    state: dict[str, Any],
    learning: dict[str, Any],
) -> tuple[float, list[str]]:
    history, scope = _scoped_route_history(
        route_id,
        task_class,
        state,
        comparison_scope=str(
            learning.get("comparison_scope", "route-and-task-class")
        ),
    )
    runs = history.get("runs", 0)
    if isinstance(runs, bool) or not isinstance(runs, int) or runs < 0:
        return 0.0, []
    minimum = int(learning.get("minimum_comparable_runs", 5))
    if runs < minimum:
        if runs:
            return 0.0, [f"learning pending {runs}/{minimum} comparable runs ({scope})"]
        return 0.0, []

    first_pass = history.get("first_pass_successes", history.get("successes", 0))
    failures = history.get("failures")
    if (
        failures is None
        and isinstance(first_pass, int)
        and not isinstance(first_pass, bool)
    ):
        failures = runs - first_pass
    if (
        not all(
            isinstance(value, int) and not isinstance(value, bool) and value >= 0
            for value in (first_pass, failures)
        )
        or first_pass + failures != runs
    ):
        return 0.0, ["outcome history rejected: inconsistent counters"]
    prior_strength = max(
        0.0, _bounded_number(learning.get("prior_strength"), default=8.0)
    )
    posterior = (first_pass + 0.5 * prior_strength) / (runs + prior_strength)
    full_at = max(minimum, int(learning.get("confidence_full_at_runs", 20)))
    confidence = min(1.0, (runs - minimum + 1) / max(1, full_at - minimum + 1))
    positive_cap = _bounded_number(
        learning.get("max_positive_adjustment"), default=10.0
    )
    negative_cap = _bounded_number(
        learning.get("max_negative_adjustment"), default=14.0
    )
    signed_cap = positive_cap if posterior >= 0.5 else negative_cap
    adjustment = (posterior - 0.5) * 2 * signed_cap * confidence
    reasons = [
        f"evidenced outcome posterior {posterior:.2f}",
        f"learning confidence {confidence:.2f} from {runs} runs ({scope})",
    ]

    average_rework = _bounded_number(history.get("average_rework_minutes"))
    if average_rework <= 0 and runs:
        average_rework = _bounded_number(history.get("rework_minutes_total")) / runs
    if average_rework > 0:
        penalty = (
            min(
                _bounded_number(learning.get("max_rework_penalty"), default=8.0),
                average_rework / 10.0,
            )
            * confidence
        )
        adjustment -= penalty
        reasons.append(f"rework penalty -{penalty:.2f} ({average_rework:.1f}m average)")

    for key, policy_key, label in (
        ("false_claims", "max_false_claim_penalty", "false-claim"),
        ("scope_violations", "max_scope_penalty", "scope"),
        ("rollbacks", "max_rollback_penalty", "rollback"),
    ):
        count = history.get(key, 0)
        if isinstance(count, int) and not isinstance(count, bool) and count > 0:
            cap = _bounded_number(learning.get(policy_key), default=8.0)
            penalty = min(cap, cap * count / runs) * confidence
            adjustment -= penalty
            reasons.append(f"{label} penalty -{penalty:.2f}")
    return adjustment, reasons


def _harness_quality(route: dict[str, Any], catalog: dict[str, Any]) -> float:
    explicit = route.get("harness_quality")
    if isinstance(explicit, (int, float)) and not isinstance(explicit, bool):
        return float(explicit)
    harness = catalog["harnesses"][route["harness"]]
    return float(
        5
        + 2 * bool(harness.get("structured_output"))
        + bool(harness.get("isolated_worktree"))
        + bool(harness.get("plan_mode"))
    )


def _route_quota_pools(
    route: dict[str, Any],
    catalog: dict[str, Any],
) -> list[str]:
    """Expand declared pools to their full parent chain, preserving first use."""
    expanded: list[str] = []
    seen: set[str] = set()
    for pool_id in route["quota_pools"]:
        current: str | None = pool_id
        while current is not None:
            if current not in seen:
                expanded.append(current)
                seen.add(current)
            current = catalog["quota_pools"][current].get("parent_pool")
    return expanded


def _score_route(
    route: dict[str, Any],
    task_class: str,
    catalog: dict[str, Any],
    state: dict[str, Any],
    *,
    changed_files: int,
    duration_minutes: int,
    novelty: str,
    risk_flags: list[str],
    latency_priority: bool,
    reviewer: bool,
    previous_group: str | None,
    previous_provider: str | None,
    capabilities: dict[str, Any] | None = None,
    allow_paid: bool = False,
) -> tuple[float | None, float, float, list[str], list[str], bool]:
    reasons: list[str] = []
    if capabilities is None:
        capabilities = _route_capabilities(route, catalog)
    if route.get("enabled") is not True or route.get("controller") is True:
        return None, 0.0, 0.0, reasons, ["disabled or controller route"], False
    if _unqualified_claude_review(route, catalog):
        return None, 0.0, 0.0, reasons, ["explicit review qualification only"], False
    if route.get("session_bound") is True:
        return None, 0.0, 0.0, reasons, ["session-bound route is executed by its own cloud session and never dispatched"], False
    if route.get("paid_only") is True and not allow_paid:
        return None, 0.0, 0.0, reasons, ["paid-only route requires explicit paid authorization"], False
    available, availability_reason = _route_available(route, catalog, state)
    if not available:
        return None, 0.0, 0.0, reasons, [availability_reason], False
    reasons.append(availability_reason)
    if task_class not in route.get("task_classes", []):
        return None, 0.0, 0.0, reasons, ["task class is outside route affinity"], False
    escalation_flags = {"security-sensitive", "high-risk", "prior-attempt-failed"}
    if (
        route.get("escalation_only") is True
        and task_class not in {"critical-review", "security-review"}
        and escalation_flags.isdisjoint(risk_flags)
    ):
        return (
            None,
            0.0,
            0.0,
            reasons,
            ["escalation route lacks an escalation trigger"],
            False,
        )
    blocked_risk_flags = sorted(
        set(route.get("forbidden_risk_flags", [])).intersection(risk_flags)
    )
    if blocked_risk_flags:
        return (
            None,
            0.0,
            0.0,
            reasons,
            [
                "route forbids sensitive risk flags: "
                + ", ".join(blocked_risk_flags)
            ],
            False,
        )
    required_any_risk_flags = set(route.get("required_any_risk_flags", []))
    if required_any_risk_flags and not required_any_risk_flags.intersection(risk_flags):
        return (
            None,
            0.0,
            0.0,
            reasons,
            [
                "route requires explicit safe-context risk flag: "
                + ", ".join(sorted(required_any_risk_flags))
            ],
            False,
        )
    task = catalog["task_classes"][task_class]
    model = catalog["models"][route["model"]]
    quality = model["quality"]
    primary_dimension = task["primary"]
    quality_floor_failed = quality[primary_dimension] < int(task["minimum"])
    if quality_floor_failed and route.get("experimental_quality_floor_bypass") is not True:
        return (
            None,
            0.0,
            0.0,
            reasons,
            [f"quality floor failed for {primary_dimension}"],
            False,
        )
    if quality_floor_failed:
        reasons.append(
            f"quality floor bypassed for {primary_dimension} by explicit experimental route policy; quality prior unchanged"
        )
    critical_eligible = (
        route.get("critical_eligible") is True or route.get("tier") == "critical"
    )
    if task.get("critical") and not critical_eligible:
        return (
            None,
            0.0,
            0.0,
            reasons,
            ["critical task requires an explicitly critical-eligible route"],
            False,
        )
    if reviewer and not capabilities["review_capable"]:
        return None, 0.0, 0.0, reasons, ["route is not reviewer-capable"], False
    if not reviewer and not capabilities["contrast_capable"]:
        return None, 0.0, 0.0, reasons, ["route is not contrast-capable"], False
    if duration_minutes < int(route.get("min_duration_minutes", 0)):
        return None, 0.0, 0.0, reasons, ["delegation overhead exceeds task size"], False
    if latency_priority and route.get("remote"):
        return (
            None,
            0.0,
            0.0,
            reasons,
            ["remote asynchronous route conflicts with latency priority"],
            False,
        )
    if (
        reviewer
        and previous_group
        and route.get("independence_group") == previous_group
    ):
        return (
            None,
            0.0,
            0.0,
            reasons,
            ["reviewer shares the primary model lineage"],
            False,
        )
    if (
        reviewer
        and previous_provider
        and model.get("provider_family") == previous_provider
    ):
        return (
            None,
            0.0,
            0.0,
            reasons,
            ["reviewer shares the primary provider family"],
            False,
        )

    scarcity = 0.0
    execution_eligible = True
    for pool_id in _route_quota_pools(route, catalog):
        allowed, pool_reasons, pool_scarcity, pool_execution = _pool_gate(
            pool_id, catalog, state, critical=bool(task.get("critical"))
        )
        reasons.extend(f"{pool_id}: {reason}" for reason in pool_reasons)
        scarcity = max(scarcity, pool_scarcity)
        cost_defect = _claude_cost_defect(route, state)
        if pool_execution and cost_defect is not None:
            pool_execution = False
            reasons.append(f"{pool_id}: {cost_defect}")
        execution_eligible = execution_eligible and pool_execution
        if not allowed:
            return (
                None,
                0.0,
                0.0,
                reasons,
                [f"{pool_id}: {reason}" for reason in pool_reasons],
                False,
            )

    weights = catalog["policy"]["scoring"]
    effort_levels = catalog["policy"].get("effort_levels", {})
    effort_score = float(effort_levels.get(route.get("effort"), 0))
    affinity = float(route.get("task_affinity", {}).get(task_class, 0))
    risk_affinity = route.get("risk_affinity", {})
    risk_bonus = sum(float(risk_affinity.get(flag, 0)) for flag in risk_flags)
    quality_score = (
        float(route.get("base_quality_rank", 0))
        + quality[primary_dimension] * float(weights["quality"])
        + quality["reliability"] * float(weights["reliability"])
        + quality["context"] * float(weights["context"])
        + quality["autonomy"] * float(weights["autonomy"])
        + effort_score * float(weights["effort"])
        + _harness_quality(route, catalog) * float(weights["harness_quality"])
        + affinity * float(weights["task_affinity"])
        + risk_bonus * float(weights.get("risk_affinity", 1.0))
    )
    if route.get("tier") in task.get("preferred_tiers", []):
        quality_score += float(weights.get("preferred_tier_bonus", 0))
        reasons.append("preferred tier for task class")
    if changed_files >= 20 or duration_minutes >= 120:
        quality_score += quality["context"] + quality["autonomy"]
    if novelty == "high":
        quality_score += quality["architecture"]
    elif novelty == "low":
        quality_score += quality["speed"] * 0.5
    if affinity:
        reasons.append(f"task affinity +{affinity:g}")
    if risk_bonus:
        reasons.append(f"risk/profile affinity +{risk_bonus:g}")

    burn = float(route.get("burn_weight", 1))
    quota_penalty = scarcity * float(weights["quota_scarcity"]) * burn
    if scarcity >= 0.5:
        quota_penalty += float(weights["unknown_quota_penalty"]) * burn
    quota_penalty = min(quota_penalty, float(weights.get("max_quota_penalty", 20)))
    overhead_penalty = float(route.get("delegation_overhead_minutes", 0)) * float(
        weights["delegation_overhead"]
    )
    latency_adjustment = quality["speed"] * 2.0 if latency_priority else 0.0
    if (
        route.get("async_route")
        and task_class in {"long-agent", "isolated-pr"}
        and duration_minutes >= 120
    ):
        latency_adjustment += 14.0
        reasons.append("asynchronous isolated-task fit")
    learning = catalog["policy"].get("adaptive_learning", {})
    outcome_adjustment, outcome_reasons = _outcome_adjustment(
        route["id"], task_class, state, learning
    )
    adaptive_score = (
        outcome_adjustment + latency_adjustment - quota_penalty - overhead_penalty
    )
    reasons.extend(outcome_reasons)
    reasons.append(f"quota adjustment -{quota_penalty:.2f}")
    reasons.append(f"delegation adjustment -{overhead_penalty:.2f}")
    total = quality_score + adaptive_score
    return (
        round(total, 3),
        round(quality_score, 3),
        round(adaptive_score, 3),
        reasons,
        [],
        execution_eligible,
    )


def _recommendation(
    route: dict[str, Any],
    score: float,
    quality_score: float,
    adaptive_score: float,
    reasons: list[str],
    catalog: dict[str, Any],
    execution_eligible: bool,
    derivation: dict[str, Any],
) -> dict[str, Any]:
    model = catalog["models"][route["model"]]
    return {
        "route": route["id"],
        "model": route["model"],
        "model_name": model["name"],
        "model_family": model["family"],
        "provider_family": model["provider_family"],
        "harness": route["harness"],
        "tier": route["tier"],
        "quality_class": route.get("quality_class"),
        "base_quality_rank": route.get("base_quality_rank"),
        "effort": route.get("effort"),
        "independence_group": route["independence_group"],
        "quota_pools": route["quota_pools"],
        "paid_only": route.get("paid_only") is True,
        "burn_weight": route.get("burn_weight", 1),
        "quality_score": quality_score,
        "adaptive_score": adaptive_score,
        "score": score,
        "argv_prefix": route["argv_prefix"],
        "permission_mode": derivation["permission_mode"],
        "reasons": reasons,
        "quality_evidence": model.get("evidence"),
        "execution_eligible_if_separately_authorized": execution_eligible,
        **derivation["capabilities"],
    }


def _automatic_scoped_writer_exclusion_reason(candidate: dict[str, Any]) -> str | None:
    if candidate.get("route_role") != "scoped-writer":
        return "route lacks scoped-writer authority; automatic scoped-writer execution is forbidden"
    if candidate.get("contrast_only") is True:
        return "contrast-only route is advisory; automatic authoritative scoped-writer execution is forbidden"
    if candidate.get("execution_eligible_if_separately_authorized") is not True:
        return "quota state permits advisory use only; automatic scoped-writer execution is forbidden"
    return None


def _route_family(route: str) -> str:
    family = re.sub(r"^(claude-(?:opus|sonnet)-)[0-9]+(?:\.[0-9]+)*-", r"\1", route)
    return re.sub(r"-v[0-9]+-", "-", family)


def _model_revision(item: dict[str, Any]) -> tuple[int, ...]:
    """Break equal suitability scores by pinned version, never by inventing a model."""
    name = item["model"]
    claude = re.fullmatch(r"claude-(?:sonnet|opus)-([0-9]+(?:[.-][0-9]+)*)", name)
    if claude:
        return tuple(map(int, re.split(r"[.-]", claude[1])))
    match = re.fullmatch(r"gpt-(\d+(?:\.\d+)*)(?:-[a-z]+)?", name)
    return tuple(map(int, match[1].split("."))) if match else ()


def _rank_routes(
    task_class: str,
    catalog: dict[str, Any],
    state: dict[str, Any],
    route_derivations: dict[str, dict[str, Any]] | None = None,
    **inputs: Any,
) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    ranked: list[dict[str, Any]] = []
    excluded: dict[str, list[str]] = {}
    derivations = (
        _route_derivations(catalog)
        if route_derivations is None
        else route_derivations
    )
    for route in catalog["routes"]:
        derivation = derivations[route["id"]]
        capabilities = derivation["capabilities"]
        score, quality_score, adaptive_score, reasons, exclusion, execution_eligible = (
            _score_route(
                route,
                task_class,
                catalog,
                state,
                capabilities=capabilities,
                **inputs,
            )
        )
        if score is None:
            excluded[route["id"]] = exclusion
            continue
        ranked.append(
            _recommendation(
                route,
                score,
                quality_score,
                adaptive_score,
                reasons,
                catalog,
                execution_eligible,
                derivation,
            )
        )
    if not ranked:
        return [], excluded
    best_quality = max(item["quality_score"] for item in ranked)
    max_gap = float(
        catalog["policy"]["scoring"].get("adaptive_reorder_max_quality_gap", 10)
    )
    for item in ranked:
        item["adaptive_reorder_eligible"] = (
            best_quality - item["quality_score"] <= max_gap
        )
    ranked.sort(
        key=lambda item: (
            item["adaptive_reorder_eligible"],
            item["score"]
            if item["adaptive_reorder_eligible"]
            else item["quality_score"],
            item["quality_score"],
            _route_family(item["route"]),
            _model_revision(item),
            item["route"],
        ),
        reverse=True,
    )
    return ranked, excluded


def _validate_request(
    task_class: Any,
    changed_files: Any,
    duration_minutes: Any,
    novelty: Any,
    risk_flags: Any,
    latency_priority: Any,
    need_review: Any,
    catalog: dict[str, Any],
) -> tuple[str, int, int, str, list[str], bool, bool]:
    if not isinstance(task_class, str) or not task_class or len(task_class) > 64:
        raise CodingAgentRouterError("task_class must be a non-empty string")
    known = set(catalog["task_classes"])
    controller_owned = set(catalog["policy"].get("controller_owned_task_classes", []))
    if task_class not in known | controller_owned:
        raise CodingAgentRouterError("task_class is unknown")
    if (
        isinstance(changed_files, bool)
        or not isinstance(changed_files, int)
        or not 0 <= changed_files <= 10000
    ):
        raise CodingAgentRouterError("changed_files must be between 0 and 10000")
    if (
        isinstance(duration_minutes, bool)
        or not isinstance(duration_minutes, int)
        or not 0 <= duration_minutes <= 10080
    ):
        raise CodingAgentRouterError("duration_minutes must be between 0 and 10080")
    if not isinstance(novelty, str) or novelty not in {"low", "medium", "high"}:
        raise CodingAgentRouterError("novelty must be low, medium or high")
    flags = [] if risk_flags is None else risk_flags
    if not isinstance(flags, list) or len(flags) > 20:
        raise CodingAgentRouterError(
            "risk_flags must be a list with at most 20 entries"
        )
    normalized_flags: list[str] = []
    for flag in flags:
        if not isinstance(flag, str) or not flag or len(flag) > 64:
            raise CodingAgentRouterError("risk flag is invalid")
        normalized_flags.append(flag)
    return (
        task_class,
        changed_files,
        duration_minutes,
        novelty,
        sorted(set(normalized_flags)),
        _strict_bool(latency_priority, "latency_priority"),
        _strict_bool(need_review, "need_review"),
    )


def _current_contrast_state(
    catalog: dict[str, Any], validation: dict[str, Any],
    *, require_grok_auth_identity: bool = True,
) -> tuple[dict[str, Any] | None, str, str | None]:
    state, error_type = _load_optional_advisory_state()
    if error_type is not None:
        return None, "router-state-invalid", error_type
    if not state:
        return None, "router-state-unavailable", None
    if state.get("catalog_sha256") != validation["catalog_sha256"]:
        return None, "router-state-catalog-mismatch", None
    if not _state_catalog_fresh(
        state, require_grok_auth_identity=require_grok_auth_identity
    ):
        return None, "router-state-stale", None
    return state, "current", None


def select_contrast_routes(
    task_class: str,
    *,
    changed_files: int = 1,
    duration_minutes: int = 30,
    novelty: str = "medium",
    risk_flags: list[str] | None = None,
    latency_priority: bool = False,
    max_candidates: int = 1,
    allow_paid: bool = False,
    allowed_harnesses: set[str] | None = None,
) -> dict[str, Any]:
    """Rank concrete catalog route IDs for advisory contrast without authorizing execution."""
    catalog, validation = _load_catalog()
    (
        task_value,
        changed_value,
        duration_value,
        novelty_value,
        flags,
        latency_value,
        _review_value,
    ) = _validate_request(
        task_class,
        changed_files,
        duration_minutes,
        novelty,
        risk_flags,
        latency_priority,
        False,
        catalog,
    )
    if isinstance(max_candidates, bool) or not isinstance(max_candidates, int) or not 1 <= max_candidates <= 2:
        raise CodingAgentRouterError("max_candidates must be 1 or 2")
    if type(allow_paid) is not bool:
        raise CodingAgentRouterError("allow_paid must be boolean")
    state, status, error_type = _current_contrast_state(
        catalog, validation,
        require_grok_auth_identity=(
            allowed_harnesses is None or "grok" in allowed_harnesses
        ),
    )
    if state is None:
        return {
            "status": status,
            "state_error_type": error_type,
            "catalog_sha256": validation["catalog_sha256"],
            "routes": [],
            "excluded": {},
        }
    route_map = _route_map(catalog)
    derivations = _route_derivations(catalog)
    explicit_paid_routes = set(
        catalog["policy"].get("explicit_paid_route_exceptions", [])
    )
    candidate_ids: list[str] = []
    for route in catalog["routes"]:
        route_id = route["id"]
        capabilities = derivations[route_id]["capabilities"]
        if (
            route.get("enabled") is not True
            or route.get("controller") is True
            or not capabilities.get("contrast_capable", False)
        ):
            continue
        if route.get("paid_only") is True and (
            not allow_paid or route_id not in explicit_paid_routes
        ):
            continue
        candidate_ids.append(route_id)
    ranked: list[dict[str, Any]] = []
    excluded: dict[str, list[str]] = {}
    used_harnesses: set[str] = set()
    for route_id in candidate_ids:
        route = route_map[route_id]
        if allowed_harnesses is not None and route["harness"] not in allowed_harnesses:
            excluded[route_id] = ["harness is not allowed by the caller"]
            continue
        derivation = derivations[route_id]
        score, quality_score, adaptive_score, reasons, rejection, execution_eligible = _score_route(
            route,
            task_value,
            catalog,
            state,
            changed_files=changed_value,
            duration_minutes=duration_value,
            novelty=novelty_value,
            risk_flags=flags,
            latency_priority=latency_value,
            reviewer=False,
            previous_group=None,
            previous_provider=None,
            capabilities=derivation["capabilities"],
            allow_paid=allow_paid,
        )
        if score is None:
            excluded[route_id] = rejection
            continue
        recommendation = _recommendation(
            route,
            score,
            quality_score,
            adaptive_score,
            reasons,
            catalog,
            execution_eligible,
            derivation,
        )
        ranked.append(recommendation)
    ranked.sort(
        key=lambda item: (
            item["score"],
            item["quality_score"],
            _route_family(item["route"]),
            _model_revision(item),
            item["route"],
        ),
        reverse=True,
    )
    selected: list[dict[str, Any]] = []
    for item in ranked:
        if item["harness"] in used_harnesses:
            excluded[item["route"]] = ["duplicate harness would not add provider diversity"]
            continue
        selected.append(item)
        used_harnesses.add(item["harness"])
        if len(selected) >= max_candidates:
            break
    return {
        "status": "recommended" if selected else "no-eligible-contrast-route",
        "state_error_type": None,
        "catalog_sha256": validation["catalog_sha256"],
        "routes": selected,
        "excluded": excluded,
    }


def _route_prefix_matches_command(argv: list[str], prefix: Any) -> bool:
    if (
        not isinstance(prefix, list)
        or not prefix
        or any(not isinstance(item, str) or not item for item in prefix)
        or len(argv) < len(prefix)
    ):
        return False
    if Path(argv[0]).name.lower() != Path(prefix[0]).name.lower():
        return False
    return argv[1 : len(prefix)] == prefix[1:]


def _pre_dispatch_admission_receipt(material: dict[str, Any]) -> dict[str, Any]:
    return {**material, "admission_sha256": _canonical_sha256(material)}


def coding_agent_pre_dispatch_admission(
    argv: list[str], *, cwd: str | None = None,
    decision_review_binding: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Revalidate one catalogued coding-agent command immediately before release.

    This observation-only gate narrows route-to-launch TOCTOU. It deliberately
    does not reserve provider capacity or prove that this command was routed.
    Claude routes need the working directory, because its settings can bill.
    """
    if (
        not isinstance(argv, list)
        or not argv
        or any(not isinstance(item, str) or not item for item in argv)
    ):
        raise CodingAgentRouterError("coding-agent admission argv is invalid")

    review_route_id = None
    submitted_sha256 = _canonical_sha256(argv)
    if decision_review_binding is not None:
        # The receipt binds the entire isolated launcher, never a naked CLI.
        from grabowski_decision_reviews import review_role_provenance

        if not cwd:
            raise CodingAgentRouterError("review requires a workspace")
        provenance = review_role_provenance(argv, decision_review_binding, cwd=Path(cwd))
        if not provenance or provenance["review_route"]["provider_family"] != "anthropic":
            raise CodingAgentRouterError("unverified Claude review launcher")
        review_route_id = provenance["review_route"]["route_id"]
        argv = argv[argv.index("--") + 1:]
        if not review_route_id or not argv or argv[0] != "claude":
            raise CodingAgentRouterError("invalid review command")

    catalog, validation = _load_catalog()
    base = {
        "schema_version": 1,
        "kind": "coding_agent_pre_dispatch_admission",
        "policy_scope": "hard_execution_gates_only",
        "argv_sha256": submitted_sha256,
        "catalog_sha256": validation["catalog_sha256"],
        "reservation": {
            "status": "not_reserved",
            "atomic": False,
            "scope": "observation_only",
        },
        "does_not_establish": [
            "atomic_capacity_reservation",
            "future_capacity_after_observation",
            "race_free_dispatch",
            "prior_route_selection",
            "provider_quota_exactness",
            "reserve_floor_policy_revalidation",
        ],
    }
    matched = [
        route
        for route in catalog["routes"]
        if route.get("controller") is not True
        and _route_prefix_matches_command(argv, route.get("argv_prefix"))
    ]
    if review_route_id is not None and (
        len(matched) != 1
        or matched[0].get("enabled") is not True
        or matched[0]["id"] != review_route_id
        or not _claude_read_only_review_route(matched[0])
        or len(argv) != len(matched[0]["argv_prefix"]) + 1
        or argv[-1].startswith("-")
    ):
        raise CodingAgentRouterError("bound Claude review route changed")
    if not matched:
        return _pre_dispatch_admission_receipt(
            {
                **base,
                "applicable": False,
                "admitted": True,
                "reason_code": "no_catalog_route_match",
                "matched_route_ids": [],
                "quota_pools": [],
                "physical_occupancy_status": "not_observed",
            }
        )

    enabled = [route for route in matched if route.get("enabled") is True]
    if not enabled:
        return _pre_dispatch_admission_receipt(
            {
                **base,
                "applicable": True,
                "admitted": False,
                "reason_code": "matched_routes_disabled",
                "matched_route_ids": sorted(route["id"] for route in matched),
                "quota_pools": [],
                "physical_occupancy_status": "not_observed",
            }
        )

    capacity_contracts: dict[str, dict[str, Any]] = {}
    for route in enabled:
        contract = {
            "harness": route["harness"],
            "model": route["model"],
            "quota_pools": _route_quota_pools(route, catalog),
        }
        capacity_contracts.setdefault(_canonical_sha256(contract), contract)
    enabled_ids = sorted(route["id"] for route in enabled)
    if len(capacity_contracts) != 1:
        return _pre_dispatch_admission_receipt(
            {
                **base,
                "applicable": True,
                "admitted": False,
                "reason_code": "ambiguous_capacity_contract",
                "matched_route_ids": enabled_ids,
                "quota_pools": [],
                "physical_occupancy_status": "not_observed",
            }
        )

    capacity_contract = next(iter(capacity_contracts.values()))
    state, state_status, state_error_type = _current_contrast_state(
        catalog, validation,
        require_grok_auth_identity=capacity_contract["harness"] == "grok",
    )
    if state is None:
        return _pre_dispatch_admission_receipt(
            {
                **base,
                "applicable": True,
                "admitted": False,
                "reason_code": "router_state_not_current",
                "matched_route_ids": enabled_ids,
                "capacity_contract": capacity_contract,
                "quota_pools": [],
                "router_state_status": state_status,
                "state_error_type": state_error_type,
                "physical_occupancy_status": "not_observed",
            }
        )

    physical = _physical_pool_occupancy()
    runtime_state = {**state, "_physical_pool_occupancy": physical}
    route_unavailability: list[dict[str, str]] = []
    for route in enabled:
        available, reason = _route_available(route, catalog, runtime_state)
        if not available:
            route_unavailability.append({"route_id": route["id"], "reason": reason})
    if route_unavailability:
        return _pre_dispatch_admission_receipt(
            {
                **base,
                "applicable": True,
                "admitted": False,
                "reason_code": "route_unavailable",
                "matched_route_ids": enabled_ids,
                "capacity_contract": capacity_contract,
                "route_unavailability": route_unavailability,
                "quota_pools": [],
                "router_state_status": state_status,
                "state_error_type": state_error_type,
                "physical_occupancy_status": physical.get("status"),
                "physical_observed_at_unix": physical.get("observed_at_unix"),
            }
        )

    claude_defect = None
    if capacity_contract["harness"] == "claude":
        claude_defect = next(filter(None, (
            _claude_cost_defect(route, runtime_state) for route in enabled
        )), None) or _claude_launch_cost_defect(
            argv[min(len(route["argv_prefix"]) for route in enabled):], cwd
        ) or (
            claude_review_cost_defect(argv, cwd)
            if review_route_id is not None else _claude_login_cost_defect(enabled)
        )
    pool_evidence: list[dict[str, Any]] = []
    blocked = False
    for pool_id in capacity_contract["quota_pools"]:
        allowed, reasons, scarcity, execution_eligible = _pool_gate(
            pool_id, catalog, runtime_state, critical=True
        )
        if execution_eligible and claude_defect is not None:
            execution_eligible = False
            reasons = [*reasons, claude_defect]
        effective = _effective_pool(pool_id, catalog, runtime_state)
        pool_evidence.append(
            {
                "pool_id": pool_id,
                "allowed": allowed,
                "reasons": reasons,
                "scarcity": scarcity,
                "execution_eligible": execution_eligible,
                "max_concurrency": effective.get("max_concurrency"),
                "state_active_sessions": effective.get("state_active_sessions"),
                "observed_physical_sessions": effective.get("observed_physical_sessions"),
                "physical_lifecycle_sessions": effective.get("physical_lifecycle_sessions"),
                "active_sessions": effective.get("active_sessions"),
                "active_sessions_source": effective.get("active_sessions_source"),
                "state_error": effective.get("_state_error"),
            }
        )
        blocked = blocked or not allowed or not execution_eligible

    return _pre_dispatch_admission_receipt(
        {
            **base,
            "applicable": True,
            "admitted": not blocked,
            "reason_code": "quota_pool_blocked" if blocked else "admitted",
            "matched_route_ids": enabled_ids,
            "capacity_contract": capacity_contract,
            "quota_pools": pool_evidence,
            "router_state_status": state_status,
            "state_error_type": state_error_type,
            "physical_occupancy_status": physical.get("status"),
            "physical_observed_at_unix": physical.get("observed_at_unix"),
        }
    )


def _advisory_route_execution_contract(
    route_id: str,
    *,
    capability: str,
    paid_execution_authorized: bool,
) -> dict[str, Any]:
    if not isinstance(route_id, str) or not route_id or len(route_id) > 120:
        raise CodingAgentRouterError("route_id is invalid")
    if capability not in {"any", "contrast", "review"}:
        raise CodingAgentRouterError("advisory capability is invalid")
    if type(paid_execution_authorized) is not bool:
        raise CodingAgentRouterError("paid_execution_authorized must be boolean")
    catalog, validation = _load_catalog()
    routes = _route_map(catalog)
    route = routes.get(route_id)
    derivations = _route_derivations(catalog)
    capabilities = derivations.get(route_id, {}).get("capabilities", {})
    contrast_capable = capabilities.get("contrast_capable") is True
    review_capable = capabilities.get("review_capable") is True
    capability_matches = (
        contrast_capable or review_capable
        if capability == "any"
        else contrast_capable
        if capability == "contrast"
        else review_capable
    )
    if route is None or route.get("enabled") is not True or not capability_matches:
        label = "advisory" if capability == "any" else capability
        raise CodingAgentRouterError(
            f"route_id is not an enabled {label} route"
        )
    if _unqualified_claude_review(route, catalog):
        raise CodingAgentRouterError("qualification requires a bound native review role")
    paid_only = route.get("paid_only") is True
    if paid_only and route_id not in set(
        catalog["policy"].get("explicit_paid_route_exceptions", [])
    ):
        raise CodingAgentRouterError(
            "paid-only route is not an explicit paid route exception"
        )
    if paid_only and not paid_execution_authorized:
        raise CodingAgentRouterError(
            "paid-only route requires explicit paid execution authorization"
        )
    state, status, error_type = _current_contrast_state(
        catalog, validation, require_grok_auth_identity=route["harness"] == "grok"
    )
    if state is None:
        suffix = f" ({error_type})" if error_type else ""
        raise CodingAgentRouterError(
            f"advisory route state is not current: {status}{suffix}"
        )
    available, reason = _route_available(route, catalog, state)
    if not available:
        raise CodingAgentRouterError(f"advisory route is unavailable: {reason}")
    pool_reasons: list[str] = []
    for pool_id in _route_quota_pools(route, catalog):
        allowed, reasons, _scarcity, _execution = _pool_gate(
            pool_id, catalog, state, critical=False
        )
        pool_reasons.extend(f"{pool_id}: {item}" for item in reasons)
        if not allowed:
            raise CodingAgentRouterError(
                "advisory route quota gate failed: " + "; ".join(pool_reasons)
            )
    argv_prefix = route.get("argv_prefix")
    if (
        not isinstance(argv_prefix, list)
        or not argv_prefix
        or any(not isinstance(item, str) or not item for item in argv_prefix)
    ):
        raise CodingAgentRouterError("advisory route argv_prefix is invalid")
    harness = catalog["harnesses"][route["harness"]]
    permission_mode = derivations[route_id]["permission_mode"]
    if route["harness"] == "claude" and permission_mode is None:
        permission_mode = (
            "plan"
            if capability == "review" or route.get("review_only") is True
            else "acceptEdits"
        )
    contract = {
        "schema_version": 2,
        "catalog_sha256": validation["catalog_sha256"],
        "route_id": route_id,
        "harness": route["harness"],
        "harness_binary": harness.get("binary"),
        "model": route["model"],
        "effort": route.get("effort"),
        "argv_prefix": argv_prefix,
        "permission_mode": permission_mode,
        "quota_pools": route["quota_pools"],
        "paid_only": paid_only,
        "authority": "advisory_only",
        "automatic_patch_apply": False,
    }
    return {**contract, "route_contract_sha256": _canonical_sha256(contract)}


def advisory_route_execution_contract(
    route_id: str, *, paid_execution_authorized: bool = False
) -> dict[str, Any]:
    """Resolve one enabled review or contrast route to a hash-bound contract."""
    return _advisory_route_execution_contract(
        route_id,
        capability="any",
        paid_execution_authorized=paid_execution_authorized,
    )


def contrast_route_execution_contract(
    route_id: str, *, paid_execution_authorized: bool = False
) -> dict[str, Any]:
    """Resolve one concrete contrast route to a hash-bound runner contract."""
    return _advisory_route_execution_contract(
        route_id,
        capability="contrast",
        paid_execution_authorized=paid_execution_authorized,
    )


def review_route_execution_contract(
    route_id: str, *, paid_execution_authorized: bool = False
) -> dict[str, Any]:
    """Resolve one concrete review route to a hash-bound runner contract."""
    return _advisory_route_execution_contract(
        route_id,
        capability="review",
        paid_execution_authorized=paid_execution_authorized,
    )


CLAUDE_PROVIDER_EVENT_SOURCE = "claude-code-rate-limit-event-v1"
# One quota pool and one evidence class per executing surface. A local CLI run
# never speaks for the cloud surface and the reverse, even under one account.
CLAUDE_EVENT_SURFACES = {
    "claude-code": ("claude-pro", "local-bound-run"),
    "claude-code-cloud": ("claude-code-cloud", "executor-relay"),
}
CLAUDE_EVENT_POOLS = frozenset(pool for pool, _ in CLAUDE_EVENT_SURFACES.values())
# Only a run that Grabowski launched and captured itself can carry admission.
CLAUDE_ADMITTING_PROVENANCE = "local-bound-run"
CLOUD_ROUTE_REASON = (
    "session-bound cloud route: relayed provider events are advisory and never admit"
)
CLAUDE_HARNESS_SURFACES = {
    "claude": "claude-code",
    "claude-code-cloud": "claude-code-cloud",
}
# Logins, providers, endpoints and model remaps all live under these names. A
# plan-login run needs none of them, so the whole family is refused.
CLAUDE_BILLING_ENV_PREFIXES = (
    "ANTHROPIC_", "CLAUDE_CODE_API_KEY", "CLAUDE_CODE_OAUTH_", "CLAUDE_CODE_USE_",
)
MAX_CLAUDE_SETTINGS_BYTES = 1024 * 1024
CLAUDE_MANAGED_SETTINGS_ROOT = Path("/etc/claude-code")
# Each of these moves a Claude run off the plan login or onto another model.
CLAUDE_COST_OPTIONS = frozenset({
    "--bare", "--fallback-model", "--model", "--setting-sources", "--settings",
})
CLAUDE_EXACT_MODEL_RE = re.compile(r"claude-(?:opus|sonnet|haiku)-[0-9]+(?:-[0-9]+)*")
CLAUDE_REQUIRED_WINDOWS = ("five_hour", "seven_day")
MAX_CLAUDE_WINDOWS = 16
CLAUDE_UTILIZATION_TOLERANCE = 1e-6


def _finite_measure(value: Any) -> float | None:
    """Return a non-negative finite number, never a bool or an oversized integer."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        measure = float(value)
    except OverflowError:
        return None
    return measure if math.isfinite(measure) and measure >= 0 else None


def _bounded_utilization(value: Any) -> float | None:
    measure = _finite_measure(value)
    return None if measure is None else min(measure, 1.0)


def _claude_limit_status(value: Any) -> bool:
    return isinstance(value, str) and value in {"allowed", "allowed_warning", "rejected"}


def _future_epoch(value: Any, after: datetime) -> datetime | None:
    if type(value) is not int:
        return None
    try:
        parsed = datetime.fromtimestamp(value, tz=timezone.utc)
    except (OSError, OverflowError, ValueError):
        return None
    return parsed if parsed > after else None


def project_claude_rate_limit(info: Any, *, surface: str, **binding: Any) -> dict[str, Any]:
    """Project one provider event; a relayed one keeps its values as advice only."""
    measured = _measure_claude_rate_limit(info, surface=surface, **binding)
    if measured["provenance"] == CLAUDE_ADMITTING_PROVENANCE:
        return measured
    advised = ("status", "reason", "remaining_ratio", "reset_at", "limiting_window")
    return {
        **measured,
        "status": "unknown", "reason": "relay_not_independently_verified",
        "remaining_ratio": None, "reset_at": None, "limiting_window": None,
        "execution_verified": False, "paid_fallback_excluded": False,
        "advisory": {key: measured[key] for key in advised},
    }


def _measure_claude_rate_limit(
    info: Any,
    *,
    surface: str,
    model: Any,
    session_id: Any,
    observed_at: datetime,
    execution_verified: bool,
    account_binding_sha256: str | None = None,
) -> dict[str, Any]:
    """Project one provider-emitted Claude rate-limit event, or fail to unknown.

    Only a complete event with every window current, no overage in use and
    overage refused by the provider yields a measured remainder. The tightest
    window wins. Raw provider text, the session id and credentials never leave
    this function.
    """
    pool, provenance = CLAUDE_EVENT_SURFACES[surface]
    observed = observed_at.astimezone(timezone.utc)
    exact_model = (
        model if isinstance(model, str) and CLAUDE_EXACT_MODEL_RE.fullmatch(model) else None
    )
    session = (
        hashlib.sha256(session_id.encode("utf-8")).hexdigest()
        if isinstance(session_id, str) and session_id.isascii()
        and 1 <= len(session_id) <= 128 else None
    )
    result: dict[str, Any] = {
        "schema_version": 1,
        "source": CLAUDE_PROVIDER_EVENT_SOURCE,
        "surface": surface,
        "pool": pool,
        "provenance": provenance,
        "status": "unknown",
        "reason": "provider_event_missing",
        "remaining_ratio": None,
        "reset_at": None,
        "limiting_window": None,
        "windows": {},
        "model": exact_model,
        "session_id_sha256": session,
        "account_binding_sha256": account_binding_sha256,
        "execution_verified": execution_verified is True and exact_model is not None,
        "paid_fallback_excluded": False,
        "paid_overage": "unobserved",
        "observed_at": observed.isoformat(),
    }

    def unknown(reason: str) -> dict[str, Any]:
        return {**result, "reason": reason}

    if not isinstance(info, dict):
        return result
    # Kept apart from the quota: an unusable event can still warn about costs.
    using, overage = info.get("isUsingOverage"), info.get("overageStatus")
    if (using is not None and using is not False) or overage not in (None, "rejected"):
        result["paid_overage"] = "possible"
    elif using is False and overage == "rejected":
        result["paid_overage"] = "excluded"
    if exact_model is None or session is None:
        return unknown("model_or_session_unbound")
    using_overage = info.get("isUsingOverage")
    refused = info.get("status") == "rejected" or using_overage is True
    refusal_reason = "paid_overage_in_use" if using_overage is True else "provider_rejected"

    raw_windows = info.get("unifiedWindows")

    def incomplete(reason: str) -> dict[str, Any]:
        # A refusal stays a refusal even if other window detail is unusable.
        refusals = [info] if refused else []
        if isinstance(raw_windows, dict):
            refusals += [window for window in raw_windows.values()
                         if isinstance(window, dict) and window.get("status") == "rejected"]
        ends = [_future_epoch(item.get("resetsAt"), observed) for item in refusals]
        known = [end for end in ends if end is not None]
        if not known:
            return unknown(reason)
        return {**result, "status": "exhausted", "reason": refusal_reason,
                "remaining_ratio": 0.0, "reset_at": max(known).isoformat()}

    if not isinstance(raw_windows, dict) or not 1 <= len(raw_windows) <= MAX_CLAUDE_WINDOWS:
        return incomplete("rate_limit_windows_invalid")
    windows: dict[str, tuple[float, datetime]] = {}
    rejected: set[str] = set()
    for name, window in raw_windows.items():
        if (
            not isinstance(name, str) or re.fullmatch(r"[a-z0-9_]{1,48}", name) is None
            or not isinstance(window, dict)
        ):
            return incomplete("rate_limit_windows_invalid")
        used = _bounded_utilization(window.get("utilization"))
        reset = _future_epoch(window.get("resetsAt"), observed)
        if used is None or reset is None:
            return incomplete("rate_limit_window_incomplete_or_expired")
        window_status = window.get("status")
        if window_status is not None and not _claude_limit_status(window_status):
            return incomplete("rate_limit_status_invalid")
        if window_status == "rejected":
            rejected.add(name)
        windows[name] = (used, reset)
    if any(name not in windows for name in CLAUDE_REQUIRED_WINDOWS):
        return incomplete("required_window_missing")
    # The event names the window it is about. A model-specific limit may appear
    # only there, so it has to be measurable as well.
    limit_type = info.get("rateLimitType")
    if limit_type is not None and (
        not isinstance(limit_type, str) or limit_type not in windows
    ):
        used = _bounded_utilization(info.get("utilization"))
        reset = _future_epoch(info.get("resetsAt"), observed)
        if (
            not isinstance(limit_type, str)
            or re.fullmatch(r"[a-z0-9_]{1,48}", limit_type) is None
            or used is None or reset is None
        ):
            return incomplete("limiting_window_unmeasured")
        windows[limit_type] = (used, reset)
    # The event may repeat the figures of the window it names. Two different
    # figures for one window, or figures for no window, prove no remainder. A
    # refusal still holds and keeps the later reset.
    named_used, named_reset = info.get("utilization"), info.get("resetsAt")
    used, reset = _bounded_utilization(named_used), _future_epoch(named_reset, observed)
    contradictory = False
    if limit_type is None:
        contradictory = named_used is not None or (
            named_reset is not None and reset not in {end for _, end in windows.values()}
        )
    else:
        window_used, window_reset = windows[limit_type]
        contradictory = (
            named_used is not None
            and (used is None or abs(used - window_used) > CLAUDE_UTILIZATION_TOLERANCE)
        ) or (named_reset is not None and reset != window_reset)
        windows[limit_type] = (
            max(window_used, used or 0.0), max(window_reset, reset or window_reset)
        )
    result["windows"] = {
        name: {"used_ratio": round(used, 6), "reset_at": reset.isoformat()}
        for name, (used, reset) in sorted(windows.items())
    }
    status = info.get("status")
    if not _claude_limit_status(status):
        return incomplete("rate_limit_status_invalid")
    if refused or rejected:
        # Paid overage in use means the included allowance no longer carries
        # the work. The latest reset of the affected windows is conservative.
        named = {limit_type} if limit_type in windows else set()
        affected = rejected | named if contradictory else rejected or named
        affected = affected or set(windows)
        limiting = max(affected, key=lambda name: windows[name][1])
        return {
            **result,
            "status": "exhausted",
            "reason": refusal_reason,
            "remaining_ratio": 0.0,
            "reset_at": windows[limiting][1].isoformat(),
            "limiting_window": limiting,
        }
    if contradictory:
        return unknown("limiting_window_contradictory")
    if using_overage is not False or info.get("overageStatus") != "rejected":
        return unknown("paid_overage_not_excluded")
    limiting = max(windows, key=lambda name: windows[name])
    used, reset = windows[limiting]
    return {
        **result,
        "status": "available",
        "reason": "provider_event_measured",
        "remaining_ratio": round(1.0 - used, 6),
        "reset_at": reset.isoformat(),
        "limiting_window": limiting,
        "paid_fallback_excluded": True,
    }


def _claude_provider_observation(
    pool_id: str, state: dict[str, Any],
) -> dict[str, Any] | None:
    """Return the fresh stored event that the current pool state still reflects."""
    observations = state.get("provider_quota_observations")
    observation = observations.get(pool_id) if isinstance(observations, dict) else None
    pool = state.get("pools", {}).get(pool_id)
    if not isinstance(observation, dict) or not isinstance(pool, dict):
        return None
    observed = _parse_time(observation.get("observed_at"))
    if (
        observation.get("source") != CLAUDE_PROVIDER_EVENT_SOURCE
        or observation.get("pool") != pool_id
        or observed is None
        or not 0 <= (_utc_now() - observed).total_seconds() <= CATALOG_FRESHNESS_SECONDS
        or pool.get("verified_at") != observation.get("observed_at")
        or pool.get("status") != observation.get("status")
        or pool.get("remaining_ratio") != observation.get("remaining_ratio")
        or pool.get("reset_at") != observation.get("reset_at")
    ):
        return None
    return observation


def _claude_windows_current(observation: dict[str, Any]) -> bool:
    """Any window that has reset since the event leaves the remainder unmeasured."""
    windows = observation.get("windows")
    if not isinstance(windows, dict) or any(
        name not in windows for name in CLAUDE_REQUIRED_WINDOWS
    ):
        return False
    now = _utc_now()
    resets = [
        _parse_time(window.get("reset_at")) if isinstance(window, dict) else None
        for window in windows.values()
    ]
    return all(reset is not None and reset > now for reset in resets)


def _claude_measurement_defect(pool_id: str, state: dict[str, Any]) -> str | None:
    """Say why the stored event cannot carry a positive quota right now, if so."""
    observation = _claude_provider_observation(pool_id, state)
    if observation is None:
        return "no_current_provider_event"
    if observation.get("provenance") != CLAUDE_ADMITTING_PROVENANCE:
        return "relay_not_independently_verified"
    if (
        observation.get("status") != "available"
        or observation.get("paid_fallback_excluded") is not True
    ):
        return "provider_event_not_positive"
    if not _claude_windows_current(observation):
        return "quota_window_expired"
    probed = state.get("catalog")
    providers = probed.get("providers") if isinstance(probed, dict) else None
    inventory = _review_inventory(
        providers.get("claude") if isinstance(providers, dict) else None
    )
    binding = observation.get("account_binding_sha256")
    if (
        not isinstance(binding, str)
        or not _state_catalog_fresh(state, require_grok_auth_identity=False)
        or inventory.get("status") != "observed"
        or inventory.get("account_binding_sha256") != binding
    ):
        return "login_binding_not_current"
    return None


def subscription_cost_binding(pool_id: str, state: dict[str, Any]) -> str | None:
    """Reuse the owner decision in the native overage record, never a quota."""
    provider = {"grok-com": "grok", "openai-agentic": "codex"}.get(pool_id)
    if not provider:
        return None
    try:
        record = state["provider_paid_overage"][pool_id]
        login = state["catalog"]["providers"][provider]
        if provider == "codex":
            login = login["review_model_inventory"]
        account = login["account_binding_sha256"]
        if (isinstance(account, str) and re.fullmatch("[a-f0-9]{64}", account)
                and record["status"] == "excluded"
                and record["source"] == "owner-decision"
                and record["account_binding_sha256"] == account
                and _parse_time(record["observed_at"]) is not None):
            return account
    except (KeyError, TypeError, ValueError, AttributeError):
        pass
    return None


def _paid_overage_possible(pool_id: str, state: dict[str, Any]) -> bool:
    """A provider's overage warning holds until a newer event excludes it.

    A record that cannot be read counts as a warning.
    """
    if pool_id in {"grok-com", "openai-agentic"}:
        return subscription_cost_binding(pool_id, state) is None
    overage = state.get("provider_paid_overage")
    if not isinstance(overage, dict):
        return overage is not None and (pool_id in CLAUDE_EVENT_POOLS or pool_id == "grok-com")
    record = overage.get(pool_id)
    return record is not None and not (
        isinstance(record, dict) and record.get("status") == "excluded"
    )


def _claude_relay_advisory(pool_id: str, state: dict[str, Any]) -> dict[str, Any] | None:
    """Show a fresh relayed event without giving it any effect on admission."""
    observations = state.get("provider_quota_observations")
    observation = observations.get(pool_id) if isinstance(observations, dict) else None
    advisory = observation.get("advisory") if isinstance(observation, dict) else None
    if not isinstance(advisory, dict):
        return None
    observed = _parse_time(observation.get("observed_at"))
    if (
        observed is None
        or not 0 <= (_utc_now() - observed).total_seconds() <= CATALOG_FRESHNESS_SECONDS
        or not _claude_windows_current(observation)
    ):
        return None
    return {
        **{key: observation.get(key) for key in ("source", "provenance", "model", "observed_at")},
        **{key: advisory.get(key) for key in (
            "status", "remaining_ratio", "reset_at", "limiting_window")},
        "admission_effect": "none",
    }


def _catalog_route_health(
    route: dict[str, Any], catalog: dict[str, Any], state: dict[str, Any],
    *, current: bool, grok_current: bool,
) -> dict[str, str]:
    """Project existing normal, zero-marginal admission checks, not authority."""
    def result(status: str, reason: str) -> dict[str, str]:
        return {"status": status, "reason": reason}
    if route.get("enabled") is not True:
        return result("unavailable", route.get("disabled_reason") or "route is disabled")
    if route["harness"] == "grabowski":
        return result("not_applicable", "controller route; no external provider admission")
    if route.get("paid_only") is True:
        return result("unavailable", "explicit paid execution authorization required")
    if route.get("session_bound") is True:
        return result("degraded", CLOUD_ROUTE_REASON)
    if not current or (route["harness"] == "grok" and not grok_current):
        return result("degraded", "current route-bound provider metadata unavailable")
    try:
        available, reason = _route_available(route, catalog, state)
        if not available:
            return result("unavailable", reason)
        pending = []
        for pool_id in _route_quota_pools(route, catalog):
            allowed, reasons, _, execution = _pool_gate(
                pool_id, catalog, state, critical=False
            )
            if not allowed:
                return result("unavailable", f"{pool_id}: " + "; ".join(reasons))
            if not execution:
                pending.append(f"{pool_id}: " + "; ".join(reasons))
        providers = state["catalog"]["providers"]
        if route["harness"] == "claude":
            # Neither the picker nor a login proves model access or quota. Both
            # only show on a regular attempt, which costs nothing extra here.
            defect = _claude_cost_defect(route, state)
            if defect is not None:
                pending.append(defect)
            elif _unqualified_claude_review(route, catalog):
                pending.append("automatic routing not enabled" if _bound_claude_qualification(route, state)
                               else "bound review required")
            elif _effective_pool("claude-pro", catalog, state).get("remaining_ratio") is None:
                reason = "regular subscription attempt permitted; model access and quota unverified"
        if route["harness"] == "codex" and route.get("review_only") is True:
            inventory = _review_inventory(providers.get("codex"))
            if (inventory.get("status") != "observed"
                    or inventory.get("remote_usage_authenticated") is not True):
                pending.append("exact Codex reviewer pre-inference preflight required")
        if pending:
            return result("degraded", "; ".join([reason, *pending]))
        return result("available", reason)
    except (AttributeError, KeyError, TypeError, ValueError, CodingAgentRouterError):
        return result("degraded", "invalid route-bound provider or quota metadata")


def _quota_receipt(state: dict[str, Any]) -> dict[str, Any]:
    """Optional provenance only. Never grant capacity from the scheduler receipt."""
    try:
        receipt = _read_json_object(
            _state_path().with_name("probe-scheduler-receipt.json"),
            label="quota metadata", max_bytes=256 * 1024, required=False,
        )
    except (OSError, CodingAgentRouterError):
        return {}
    if (not state.get("catalog", {}).get("catalog_probe_sha256")
            or receipt.get("kind") != "coding-agent-probe-scheduler-receipt"
            or receipt.get("status") != "ok"
            or receipt.get("catalog_sha256") != state.get("catalog_sha256")
            or receipt.get("catalog_probe_sha256") != state.get("catalog", {}).get("catalog_probe_sha256")
            or not isinstance(receipt.get("quota_observations"), dict)):
        return {}
    return receipt["quota_observations"]


def _quota_view(pool: dict[str, Any], receipt: Any, *, current: bool) -> dict[str, Any]:
    now = _utc_now()
    verified = _parse_time(pool.get("verified_at"))
    reset = _parse_time(pool.get("reset_at"))
    ttl = min(CATALOG_FRESHNESS_SECONDS, int(pool.get("freshness_seconds", CATALOG_FRESHNESS_SECONDS)))
    valid = (current and not pool.get("_state_error") and verified is not None
             and 0 <= (now - verified).total_seconds() <= ttl
             and (reset is None or reset > now))
    ratio = pool.get("remaining_ratio") if valid else None
    data = {
        "quota_status": "measured" if ratio is not None else "unknown",
        "remaining_ratio": ratio, "reset_at": pool.get("reset_at") if valid else None,
        "verified_at": pool.get("verified_at"), "max_age_seconds": ttl,
        "source": "router_state" if valid else None, "limiting_window": None,
        "reserve_floor": pool.get("reserve_floor"), "cost_mode": pool.get("cost_mode"),
        "status": pool.get("status") if valid or pool.get("status") in {
            "blocked", "cooldown", "exhausted"
        } else "unknown",
        "cooldown_until": pool.get("cooldown_until") if pool.get("status") == "cooldown" else None,
    }
    if pool.get("status") == "exhausted" and reset is not None and reset > now:
        data["reset_at"] = pool["reset_at"]
    if valid and isinstance(receipt, dict):
        stamp = _parse_time(receipt.get("observed_at"))
        if (stamp is not None and 0 <= (now - stamp).total_seconds() <= ttl
                and stamp <= verified and receipt.get("remaining_ratio") == ratio
                and receipt.get("reset_at") == data["reset_at"]):
            data["observed_at"] = receipt["observed_at"]
            for key in ("source", "limiting_window", "reason", "surface", "provenance", "model"):
                item = receipt.get(key)
                if isinstance(item, str) and re.fullmatch(r"[a-zA-Z0-9._-]{1,96}", item):
                    data[key] = item
    # A local Claude Statusline can re-render cached data without another
    # provider response. It is useful for coordination/display only and must
    # not alter the measured quota, account/route entitlement, or admission.
    if (
        current and isinstance(receipt, dict)
        and receipt.get("source") == "claude-code-statusline-advisory-v1"
        and receipt.get("status") == "unknown"
        and receipt.get("advisory_only") is True
        and receipt.get("execution_authorized") is False
        and receipt.get("paid_fallback_authorized") is False
    ):
        seen = _parse_time(receipt.get("first_seen_at"))
        model = receipt.get("model")
        raw_windows = receipt.get("windows")
        windows: dict[str, dict[str, Any]] = {}
        if (
            seen is not None and 0 <= (now - seen).total_seconds() <= ttl
            and isinstance(model, str)
            and re.fullmatch(r"claude-(?:opus|sonnet|haiku)-[0-9]+(?:-[0-9]+)*", model)
            and isinstance(raw_windows, dict)
        ):
            for name in ("five_hour", "seven_day"):
                value = raw_windows.get(name)
                if not isinstance(value, dict):
                    continue
                used = _finite_measure(value.get("used_percentage"))
                reset_epoch = value.get("resets_at")
                if (
                    used is not None and used <= 100
                    and _future_epoch(reset_epoch, now) is not None
                ):
                    windows[name] = {"used_percentage": used, "resets_at": reset_epoch}
            if windows:
                data["statusline_advisory"] = {
                    "source": "claude-code-statusline-advisory-v1",
                    "model": model,
                    "first_seen_at": seen.isoformat(),
                    "windows": windows,
                    "provider_observed_at": None,
                    "execution_authorized": False,
                    "does_not_establish": [
                        "provider-response freshness",
                        "account or cloud executor binding",
                        "exact-model entitlement",
                        "paid-fallback safety",
                    ],
                }
    return data


def _review_capacity(catalog, selected, alternatives):
    """Count substitution paths separately from model diversity or returned evidence."""
    def pools(item):
        return set(_route_quota_pools(item, catalog)) if item and item.get("quota_pools") else set()

    primary = pools(selected)
    fallback = []
    for item in alternatives:
        other = pools(item)
        fallback.append({
            "route": item["route"],
            "shared_pools": sorted(primary & other),
            "separate_capacity": bool(primary and other and primary.isdisjoint(other)
                                      and item.get("execution_eligible_if_separately_authorized") is True),
        })
    return {
        "basis": "catalog_plan_only",
        "selected_pools": sorted(primary), "fallbacks": fallback,
        "has_separate_capacity": any(item["separate_capacity"] for item in fallback),
        "review_received": None,
    }


@mcp.tool(name="grabowski_coding_agent_catalog", annotations=READ_ONLY)
def grabowski_coding_agent_catalog(include_disabled: bool = False) -> dict[str, Any]:
    """Read the validated canonical coding-model, harness, route and quota inventory."""
    include_disabled_value = _strict_bool(include_disabled, "include_disabled")
    catalog, validation = _load_catalog()
    state, state_error_type = _load_optional_advisory_state()
    route_derivations = _route_derivations(catalog)
    physical_occupancy = _physical_pool_occupancy()
    runtime_state = {**state, "_physical_pool_occupancy": physical_occupancy}
    current = (
        state_error_type is None
        and state.get("catalog_sha256") == validation["catalog_sha256"]
        and _state_catalog_fresh(state, require_grok_auth_identity=False)
    )
    grok_current = current and _state_catalog_fresh(state)
    routes_by_model: dict[str, list[dict[str, Any]]] = {
        model_id: [] for model_id in catalog["models"]
    }
    for route in catalog["routes"]:
        if not include_disabled_value and route.get("enabled") is not True:
            continue
        routes_by_model[route["model"]].append(
            {
                "route": route["id"],
                "harness": route["harness"],
                "enabled": route.get("enabled") is True,
                "tier": route.get("tier"),
                "quota_pools": route["quota_pools"],
                "disabled_reason": route.get("disabled_reason"),
                "runtime_admission": _catalog_route_health(
                    route, catalog, runtime_state,
                    current=current, grok_current=grok_current,
                ),
                "permission_mode": route_derivations[route["id"]][
                    "permission_mode"
                ],
                **route_derivations[route["id"]]["capabilities"],
            }
        )
    models = []
    for model_id, model in sorted(catalog["models"].items()):
        if not include_disabled_value and not routes_by_model[model_id]:
            continue
        models.append(
            {
                "id": model_id,
                "name": model.get("name"),
                "family": model.get("family"),
                "provider_family": model.get("provider_family"),
                "availability": model.get("availability"),
                "quality_prior_class": model.get("quality_prior_class"),
                "quality_evidence": model.get("evidence"),
                "routes": routes_by_model[model_id],
            }
        )
    body = {
        "schema_version": 2,
        "catalog_version": catalog.get("catalog_version"),
        "catalog_path": validation["catalog_path"],
        "validation": validation,
        "catalog_fresh": _state_catalog_fresh(state),
        "state_available": bool(state),
        "state_status": (
            "invalid"
            if state_error_type is not None
            else "current"
            if state
            else "unavailable"
        ),
        "state_error_type": state_error_type,
        "review_model_inventory": {
            provider: _review_inventory(state.get("catalog", {}).get("providers", {}).get(provider))
            for provider in ("codex", "claude")
        } if _state_catalog_fresh(state) else {
            provider: {"status": "stale"} for provider in ("codex", "claude")
        },
        "claude_model_freshness": (
            state.get("catalog", {}).get("providers", {}).get("claude", {}).get("model_freshness")
            if current else None
        ),
        "frontier_model_policy": catalog["policy"].get("frontier_model_policy"),
        "provider_peer_balance": catalog["policy"].get("provider_peer_balance"),
        "quality_classes": catalog["policy"].get("quality_classes"),
        "adaptive_learning": catalog["policy"].get("adaptive_learning"),
        "direct_work_policy": catalog["policy"].get("direct_work_policy"),
        "models": models,
        "route_availability_semantics": {
            "enabled": "configured policy, not provider availability",
            "model_availability": "historical model evidence, not current entitlement",
            "runtime_admission": "normal zero-marginal metadata and quota checks; available is not execution authority",
            "execution_preflight_required": True,
        },
        "harnesses": catalog["harnesses"],
        "quota_pools": catalog["quota_pools"],
        "task_classes": catalog["task_classes"],
        "automatic_execution_authorized": True,
        "automatic_execution_authorization_scope": catalog["policy"].get(
            "automatic_execution_authorization_scope"
        ),
        "agent_roles": catalog["policy"].get("agent_roles"),
        "does_not_establish": [
            "execution_authority",
            "model_benchmark_superiority",
            "exact_provider_quota",
            "merge_readiness",
        ],
    }
    inventory_sha256 = _canonical_sha256(body)
    observations = _quota_receipt(state) if current else {}
    quota_pool_runtime: dict[str, dict[str, Any]] = {}
    for pool_id in sorted(catalog["quota_pools"]):
        effective = _effective_pool(pool_id, catalog, runtime_state)
        quota_pool_runtime[pool_id] = {
            key: effective.get(key)
            for key in (
                "max_concurrency",
                "state_active_sessions",
                "observed_physical_sessions",
                "physical_lifecycle_sessions",
                "active_sessions",
                "active_sessions_source",
                "_state_error",
            )
            if key in effective
        }
        quota_pool_runtime[pool_id].update(_quota_view(
            effective,
            effective.get("_quota_observation") or _claude_provider_observation(pool_id, state)
            or observations.get(pool_id),
            current=current,
        ))
        if effective.get("_quota_defect"):
            quota_pool_runtime[pool_id]["reason"] = effective["_quota_defect"]
        relayed = _claude_relay_advisory(pool_id, state) if current else None
        if relayed is not None:
            quota_pool_runtime[pool_id]["relay_advisory"] = relayed
    return {
        **body,
        "inventory_sha256": inventory_sha256,
        "claude_credential_commitment": _claude_credential_commitment(),
        "coding_agent_process_lifecycle": physical_occupancy,
        "quota_pool_runtime": quota_pool_runtime,
    }


def canonical_execution_route(
    task_class: str,
    changed_files: int = 1,
    duration_minutes: int = 30,
    novelty: str = "medium",
    risk_flags: list[str] | None = None,
    latency_priority: bool = False,
    need_review: bool = False,
    verification_policy: str | None = None,
    effect_profile: str = "candidate",
) -> dict[str, Any]:
    """Return the single canonical execution-routing decision."""
    catalog, validation = _load_catalog()
    (
        task_value,
        changed_value,
        duration_value,
        novelty_value,
        flags,
        latency_value,
        review_value,
    ) = _validate_request(
        task_class,
        changed_files,
        duration_minutes,
        novelty,
        risk_flags,
        latency_priority,
        need_review,
        catalog,
    )
    controller_id = catalog["policy"]["controller_route"]
    controller_route = _route_map(catalog)[controller_id]
    controller_model = catalog["models"][controller_route["model"]]
    controller_owned = set(catalog["policy"].get("controller_owned_task_classes", []))
    task = catalog["task_classes"].get(task_value)
    direct_review_task = bool(task and task.get("independent_review") is True)
    critical_task_class = bool(task and task.get("critical") is True)
    technical_risk_flags = sorted(
        set(flags).intersection(MANDATORY_INDEPENDENT_VERIFICATION_RISK_FLAGS)
    )
    security_review_flags = sorted(set(flags).intersection(SECURITY_REVIEW_RISK_FLAGS))
    sensitive_external_review_flags = sorted(
        set(flags).intersection(SENSITIVE_EXTERNAL_REVIEW_RISK_FLAGS)
    )
    verification_floor_reasons: list[str] = []
    if task_value in MANDATORY_INDEPENDENT_VERIFICATION_TASK_CLASSES:
        verification_floor_reasons.append(f"task_class:{task_value}")
    if critical_task_class:
        verification_floor_reasons.append("task_class:critical")
    if novelty_value == "high":
        verification_floor_reasons.append("novelty:high")
    verification_floor_reasons.extend(
        f"risk_flag:{flag}" for flag in technical_risk_flags
    )
    verification_floor_required = bool(verification_floor_reasons)
    if verification_policy is not None and (
        not isinstance(verification_policy, str)
        or verification_policy not in VERIFICATION_POLICIES
    ):
        raise CodingAgentRouterError(
            "verification_policy must be deterministic, self_review, independent_review or competition"
        )
    if effect_profile not in {"candidate", "delivery"}:
        raise CodingAgentRouterError(
            "effect_profile must be candidate or delivery"
        )
    if direct_review_task:
        if verification_policy not in (None, "independent_review"):
            raise CodingAgentRouterError(
                "independent review task requires verification_policy=independent_review"
            )
        verification_policy_value = "independent_review"
    elif review_value:
        if verification_policy not in (None, "independent_review"):
            raise CodingAgentRouterError(
                "need_review requires verification_policy=independent_review"
            )
        verification_policy_value = "independent_review"
    elif verification_floor_required:
        if verification_policy not in (None, "self_review", "independent_review"):
            raise CodingAgentRouterError(
                "verification floor requires verification_policy=self_review "
                "or independent_review; run competition through the separate contrast surface"
            )
        verification_policy_value = verification_policy or "self_review"
    else:
        verification_policy_value = verification_policy or "deterministic"
    independent_review_required = bool(
        direct_review_task or review_value
        or verification_policy_value == "independent_review"
    )
    self_review_required = verification_policy_value == "self_review"
    if effect_profile == "delivery" and verification_policy_value not in {
        "self_review", "independent_review",
    }:
        raise CodingAgentRouterError(
            "effect_profile=delivery requires verification_policy=self_review or independent_review"
        )
    # Routing chooses the obligation, not a PASS: Captain and the PR gate
    # still validate substantive, exact-diff review evidence before merging.
    external_review_requested = independent_review_required
    external_review_block_reasons = [
        f"sensitive_context:{flag}" for flag in sensitive_external_review_flags
    ]
    external_review_selection_allowed = bool(
        external_review_requested and not external_review_block_reasons
    )
    review_task_class: str | None = (
        "security-review"
        if security_review_flags
        else task_value
        if direct_review_task
        else "independent-review"
        if independent_review_required
        else None
    )
    common = {
        "changed_files": changed_value,
        "duration_minutes": duration_value,
        "novelty": novelty_value,
        "risk_flags": flags,
        "latency_priority": latency_value,
    }
    input_value = {
        **common,
        "need_review": review_value,
        "verification_policy": verification_policy_value,
    }

    scoped_writer_allowed = not direct_review_task and task_value not in controller_owned
    scoped_writer: dict[str, Any] | None = None
    scoped_writer_fallbacks: list[dict[str, Any]] = []
    scoped_writer_status = "controller-only" if not scoped_writer_allowed else "not-evaluated"
    scoped_writer_state_error_type: str | None = None
    reviewers: list[dict[str, Any]] = []
    review_fallbacks: list[dict[str, Any]] = []
    review_ranked_candidates: list[dict[str, Any]] = []
    excluded: dict[str, list[str]] = {}
    review_status = "self-review-required" if self_review_required else "not-requested"
    review_state_error_type: str | None = None

    state: dict[str, Any] | None = None
    state_status = "not-required"
    state_error_type: str | None = None
    route_derivations: dict[str, dict[str, Any]] | None = None
    if scoped_writer_allowed or external_review_selection_allowed:
        state, state_status, state_error_type = _current_contrast_state(catalog, validation)
        if state is not None:
            state = {**state, "_physical_pool_occupancy": _physical_pool_occupancy()}
            try:
                route_derivations = _route_derivations(catalog)
            except (AttributeError, CodingAgentRouterError, KeyError, TypeError, ValueError) as exc:
                state = None
                state_status = "router-state-invalid"
                state_error_type = type(exc).__name__

    if scoped_writer_allowed:
        scoped_writer_status = state_status
        scoped_writer_state_error_type = state_error_type
        if state is not None and route_derivations is not None:
            try:
                ranked_writers, writer_excluded = _rank_routes(
                    task_value,
                    catalog,
                    state,
                    reviewer=False,
                    previous_group=None,
                    previous_provider=None,
                    route_derivations=route_derivations,
                    **common,
                )
            except (AttributeError, CodingAgentRouterError, KeyError, TypeError, ValueError) as exc:
                scoped_writer_status = "router-state-invalid"
                scoped_writer_state_error_type = type(exc).__name__
                excluded["scoped-writer:state"] = [scoped_writer_state_error_type]
            else:
                excluded.update(
                    {
                        f"scoped-writer:{route_id}": reasons
                        for route_id, reasons in writer_excluded.items()
                    }
                )
                execution_writers: list[dict[str, Any]] = []
                for candidate in ranked_writers:
                    exclusion_reason = _automatic_scoped_writer_exclusion_reason(candidate)
                    if exclusion_reason is None:
                        execution_writers.append(candidate)
                        continue
                    excluded[f"scoped-writer:{candidate['route']}"] = [exclusion_reason]
                if execution_writers:
                    scoped_writer = execution_writers[0]
                    scoped_writer_fallbacks = execution_writers[1:6]
                    scoped_writer_status = "recommended"
                else:
                    scoped_writer_status = "no-eligible-scoped-writer"
        elif state_error_type is not None:
            excluded["scoped-writer:state"] = [state_error_type]

    if external_review_selection_allowed:
        if review_task_class is None:
            raise CodingAgentRouterError(
                "independent review selection requires a review task class"
            )
        review_status = state_status
        review_state_error_type = state_error_type
        review_primary_group = controller_route["independence_group"]
        review_primary_provider = controller_model["provider_family"]
        if scoped_writer is not None:
            review_primary_group = scoped_writer["independence_group"]
            review_primary_provider = scoped_writer["provider_family"]
        if state is not None and route_derivations is not None:
            try:
                ranked, review_excluded = _rank_routes(
                    review_task_class,
                    catalog,
                    state,
                    reviewer=True,
                    previous_group=review_primary_group,
                    previous_provider=review_primary_provider,
                    route_derivations=route_derivations,
                    **common,
                )
            except (AttributeError, CodingAgentRouterError, KeyError, TypeError, ValueError) as exc:
                review_state_error_type = type(exc).__name__
                review_status = "router-state-invalid"
                excluded["reviewer:state"] = [review_state_error_type]
            else:
                excluded.update(
                    {
                        f"reviewer:{route_id}": reasons
                        for route_id, reasons in review_excluded.items()
                    }
                )
                if ranked:
                    review_ranked_candidates = list(ranked)
                    selected_reviewer = ranked[0]
                    if direct_review_task:
                        primary_review_exceptions = set(
                            catalog["policy"]["direct_work_policy"].get(
                                "primary_review_route_exceptions", []
                            )
                        )
                        primary_candidates = [
                            candidate
                            for candidate in ranked
                            if candidate.get("primary_review_authority") is True
                            and candidate.get("route") in primary_review_exceptions
                            and candidate.get("execution_eligible_if_separately_authorized") is True
                        ]
                        if primary_candidates:
                            selected_reviewer = primary_candidates[0]
                    reviewers.append(selected_reviewer)
                    review_fallbacks = [
                        candidate
                        for candidate in ranked
                        if candidate.get("route") != selected_reviewer.get("route")
                    ][:5]
                    review_status = "recommended"
                else:
                    review_status = "no-independent-review-route"
        elif state_error_type is not None:
            excluded["reviewer:state"] = [state_error_type]
    elif external_review_requested:
        review_status = "external-review-blocked-sensitive-context"
        excluded["reviewer:policy"] = list(external_review_block_reasons)

    executable_review_candidates = [
        candidate
        for candidate in review_ranked_candidates
        if candidate.get("execution_eligible_if_separately_authorized") is True
    ]
    if (
        effect_profile == "delivery"
        and independent_review_required
        and executable_review_candidates
        and (
            not reviewers
            or reviewers[0].get("execution_eligible_if_separately_authorized")
            is not True
        )
    ):
        selected_delivery_reviewer = executable_review_candidates[0]
        reviewers = [selected_delivery_reviewer]
        review_fallbacks = [
            candidate
            for candidate in review_ranked_candidates
            if candidate.get("route") != selected_delivery_reviewer.get("route")
        ][:5]

    selected_reviewer = reviewers[0] if reviewers else None
    review_gap_value = max(
        0,
        (1 if independent_review_required else 0)
        - len(executable_review_candidates),
    )
    delivery_review_ready = (
        not independent_review_required or bool(executable_review_candidates)
    )
    external_primary_review = bool(
        direct_review_task
        and isinstance(selected_reviewer, dict)
        and selected_reviewer.get("primary_review_authority") is True
        and selected_reviewer.get("route")
        in set(
            catalog["policy"]["direct_work_policy"].get(
                "primary_review_route_exceptions", []
            )
        )
    )
    primary_role = (
        "external-primary-reviewer"
        if external_primary_review
        else "controller-reviewer"
        if direct_review_task
        else "controller-integrator"
    )
    if external_primary_review:
        reason = "catalogued external primary reviewer owns the substantive review verdict; controller retains process authority"
    elif direct_review_task:
        reason = "controller review is canonical; external review is supplementary"
    elif task_value in controller_owned:
        reason = "controller-owned task class"
    else:
        reason = "controller integration is canonical; implementation may be delegated to a scoped writer"
    executor = (
        "scoped_writer"
        if scoped_writer_allowed and scoped_writer is not None
        else "controller"
    )
    writer_route = (
        str(scoped_writer["route"])
        if executor == "scoped_writer" and scoped_writer is not None
        else controller_id
    )
    if executor == "scoped_writer":
        executor_reason = "eligible lane-scoped writer selected; controller remains integrator"
    elif external_primary_review:
        executor_reason = "controller orchestrates the read-only primary external review; mutable integration authority is unchanged"
    elif direct_review_task:
        executor_reason = "review task is controller-owned; external review remains advisory"
    elif task_value in controller_owned:
        executor_reason = "task class is controller-owned"
    else:
        executor_reason = f"no eligible scoped writer selected ({scoped_writer_status}); controller fallback"
    if effect_profile == "delivery" and executor != "scoped_writer":
        raise CodingAgentRouterError(
            "effect_profile=delivery requires an eligible scoped_writer route"
        )
    if effect_profile == "delivery" and not delivery_review_ready:
        raise CodingAgentRouterError(
            "effect_profile=delivery requires an available independent reviewer route"
        )
    risk = {
        "flags": flags,
        "novelty": novelty_value,
        "critical_task_class": critical_task_class,
    }
    body = {
        "schema_version": 2,
        "routing_contract_version": "agent-execution-fabric-routing-v1",
        "decision": "controller",
        "decision_semantics": "integration_owner_compatibility",
        "integration_owner": "controller",
        "executor": executor,
        "writer_route": writer_route,
        "effect_profile": effect_profile,
        "verification_policy": verification_policy_value,
        "independent_review_required": independent_review_required,
        "self_review_required": self_review_required,
        "review_task_class": review_task_class,
        "external_review_selection_allowed": external_review_selection_allowed,
        "external_review_block_reasons": external_review_block_reasons,
        "verification_floor": {
            "required": verification_floor_required,
            "reasons": verification_floor_reasons,
        },
        "risk": risk,
        "executor_reason": executor_reason,
        "catalog_sha256": validation["catalog_sha256"],
        "task_class": task_value,
        "primary_role": primary_role,
        "controller": controller_id,
        "reason": reason,
        "input": input_value,
        "direct_work_required": executor == "controller" and not direct_review_task,
        "direct_review_required": direct_review_task,
        "direct_implementation_required": False,
        "controller_integration_required": True,
        "delegated_scoped_writers_allowed": True,
        "external_primary_writer_forbidden": False,
        "external_primary_reviewer_forbidden": not external_primary_review,
        "review_authority": "external-primary" if external_primary_review else "controller-primary",
        "primary_reviewer_route": (
            selected_reviewer.get("route")
            if external_primary_review and isinstance(selected_reviewer, dict)
            else controller_id if direct_review_task else None
        ),
        "capacity_fallback_to_external_writer": True,
        "operator_owns": catalog["policy"]["direct_work_policy"]["operator_owns"],
        "scoped_writer_allowed": scoped_writer_allowed,
        "scoped_writer": scoped_writer,
        "scoped_writer_fallbacks": scoped_writer_fallbacks,
        "scoped_writer_status": scoped_writer_status,
        "scoped_writer_state_error_type": scoped_writer_state_error_type,
        "work_acquire_tool": "grabowski_work_acquire",
        "reviewers": reviewers,
        "review_fallbacks": review_fallbacks,
        "review_capacity": _review_capacity(catalog, selected_reviewer, review_fallbacks),
        "review_status": review_status,
        "review_state_error_type": review_state_error_type,
        "review_gap": review_gap_value,
        "review_quorum": {
            "direct_operator": 0 if external_primary_review else 1,
            "external_authoritative_target": 1 if external_primary_review else 0,
            "external_advisory_target": (
                0 if external_primary_review else 1 if external_review_requested else 0
            ),
        },
        "contrast_programming": {
            "allowed": not direct_review_task,
            "requires_explicit_request": True,
            "route_tool": "grabowski_coding_agent_route",
            "route_selector": "coding-agent-catalog",
            "start_tool": "grabowski_agent_competition_start",
            "concrete_route_id_required_for_canonical_start": True,
            "paid_routes_require_explicit_authorization": True,
            "authority": "advisory_only",
            "automatic_patch_apply": False,
        },
        "single_mutating_writer": True,
        "single_mutating_writer_scope": "overlapping-resource-lane",
        "single_authoritative_mutating_writer": True,
        "authoritative_implementation_remains_direct": executor == "controller" and not direct_review_task,
        "delegated_writer_artifacts_require_controller_integration": True,
        "final_integrator": catalog["policy"]["final_integrator"],
        "automatic_execution_authorized": True,
        "automatic_execution_authorization_scope": catalog["policy"].get(
            "automatic_execution_authorization_scope"
        ),
        "external_results_advisory": catalog["policy"].get("external_results_advisory", True),
        "external_results_authority": catalog["policy"].get("external_results_authority"),
        "excluded": excluded,
        "does_not_establish": [
            "execution_authority",
            "candidate_correctness",
            "merge_readiness",
            "external_route_availability",
            "external_primary_authority",
        ],
    }
    return {**body, "recommendation_sha256": _canonical_sha256(body)}


@mcp.tool(name="grabowski_coding_agent_route", annotations=READ_ONLY)
def grabowski_coding_agent_route(
    task_class: str,
    changed_files: int = 1,
    duration_minutes: int = 30,
    novelty: str = "medium",
    risk_flags: list[str] | None = None,
    latency_priority: bool = False,
    need_review: bool = False,
    verification_policy: str | None = None,
    effect_profile: str = "candidate",
) -> dict[str, Any]:
    """Route execution canonically as controller or lane-scoped writer plus verification policy."""
    return canonical_execution_route(
        task_class,
        changed_files=changed_files,
        duration_minutes=duration_minutes,
        novelty=novelty,
        risk_flags=risk_flags,
        latency_priority=latency_priority,
        need_review=need_review,
        verification_policy=verification_policy,
        effect_profile=effect_profile,
    )
