from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import hashlib
import json
import re
import time
from typing import Any


SCHEMA_VERSION = 1
KIND = "grabowski.lane_closeout_assessment"
SHA = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
LANE_ID = re.compile(r"[0-9a-f]{32}\Z")
TERMINAL_CLOSEOUT_STATES = frozenset(
    {
        "pr_opened",
        "pr_updated",
        "pr_merged",
        "deployed",
        "candidate_adopted",
        "successor_handoff",
        "no_change_proven",
        "blocked_with_durable_followup",
    }
)
WRITER_STATES = frozenset(
    {
        "launching",
        "running",
        "completed",
        "failed",
        "timed_out",
        "signalled",
        "cancelled",
        "outcome_unknown",
    }
)
ACTIVE_WRITER_STATES = frozenset({"launching", "running"})
TERMINAL_WRITER_STATES = WRITER_STATES - ACTIVE_WRITER_STATES
PR_STATES = frozenset({"open", "closed", "merged"})
PR_ORIGINS = frozenset({"opened", "updated"})
MAX_IDENTITY_LENGTH = 512

AuditAppender = Callable[[dict[str, Any]], str | None]


@dataclass(frozen=True)
class LaneCloseoutObservation:
    lane_id: str
    repository: str
    workspace: str
    branch: str
    base_revision: str
    writer_state: str
    task_active: bool | None
    process_active: bool | None
    lease_active: bool | None
    git_dirty: bool | None
    head_sha: str | None = None
    remote_head_sha: str | None = None
    ahead_commits: int | None = None
    behind_commits: int | None = None
    pr_number: int | None = None
    pr_state: str | None = None
    pr_head_sha: str | None = None
    pr_origin: str | None = None
    merged_sha: str | None = None
    deployed_sha: str | None = None
    no_change_proven: bool = False
    candidate_id: str | None = None
    adoption_receipt_sha256: str | None = None
    adoption_commit_sha: str | None = None
    durable_followup_id: str | None = None
    readback_errors: tuple[str, ...] = ()


class LaneCloseoutError(RuntimeError):
    pass


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def sha256_json(value: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def _validate_successor_handoff_assessment(value: Mapping[str, Any]) -> None:
    binding = value.get("successor_handoff")
    required = {
        "schema_version",
        "kind",
        "predecessor_lane_id",
        "successor_lane_id",
        "predecessor_head_sha",
        "successor_head_sha",
        "successor_receipt_sha256",
        "pr_number",
    }
    if not isinstance(binding, Mapping) or set(binding) != required:
        raise LaneCloseoutError("successor handoff assessment binding is invalid")
    if (
        binding.get("schema_version") != 1
        or binding.get("kind") != "grabowski.work_lane_successor_handoff"
    ):
        raise LaneCloseoutError("successor handoff assessment binding identity is invalid")
    predecessor_lane = binding.get("predecessor_lane_id")
    successor_lane = binding.get("successor_lane_id")
    predecessor_head = binding.get("predecessor_head_sha")
    successor_head = binding.get("successor_head_sha")
    successor_receipt = binding.get("successor_receipt_sha256")
    pr_number = binding.get("pr_number")
    if not isinstance(predecessor_lane, str) or LANE_ID.fullmatch(predecessor_lane) is None:
        raise LaneCloseoutError("successor handoff predecessor lane is invalid")
    if not isinstance(successor_lane, str) or LANE_ID.fullmatch(successor_lane) is None:
        raise LaneCloseoutError("successor handoff successor lane is invalid")
    if predecessor_lane == successor_lane:
        raise LaneCloseoutError("successor handoff successor must differ from predecessor")
    if not isinstance(predecessor_head, str) or SHA.fullmatch(predecessor_head) is None:
        raise LaneCloseoutError("successor handoff predecessor head is invalid")
    if not isinstance(successor_head, str) or SHA.fullmatch(successor_head) is None:
        raise LaneCloseoutError("successor handoff successor head is invalid")
    if not isinstance(successor_receipt, str) or SHA256.fullmatch(successor_receipt) is None:
        raise LaneCloseoutError("successor handoff successor receipt is invalid")
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
        raise LaneCloseoutError("successor handoff PR number is invalid")
    if value.get("lane_id") != predecessor_lane:
        raise LaneCloseoutError("successor handoff predecessor lane binding drifted")
    if value.get("terminal_head_sha") != predecessor_head:
        raise LaneCloseoutError("successor handoff predecessor head binding drifted")
    if value.get("observation_sha256") != sha256_json(dict(binding)):
        raise LaneCloseoutError("successor handoff observation digest mismatch")


def validate_terminal_assessment(value: Mapping[str, Any]) -> dict[str, Any]:
    """Validate an exact terminal assess() result before durable reuse."""
    if not isinstance(value, Mapping):
        raise LaneCloseoutError("terminal closeout assessment must be a mapping")
    if value.get("phase") != "terminal" or value.get("closeout_state") not in TERMINAL_CLOSEOUT_STATES:
        raise LaneCloseoutError("lane closeout assessment is not terminal")
    terminal_head_sha = value.get("terminal_head_sha")
    if terminal_head_sha is not None and (
        not isinstance(terminal_head_sha, str) or SHA.fullmatch(terminal_head_sha) is None
    ):
        raise LaneCloseoutError("terminal closeout assessment head is invalid")
    durable_followup_id = value.get("durable_followup_id")
    if durable_followup_id is not None and (
        not isinstance(durable_followup_id, str)
        or durable_followup_id != durable_followup_id.strip()
        or not durable_followup_id
        or len(durable_followup_id) > MAX_IDENTITY_LENGTH
        or any(character in durable_followup_id for character in "\r\n\x00")
    ):
        raise LaneCloseoutError("terminal closeout durable followup id is invalid")
    if (
        durable_followup_id is not None
        and value.get("closeout_state") != "blocked_with_durable_followup"
    ):
        raise LaneCloseoutError(
            "terminal closeout durable followup id requires blocked followup state"
        )
    legacy_observation_sha256 = value.get("legacy_observation_sha256")
    if legacy_observation_sha256 is not None and (
        not isinstance(legacy_observation_sha256, str)
        or SHA256.fullmatch(legacy_observation_sha256) is None
    ):
        raise LaneCloseoutError(
            "terminal closeout legacy observation digest is invalid"
        )
    if legacy_observation_sha256 is not None and (
        value.get("closeout_state") != "blocked_with_durable_followup"
        or durable_followup_id is None
    ):
        raise LaneCloseoutError(
            "terminal closeout legacy observation digest requires "
            "blocked followup state with persisted id"
        )
    if value.get("closeout_state") == "successor_handoff":
        _validate_successor_handoff_assessment(value)
    elif "successor_handoff" in value:
        raise LaneCloseoutError("non-handoff assessment contains successor handoff binding")
    publication_head = value.get("published_head_sha")
    descendant = "open_pr_descendant_head_bound" in value.get("reason_codes", [])
    if descendant != ("published_head_sha" in value) or (
        descendant and (
            value.get("closeout_state") not in {"pr_opened", "pr_updated"}
            or not isinstance(publication_head, str)
            or SHA.fullmatch(publication_head) is None
            or terminal_head_sha is None
            or publication_head == terminal_head_sha
            or value.get("lease_release_ready") is not True
        )
    ):
        raise LaneCloseoutError("terminal descendant publication binding is invalid")
    supplied = value.get("assessment_sha256")
    material = {
        key: item for key, item in value.items()
        if key not in {"assessment_sha256", "audit_record_sha256", "does_not_establish"}
    }
    if not isinstance(supplied, str) or SHA256.fullmatch(supplied) is None or supplied != sha256_json(material):
        raise LaneCloseoutError("terminal closeout assessment digest mismatch")
    return dict(value)


def _identity(value: Any, field: str, *, optional: bool = False) -> str | None:
    if value is None and optional:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string")
    normalized = value.strip()
    if not normalized or len(normalized) > MAX_IDENTITY_LENGTH:
        raise ValueError(f"{field} must be a bounded non-empty string")
    if any(character in normalized for character in "\r\n\x00"):
        raise ValueError(f"{field} contains an invalid control character")
    return normalized


def _sha(value: Any, field: str, *, optional: bool = False) -> str | None:
    if value is None and optional:
        return None
    if not isinstance(value, str) or SHA.fullmatch(value) is None:
        raise ValueError(f"{field} must be a lowercase Git object id")
    return value


def _sha256(value: Any, field: str, *, optional: bool = False) -> str | None:
    if value is None and optional:
        return None
    if not isinstance(value, str) or SHA256.fullmatch(value) is None:
        raise ValueError(f"{field} must be a lowercase SHA-256")
    return value


def _boolean(value: Any, field: str, *, allow_null: bool = True) -> bool | None:
    if value is None:
        if allow_null:
            return None
        raise ValueError(f"{field} must be a boolean")
    if not isinstance(value, bool):
        raise ValueError(
            f"{field} must be a boolean" + (" or null" if allow_null else "")
        )
    return value


def _count(value: Any, field: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{field} must be a non-negative integer or null")
    return value


def _timestamp(value: int | None) -> int:
    result = int(time.time()) if value is None else value
    if isinstance(result, bool) or not isinstance(result, int) or result < 0:
        raise ValueError("observed_at_unix must be a non-negative integer")
    return result


def _validated(observation: LaneCloseoutObservation) -> dict[str, Any]:
    writer_state = _identity(observation.writer_state, "writer_state")
    if writer_state not in WRITER_STATES:
        raise ValueError(f"unsupported writer_state: {writer_state}")
    pr_state = _identity(observation.pr_state, "pr_state", optional=True)
    if pr_state is not None and pr_state not in PR_STATES:
        raise ValueError(f"unsupported pr_state: {pr_state}")
    pr_origin = _identity(observation.pr_origin, "pr_origin", optional=True)
    if pr_origin is not None and pr_origin not in PR_ORIGINS:
        raise ValueError(f"unsupported pr_origin: {pr_origin}")
    if observation.pr_number is not None and (
        isinstance(observation.pr_number, bool)
        or not isinstance(observation.pr_number, int)
        or observation.pr_number < 1
    ):
        raise ValueError("pr_number must be a positive integer or null")
    errors: list[str] = []
    for value in observation.readback_errors:
        normalized = _identity(value, "readback_error")
        if normalized is not None:
            errors.append(normalized)
    data = {
        "lane_id": _identity(observation.lane_id, "lane_id"),
        "repository": _identity(observation.repository, "repository"),
        "workspace": _identity(observation.workspace, "workspace"),
        "branch": _identity(observation.branch, "branch"),
        "base_revision": _sha(observation.base_revision, "base_revision"),
        "writer_state": writer_state,
        "task_active": _boolean(observation.task_active, "task_active"),
        "process_active": _boolean(observation.process_active, "process_active"),
        "lease_active": _boolean(observation.lease_active, "lease_active"),
        "git_dirty": _boolean(observation.git_dirty, "git_dirty"),
        "head_sha": _sha(observation.head_sha, "head_sha", optional=True),
        "remote_head_sha": _sha(
            observation.remote_head_sha, "remote_head_sha", optional=True
        ),
        "ahead_commits": _count(observation.ahead_commits, "ahead_commits"),
        "behind_commits": _count(observation.behind_commits, "behind_commits"),
        "pr_number": observation.pr_number,
        "pr_state": pr_state,
        "pr_head_sha": _sha(
            observation.pr_head_sha, "pr_head_sha", optional=True
        ),
        "pr_origin": pr_origin,
        "merged_sha": _sha(
            observation.merged_sha, "merged_sha", optional=True
        ),
        "deployed_sha": _sha(
            observation.deployed_sha, "deployed_sha", optional=True
        ),
        # Terminal no-change closeout accepts only the exact boolean True.
        # Truthy non-booleans (e.g. "yes", 1) must not become terminal proof.
        "no_change_proven": _boolean(
            observation.no_change_proven, "no_change_proven", allow_null=False
        ),
        "candidate_id": _sha256(
            observation.candidate_id, "candidate_id", optional=True
        ),
        "adoption_receipt_sha256": _sha256(
            observation.adoption_receipt_sha256,
            "adoption_receipt_sha256",
            optional=True,
        ),
        "adoption_commit_sha": _sha(
            observation.adoption_commit_sha, "adoption_commit_sha", optional=True
        ),
        "durable_followup_id": _identity(
            observation.durable_followup_id,
            "durable_followup_id",
            optional=True,
        ),
        "readback_errors": sorted(set(errors)),
    }
    adoption_binding = (
        data["candidate_id"],
        data["adoption_receipt_sha256"],
        data["adoption_commit_sha"],
    )
    if any(value is not None for value in adoption_binding) and not all(
        value is not None for value in adoption_binding
    ):
        raise ValueError(
            "candidate adoption closeout requires candidate_id, "
            "adoption_receipt_sha256, and adoption_commit_sha together"
        )
    return data


def _terminal_result(
    data: Mapping[str, Any],
    closeout_state: str,
    reasons: list[str],
) -> dict[str, Any]:
    if closeout_state not in TERMINAL_CLOSEOUT_STATES:
        raise ValueError(f"invalid terminal closeout state: {closeout_state}")
    result = {
        "phase": "terminal",
        "closeout_state": closeout_state,
        "action_required": False,
        "reason_codes": reasons,
        "recovery_actions": [],
        "lease_release_ready": closeout_state != "blocked_with_durable_followup",
        "workspace_cleanup_ready": False,
        "lane_id": data["lane_id"],
    }
    if closeout_state == "blocked_with_durable_followup":
        result["durable_followup_id"] = data["durable_followup_id"]
    return result


def _rescue_result(
    data: Mapping[str, Any],
    reasons: list[str],
    actions: list[str],
) -> dict[str, Any]:
    ordered: list[str] = []
    for value in ["preserve_workspace_and_leases", *actions]:
        if value not in ordered:
            ordered.append(value)
    return {
        "phase": "rescue_required",
        "closeout_state": None,
        "action_required": True,
        "reason_codes": reasons,
        "recovery_actions": ordered,
        "lease_release_ready": False,
        "workspace_cleanup_ready": False,
        "lane_id": data["lane_id"],
    }


def classify(
    observation: LaneCloseoutObservation, *, verified_descendant_publication: bool = False
) -> dict[str, Any]:
    """Classify lane completion without performing Git, process, lease, or PR effects."""

    data = _validated(observation)
    reasons: list[str] = []
    actions: list[str] = []

    # Active liveness is higher priority than any terminal readback closeout.
    # A still-running writer/task/process must stay non-terminal active even when
    # readback failed and a durable followup id is already bound.
    if (
        data["writer_state"] in ACTIVE_WRITER_STATES
        or data["task_active"] is True
        or data["process_active"] is True
    ):
        return {
            "phase": "active",
            "closeout_state": None,
            "action_required": False,
            "reason_codes": ["writer_or_process_active"],
            "recovery_actions": [],
            "lease_release_ready": False,
            "workspace_cleanup_ready": False,
            "lane_id": data["lane_id"],
        }

    liveness_unknown = data["task_active"] is None or data["process_active"] is None
    if data["readback_errors"]:
        reasons.extend(f"readback_error:{value}" for value in data["readback_errors"])
        actions.append("refresh_git_task_process_and_pr_readback")
        # Unknown liveness with readback errors must never become terminal
        # blocked_with_durable_followup; only known-inactive liveness may.
        if liveness_unknown:
            if data["task_active"] is None:
                reasons.append("observation_unknown:task_active")
            if data["process_active"] is None:
                reasons.append("observation_unknown:process_active")
            actions.append("create_durable_followup")
            return _rescue_result(data, reasons, actions)
        if data["durable_followup_id"] is not None:
            return _terminal_result(
                data,
                "blocked_with_durable_followup",
                [*reasons, "durable_followup_bound"],
            )
        actions.append("create_durable_followup")
        return _rescue_result(data, reasons, actions)

    unknown = [
        field
        for field in (
            "task_active",
            "process_active",
            "lease_active",
            "git_dirty",
        )
        if data[field] is None
    ]
    if unknown:
        reasons.extend(f"observation_unknown:{field}" for field in unknown)
        actions.extend(
            ["refresh_git_task_process_and_pr_readback", "create_durable_followup"]
        )
        return _rescue_result(data, reasons, actions)

    head = data["head_sha"]
    remote = data["remote_head_sha"]
    pr_head = data["pr_head_sha"]

    if data["deployed_sha"] is not None:
        deploy_sources = {value for value in (head, data["merged_sha"]) if value}
        if data["deployed_sha"] in deploy_sources:
            # deployed is lease-release-ready only when the deployed head is
            # bound and the workspace is clean with zero unpushed commits.
            # Missing ahead observation, dirty, or ahead must not release.
            deployed_clean = (
                data["git_dirty"] is False and data["ahead_commits"] == 0
            )
            if deployed_clean:
                return _terminal_result(
                    data, "deployed", ["deployment_head_bound"]
                )
            if data["git_dirty"] is not False:
                reasons.append("valuable_dirty_state")
                actions.extend(
                    ["bind_successor_controller", "commit_validated_changes"]
                )
            if data["ahead_commits"] is None:
                reasons.append("ahead_count_unobserved")
                actions.append("refresh_git_branch_readback")
            elif data["ahead_commits"] > 0:
                reasons.append("unpushed_commits")
                actions.append("push_exact_branch_head")
        else:
            reasons.append("deployed_head_mismatch")
            actions.append("verify_deployment_and_repository_heads")

    if data["pr_state"] == "merged":
        head_bound_to_merged = (
            head is not None
            and data["merged_sha"] is not None
            and head == data["merged_sha"]
        )
        head_matches_pr = (
            head is not None and pr_head is not None and head == pr_head
        )
        merged_clean = (
            data["git_dirty"] is False and data["ahead_commits"] == 0
        )
        if (head_bound_to_merged or head_matches_pr) and merged_clean:
            return _terminal_result(data, "pr_merged", ["merged_pr_observed"])
        if head is None:
            reasons.append("merged_head_unbound")
            actions.append("verify_pr_and_workspace_heads")
        elif not head_bound_to_merged and not head_matches_pr:
            reasons.append("merged_head_mismatch")
            actions.append("verify_pr_and_workspace_heads")
        if data["git_dirty"] is not False:
            reasons.append("valuable_dirty_state")
            actions.extend(["bind_successor_controller", "commit_validated_changes"])
        if data["ahead_commits"] is None:
            reasons.append("ahead_count_unobserved")
            actions.append("refresh_git_branch_readback")
        elif data["ahead_commits"] > 0:
            reasons.append("unpushed_commits")
            actions.append("push_exact_branch_head")

    open_pr_complete = bool(
        data["pr_state"] == "open"
        and data["pr_number"] is not None
        and head is not None
        and remote == head
        and pr_head == head
        and data["git_dirty"] is False
        and data["ahead_commits"] == 0
    )
    if open_pr_complete:
        state = "pr_updated" if data["pr_origin"] == "updated" else "pr_opened"
        return _terminal_result(data, state, ["open_pr_exact_head_bound"])

    # Only the native publication readback may establish ancestry. Generic
    # caller observations continue to require exact published-head equality.
    if (
        verified_descendant_publication is True
        and data["pr_state"] == "open"
        and data["pr_number"] is not None
        and head is not None
        and remote is not None
        and remote != head
        and pr_head == remote
        and data["git_dirty"] is False
        and data["ahead_commits"] == 0
    ):
        state = "pr_updated" if data["pr_origin"] == "updated" else "pr_opened"
        return {
            **_terminal_result(data, state, ["open_pr_descendant_head_bound"]),
            "published_head_sha": remote,
        }

    candidate_adoption_bound = bool(
        data["candidate_id"] is not None
        and data["adoption_receipt_sha256"] is not None
        and data["adoption_commit_sha"] is not None
    )
    if (
        candidate_adoption_bound
        and data["lease_active"] is True
        and data["git_dirty"] is False
        and head == data["adoption_commit_sha"]
    ):
        return _terminal_result(
            data,
            "candidate_adopted",
            ["candidate_adoption_receipt_bound"],
        )

    no_change_complete = bool(
        data["no_change_proven"] is True
        and data["git_dirty"] is False
        and data["ahead_commits"] == 0
        and head is not None
        and (head == data["base_revision"] or head == remote)
    )
    if no_change_complete:
        return _terminal_result(data, "no_change_proven", ["no_change_exactly_proven"])

    if data["durable_followup_id"] is not None:
        return _terminal_result(
            data,
            "blocked_with_durable_followup",
            ["durable_followup_bound"],
        )

    if data["writer_state"] == "outcome_unknown":
        reasons.append("writer_outcome_unknown")
        actions.append("refresh_git_task_process_and_pr_readback")
    if data["git_dirty"] and "valuable_dirty_state" not in reasons:
        reasons.append("valuable_dirty_state")
        actions.extend(["bind_successor_controller", "commit_validated_changes"])
    if data["ahead_commits"] is None:
        if "ahead_count_unobserved" not in reasons:
            reasons.append("ahead_count_unobserved")
            actions.append("refresh_git_branch_readback")
    elif data["ahead_commits"] > 0:
        if "unpushed_commits" not in reasons:
            reasons.append("unpushed_commits")
            actions.append("push_exact_branch_head")
    if head is not None and remote is not None and remote != head:
        reasons.append("remote_head_mismatch")
        actions.append("push_or_reconcile_exact_branch_head")
    if data["pr_state"] == "open" and pr_head != head:
        reasons.append("pr_head_mismatch")
        actions.append("update_pr_to_exact_branch_head")
    if data["pr_state"] is None and data["no_change_proven"] is not True:
        reasons.append("pr_or_no_change_closeout_missing")
        actions.append("create_or_update_pr")
    if data["pr_state"] == "closed":
        reasons.append("pr_closed_without_terminal_integration")
        actions.append("create_durable_followup_or_replacement_pr")
    if data["writer_state"] in TERMINAL_WRITER_STATES and not reasons:
        reasons.append("terminal_writer_without_closeout_evidence")
        actions.append("refresh_git_task_process_and_pr_readback")
    actions.append("create_durable_followup")
    return _rescue_result(data, reasons, actions)


def assess_successor_handoff(
    *,
    lane_id: str,
    successor_lane_id: str,
    predecessor_head_sha: str,
    successor_head_sha: str,
    successor_receipt_sha256: str,
    pr_number: int,
    observed_at_unix: int | None = None,
    append_audit: AuditAppender | None = None,
) -> dict[str, Any]:
    """Build terminal closeout evidence for one exact verified successor lane.

    This builder validates only the immutable evidence shape. The caller must
    verify the live successor lane, checkout, ancestry and leases before using
    the assessment for effects.
    """
    predecessor_lane = _identity(lane_id, "lane_id")
    successor_lane = _identity(successor_lane_id, "successor_lane_id")
    assert predecessor_lane is not None
    assert successor_lane is not None
    if LANE_ID.fullmatch(predecessor_lane) is None:
        raise ValueError("lane_id must be a 32-character lowercase hex Work Lane id")
    if LANE_ID.fullmatch(successor_lane) is None:
        raise ValueError(
            "successor_lane_id must be a 32-character lowercase hex Work Lane id"
        )
    if predecessor_lane == successor_lane:
        raise ValueError("successor lane must differ from predecessor lane")
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
        raise ValueError("pr_number must be a positive integer")
    predecessor_head = _sha(predecessor_head_sha, "predecessor_head_sha")
    successor_head = _sha(successor_head_sha, "successor_head_sha")
    successor_receipt = _sha256(
        successor_receipt_sha256, "successor_receipt_sha256"
    )
    assert predecessor_head is not None
    assert successor_head is not None
    assert successor_receipt is not None
    binding = {
        "schema_version": 1,
        "kind": "grabowski.work_lane_successor_handoff",
        "predecessor_lane_id": predecessor_lane,
        "successor_lane_id": successor_lane,
        "predecessor_head_sha": predecessor_head,
        "successor_head_sha": successor_head,
        "successor_receipt_sha256": successor_receipt,
        "pr_number": pr_number,
    }
    observed_at = _timestamp(observed_at_unix)
    assessment = _terminal_result(
        {"lane_id": predecessor_lane},
        "successor_handoff",
        ["successor_work_lane_exactly_bound"],
    )
    material = {
        "schema_version": SCHEMA_VERSION,
        "kind": KIND,
        "observed_at_unix": observed_at,
        "observation_sha256": sha256_json(binding),
        "terminal_head_sha": predecessor_head,
        **assessment,
        "successor_handoff": binding,
    }
    assessment_sha256 = sha256_json(material)
    audit_record_sha256: str | None = None
    if append_audit is not None:
        value = append_audit(
            {
                "timestamp_unix": observed_at,
                "operation": "lane-closeout-assessment",
                **material,
                "assessment_sha256": assessment_sha256,
            }
        )
        if value is not None and (
            not isinstance(value, str) or SHA256.fullmatch(value) is None
        ):
            raise LaneCloseoutError("audit appender returned an invalid digest")
        audit_record_sha256 = value
    return {
        **material,
        "assessment_sha256": assessment_sha256,
        "audit_record_sha256": audit_record_sha256,
        "does_not_establish": [
            "successor_live_state_without_caller_revalidation",
            "workspace_cleanup_authority",
            "merge_or_deployment_authority",
        ],
    }


def assess(
    observation: LaneCloseoutObservation,
    *,
    observed_at_unix: int | None = None,
    append_audit: AuditAppender | None = None,
    verified_descendant_publication: bool = False,
) -> dict[str, Any]:
    data = _validated(observation)
    assessment = classify(
        observation, verified_descendant_publication=verified_descendant_publication,
    )
    observed_at = _timestamp(observed_at_unix)
    material = {
        "schema_version": SCHEMA_VERSION,
        "kind": KIND,
        "observed_at_unix": observed_at,
        "observation_sha256": sha256_json(data),
        "terminal_head_sha": (
            data["head_sha"] if assessment.get("phase") == "terminal" else None
        ),
        **assessment,
    }
    if (
        assessment.get("phase") == "terminal"
        and assessment.get("closeout_state") == "blocked_with_durable_followup"
        and data.get("durable_followup_id") is not None
    ):
        material["legacy_observation_sha256"] = material["observation_sha256"]
    assessment_sha256 = sha256_json(material)
    audit_record_sha256: str | None = None
    if append_audit is not None:
        value = append_audit(
            {
                "timestamp_unix": observed_at,
                "operation": "lane-closeout-assessment",
                **material,
                "assessment_sha256": assessment_sha256,
            }
        )
        if value is not None and (
            not isinstance(value, str) or SHA256.fullmatch(value) is None
        ):
            raise LaneCloseoutError("audit appender returned an invalid digest")
        audit_record_sha256 = value
    return {
        **material,
        "assessment_sha256": assessment_sha256,
        "audit_record_sha256": audit_record_sha256,
        "does_not_establish": [
            "process_signal_authority",
            "lease_release_authority",
            "workspace_cleanup_authority",
            "merge_or_deployment_authority",
        ],
    }
