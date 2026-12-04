from __future__ import annotations

from typing import Any, Callable, Mapping

import hashlib
import json
from pathlib import Path
import re

import grabowski_merge_guard

CoreModule = Any
ReceiptHasher = Callable[[Any], str]

CAPTAIN_GATE_DETAIL_MAX_ITEMS = 32
CAPTAIN_GATE_DETAIL_PREVIEW_LIMIT = 256


def _bounded_captain_gates(
    core: CoreModule,
    gates: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    bounded_gates: list[dict[str, Any]] = []
    for gate in gates:
        bounded_gate = dict(gate)
        details = bounded_gate.get("details")
        if (
            isinstance(details, (list, tuple))
            and all(isinstance(entry, (str, bytes)) for entry in details)
        ):
            bounded_details = [
                core._bounded_command_output(
                    entry,
                    limit=CAPTAIN_GATE_DETAIL_PREVIEW_LIMIT,
                )
                for entry in details
            ]
            if len(bounded_details) > CAPTAIN_GATE_DETAIL_MAX_ITEMS:
                visible = bounded_details[: CAPTAIN_GATE_DETAIL_MAX_ITEMS - 1]
                omitted = len(bounded_details) - len(visible)
                visible.append(f"...[truncated {omitted} gate details]")
                bounded_details = visible
            bounded_gate["details"] = bounded_details
        bounded_gates.append(bounded_gate)
    return bounded_gates


def run_mechanic_loop(core: CoreModule, spec: Any, parameters: dict[str, Any], receipt: dict[str, Any], runner: Any, github_runner: Any) -> dict[str, Any]:
    actions = core._mechanic_actions(parameters)
    continue_on_blocked = core._mechanic_bool(parameters, "continue_on_blocked", False)
    core._check(receipt, "normal-grips-only", "pass", ", ".join(action["action"] for action in actions))

    records: list[dict[str, Any]] = []
    stopped_after: int | None = None
    stopped_at_action: str | None = None
    any_child_not_passed = False
    for action in actions:
        child = core.run_grip(
            str(action["grip"]),
            dict(action["parameters"]),
            allow_mutation=bool(action["allow_mutation"]),
            command_runner=runner,
            github_runner=github_runner,
        )
        raw_child_receipt = child.get("receipt") if isinstance(child, dict) else None
        child_status: str | None = None
        child_receipt_sha: str | None = None
        child_receipt = raw_child_receipt if isinstance(raw_child_receipt, dict) else None
        child_error: str | None = None
        if child_receipt is None:
            child_error = f"actions[{action['index']}].child receipt is missing or invalid"
        else:
            raw_child_status = child_receipt.get("status")
            if not isinstance(raw_child_status, str):
                child_error = f"actions[{action['index']}].child receipt status is missing or invalid"
            else:
                child_status = raw_child_status
            raw_child_receipt_sha = child_receipt.get("receipt_sha256")
            if not core._is_sha256_hex(raw_child_receipt_sha):
                child_error = f"actions[{action['index']}].child receipt hash is missing or invalid"
            else:
                child_receipt_sha = raw_child_receipt_sha
        if child_error is not None:
            records.append(core._mechanic_child_error_record(action, child, error=child_error))
            any_child_not_passed = True
            if stopped_after is None:
                stopped_after = action["index"]
                stopped_at_action = str(action["action"])
            if not continue_on_blocked:
                break
            continue
        assert child_receipt is not None
        assert child_status is not None
        assert child_receipt_sha is not None
        mechanic_receipt = {
            "schema_version": 1,
            "role": "mechanic",
            "action": action["action"],
            "target": action["target"],
            "scope": action["scope"],
            "status": child_status,
            "child_receipt_sha256": child_receipt_sha,
            "receipt_path": action["receipt_path"],
            "does_not_establish": [
                "merge_readiness",
                "runtime_correctness",
                "review_completeness",
                "deployment_safety",
            ],
        }
        mechanic_receipt["receipt_sha256"] = core._mechanic_record_sha256(mechanic_receipt)
        record = {
            "index": action["index"],
            "action": action["action"],
            "grip": action["grip"],
            "effect": action["effect"],
            "target": action["target"],
            "scope": action["scope"],
            "risk_level": action["risk_level"],
            "allow_mutation": action["allow_mutation"],
            "receipt_path": action["receipt_path"],
            "receipt_sha256": mechanic_receipt["receipt_sha256"],
            "child_receipt_sha256": child_receipt_sha,
            "receipt_status": child_status,
            "receipt_phase": child_receipt.get("phase"),
            "envelope": action["envelope"],
            "mechanic_receipt": mechanic_receipt,
            "receipt": child_receipt,
            "output": child.get("output", {}),
        }
        records.append(record)
        if child_status != "passed":
            any_child_not_passed = True
            if stopped_after is None:
                stopped_after = action["index"]
                stopped_at_action = str(action["action"])
            if not continue_on_blocked:
                break

    scope_visible = all(isinstance(record.get("target"), dict) and isinstance(record.get("scope"), dict) for record in records)
    receipt_bound = all(core._is_sha256_hex(record.get("receipt_sha256")) for record in records)
    core._check(receipt, "scope-visible", "pass" if scope_visible else "fail", f"actions={len(records)}")
    core._check(receipt, "receipt-per-grip", "pass" if receipt_bound else "fail", f"actions={len(records)}")
    return {
        "schema_version": 1,
        "profile": "mechanic",
        "normal_action_allowlist": sorted(core.MECHANIC_NORMAL_GRIPS),
        "forbidden_effects": list(core.MECHANIC_FORBIDDEN_EFFECTS),
        "requested_action_count": len(actions),
        "executed_action_count": len(records),
        "status": "blocked" if any_child_not_passed else "passed",
        "receipt_status": "blocked" if any_child_not_passed else "passed",
        "complete": not any_child_not_passed and len(records) == len(actions),
        "stopped_after": stopped_after,
        "stopped_at_index": stopped_after,
        "stopped_at_action": stopped_at_action,
        "continue_on_blocked": continue_on_blocked,
        "actions": records,
        "non_claims": [
            "does not expose generic shell execution",
            "does not run Captain-only high-impact actions",
            "does not bypass child grip receipts",
        ],
    }


def _settlement_read_sealed_review(batch_id: str) -> dict[str, Any]:
    from grabowski_self_review_execution import RECEIPT_ROOT, _read_private_json

    # A batch selector, not an arbitrary caller-selected path or signer.
    return _read_private_json(RECEIPT_ROOT / "batches" / (batch_id + ".json"))


def _settlement_read_local_review(
    core: CoreModule, worktree: Path, repo_slug: str, pr: int,
    runner: Any, *, independent_review_required: bool,
) -> dict[str, Any]:
    """Re-evaluate ordinary local review evidence through the installed gate.

    Do not execute code from the proposed PR, infer a risk tier from the
    caller, or treat a locally supplied five-pass summary as a sealed batch.
    The existing gate owns risk classification and semantic self-review
    validation; Captain still owns every execution gate.
    """
    try:
        # The managed runtime already installs this exact module for
        # grabowski-pr-review-gate. No import from the selected checkout.
        import pr_review_gate as gate
    except ImportError as exc:
        raise core.GripPreflightError("settlement_prepare_review_gate_unavailable") from exc

    def worktree_head() -> str:
        root = str(core._git(worktree, runner, [
            "rev-parse", "--show-toplevel",
        ]).get("stdout", "")).strip()
        head = str(core._git(worktree, runner, [
            "rev-parse", "HEAD",
        ]).get("stdout", "")).strip()
        if root != str(worktree) or not core._is_hex_sha(head, lengths=(40,)):
            raise core.GripPreflightError("settlement_prepare_local_review_worktree_invalid")
        # A PR must not publish the evidence that authorizes its own merge.
        for args in (
            ["ls-files", "-z", "--", ".review-audits"],
            ["ls-tree", "-z", "HEAD", "--", ".review-audits"],
        ):
            if core._git(worktree, runner, args).get("stdout") != "":
                raise core.GripPreflightError("settlement_prepare_local_review_tracked")
        return head

    try:
        head = worktree_head()
        review, existing_audit = gate.load_settlement_local_self_review(worktree, pr)
        state = gate.load_pr_state(worktree, pr)
    except core.GripPreflightError:
        raise
    except Exception as exc:
        raise core.GripPreflightError("settlement_prepare_local_review_unavailable") from exc
    live = state.get("pr") if isinstance(state, dict) else None
    diff = state.get("pr_diff_sha256") if isinstance(state, dict) else None
    if (
        not isinstance(live, dict)
        or type(live.get("number")) is not int or live["number"] != pr
        or live.get("headRefOid") != head
        or not core._is_hex_sha(live.get("baseRefOid"), lengths=(40,))
        or live.get("pullFilesEvidenceComplete") is not True
        or not core._is_sha256_hex(diff)
        or state.get("pr_diff_error") is not None
        or state.get("pr_diff_bypass") is True
        or not isinstance(state.get("repoName"), str)
        or state["repoName"].casefold() != repo_slug.casefold()
    ):
        raise core.GripPreflightError("settlement_prepare_local_review_live_identity_invalid")

    if existing_audit is not None:
        previous_diff = existing_audit.get("diff_sha256")
        if (
            not core._is_sha256_hex(previous_diff)
            or previous_diff not in (diff, state.get("pr_diff_previous_sha256"))
            or existing_audit.get("review_tier") == "high_critical"
            or core._self_review_audit_errors(
                existing_audit, expected_head=head,
                expected_base_sha=live["baseRefOid"],
                expected_diff_sha256=previous_diff,
                expected_repo=repo_slug, expected_pr=pr,
            )
        ):
            raise core.GripPreflightError("settlement_prepare_existing_local_audit_invalid")
        # Never erase a previously explicit independent-review requirement.
        independent_review_required = (
            independent_review_required
            or existing_audit["independent_review_required"]
        )
    try:
        result = gate.evaluate_review_gate(
            state, self_review=review,
            require_independent_review=independent_review_required,
            # The audit is self-review evidence only. Captain independently
            # probes the exact required CI contract below.
            expected_check_names=(),
        )
        audit = gate.build_self_review_audit(state, result, review)
        final_head = worktree_head()
    except core.GripPreflightError:
        raise
    except Exception as exc:
        raise core.GripPreflightError("settlement_prepare_local_review_evaluation_failed") from exc
    if audit.get("review_tier") == "high_critical":
        raise core.GripPreflightError("settlement_prepare_high_critical_batch_required")
    if final_head != head or core._self_review_audit_errors(
        audit, expected_head=head, expected_base_sha=live["baseRefOid"],
        expected_diff_sha256=diff, expected_repo=repo_slug, expected_pr=pr,
    ):
        raise core.GripPreflightError("settlement_prepare_local_review_invalid")
    if existing_audit is not None:
        # Re-evaluation may refresh the timestamp/canonical digest and
        # strengthen an explicit opt-in, but must not silently replace any
        # other recorded review facts for the same revision.
        refreshed = {"generated_at", "diff_sha256", "independent_review_required"}
        if any(existing_audit.get(key) != value for key, value in audit.items()
               if key not in refreshed):
            raise core.GripPreflightError("settlement_prepare_existing_local_audit_drift")
    return audit


def _settlement_bureau_status(repo_slug: str) -> dict[str, Any]:
    from grabowski_bureau_intake import (
        BUREAU_STATE_ROOT,
        _absolute_bureau_state_root,
        _assert_bureau_state_root_has_no_symlink_components,
        _invoke_bureau,
        _managed_runtime_binding,
    )

    binding = _managed_runtime_binding()
    state_root = _absolute_bureau_state_root(BUREAU_STATE_ROOT)
    _assert_bureau_state_root_has_no_symlink_components(state_root)
    # GitHub evidence is obtained separately for the exact PR below. The
    # existing Bureau adapter pins the installed runtime and registry.
    return _invoke_bureau([
        "--root", str(binding.registry_root), "--state-root", str(state_root),
        "--json", "status-projection", "--repo", repo_slug.split("/", 1)[1],
        "--skip-github",
    ], timeout_seconds=60)


def prepare_captain_pr_settlement(
    core: CoreModule, spec: Any, parameters: dict[str, Any],
    receipt: dict[str, Any], runner: Any, github_runner: Any,
) -> dict[str, Any]:
    """Produce the exact ordinary Captain request; never dispatch its effect.

    The caller selects an authorized PR action and, for high-critical work,
    an existing sealed review batch. Otherwise use the documented local
    self-review of the exact PR checkout, re-evaluated by the installed gate.
    Evidence is read and hashed here, before the authenticated Captain-run
    ingress binds its request. That ingress and its atomic guard remain the
    only execution path; this read-only preparation confers no authority.
    """
    request = parameters.get("prepare_pr_settlement")
    required = {"actor_id", "purpose"}
    if (
        not isinstance(request, dict)
        or not required.issubset(request)
        or set(request) - (required | {"lease_owner_id", "review_batch_id"})
        or any(
            not isinstance(value, str) or not value.strip() or len(value) > 1024
            for value in request.values()
        )
        or ("review_batch_id" in request
            and re.fullmatch(r"[a-f0-9]{32}", request["review_batch_id"]) is None)
    ):
        raise core.GripPreflightError("settlement_prepare_selector_invalid")
    derived = {
        "expected_head", "expected_base_sha", "diff_sha256", "review_evidence",
        "status_projection", "status_projection_fresh", "status_projection_source",
        "status_projection_sha256", "ci_evidence", "execution_intent", "saga_run_ref",
    }
    if derived.intersection(parameters):
        raise core.GripPreflightError("settlement_prepare_conflicting_evidence")
    if parameters.get("allow_execution") is not True:
        raise core.GripPreflightError("settlement_prepare_explicit_execution_decision_required")
    actions = core._captain_actions(parameters)
    if len(actions) != 1 or actions[0]["action"] != "pr-merge":
        raise core.GripPreflightError("settlement_prepare_exact_pr_merge_required")
    target = actions[0]["target"]
    repo_slug, pr = target["repo"], target["pr"]
    if not isinstance(parameters.get("local_repo"), str) or not parameters["local_repo"].strip():
        raise core.GripPreflightError("settlement_prepare_local_repo_required")
    worktree = core._captain_execution_cwd(parameters)
    try:
        repo_path, observed_repo = grabowski_merge_guard.merge_guard_repository_identity(worktree)
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise core.GripPreflightError("settlement_prepare_repository_unavailable") from exc
    if observed_repo.casefold() != repo_slug.casefold():
        raise core.GripPreflightError("settlement_prepare_repository_mismatch")
    if "review_batch_id" in request:
        try:
            audit = _settlement_read_sealed_review(request["review_batch_id"])
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            raise core.GripPreflightError("settlement_prepare_sealed_review_unavailable") from exc
        if (
            not isinstance(audit, dict)
            or audit.get("review_batch_id") != request["review_batch_id"]
            or audit.get("review_purpose") != "pull_request"
            or audit.get("review_tier") != "high_critical"
            or not core._is_hex_sha(audit.get("head_sha"), lengths=(40,))
            or not core._is_hex_sha(audit.get("base_sha"), lengths=(40,))
            or not core._is_sha256_hex(audit.get("diff_sha256"))
            or not isinstance(audit.get("repo"), str)
            or audit["repo"].casefold() != repo_slug.casefold()
            or type(audit.get("pr")) is not int or audit["pr"] != pr
        ):
            raise core.GripPreflightError("settlement_prepare_sealed_review_identity_invalid")
    else:
        audit = _settlement_read_local_review(
            core, worktree, repo_slug, pr, runner,
            independent_review_required=parameters.get("independent_review_required") is True,
        )

    def require_live_pr() -> dict[str, Any]:
        live, _query = core._captain_pr_view(
            repo_path, github_runner, repo_slug=repo_slug, pr_number=str(pr)
        )
        if (
            live is None or live.get("number") != pr
            or core._captain_pr_merge_preflight_errors(
                live, expected_head=audit["head_sha"], expected_base=target["base"],
                expected_base_sha=audit["base_sha"],
            )
        ):
            raise core.GripPreflightError("settlement_prepare_live_pr_identity_or_state_drift")
        return live

    live = require_live_pr()
    checks = grabowski_merge_guard.required_pr_checks_probe(
        repo_path, github_runner, repo_slug=repo_slug, pr_number=pr,
    )
    ci_source = "github required PR checks"
    ci_binding: dict[str, Any] = {}
    if (
        checks.get("status") == "green"
        and type(checks.get("required_check_count")) is int
        and checks.get("required_check_count") == 0
        and target.get("merge_method") in {None, "merge"}
    ):
        guard, guard_evidence, guard_errors = grabowski_merge_guard.verify_github_base_update_guard(
            repo_path, github_runner, repo_slug=repo_slug, base_branch=target["base"],
        )
        receipt["repository_policy_ci_base_update_guard"] = guard_evidence
        if not guard_errors:
            checks = grabowski_merge_guard.repository_policy_ci_probe(
                repo_path, github_runner, repo_slug=repo_slug, pr_number=pr,
                base_branch=target["base"], base_sha=audit["base_sha"],
                head_branch=live.get("headRefName"), head_sha=audit["head_sha"],
                is_cross_repository=live.get("isCrossRepository"),
                merge_state=live.get("mergeStateStatus"),
                base_update_guard=guard, required_checks=checks,
            )
            receipt["repository_policy_ci"] = checks
            ci_source = grabowski_merge_guard.REPOSITORY_POLICY_CI_SOURCE
            ci_binding = {
                "base_sha": audit["base_sha"],
                "binding_sha256": checks.get("binding_sha256"),
            }
    count = checks.get("required_check_count")
    names = checks.get("required_check_names")
    if (
        checks.get("status") != "green"
        or type(count) is not int or count < 1
        or not isinstance(names, list) or len(names) != count
        or any(not isinstance(name, str) or not name.strip() for name in names)
    ):
        raise core.GripPreflightError("settlement_prepare_required_ci_unavailable_or_not_green")
    try:
        status = _settlement_bureau_status(repo_slug)
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise core.GripPreflightError("settlement_prepare_bureau_status_unavailable") from exc
    if not isinstance(status, dict) or status.get("healthy") is not True:
        raise core.GripPreflightError("settlement_prepare_bureau_status_unhealthy")
    projection = {
        "schema_version": core.CAPTAIN_STATUS_PROJECTION_SCHEMA_VERSION,
        "source": "bureau status-projection",
        "healthy": status["healthy"],
        "generated_at": status.get("generated_at"),
        "receipt_ref": core.sha256_json(status),
    }
    # Bracket the check and status observations with the same live PR
    # identity. Captain-run still independently revalidates at effect time.
    require_live_pr()
    prepared = {key: value for key, value in parameters.items() if key != "prepare_pr_settlement"}
    prepared.update({
        "local_repo": str(repo_path),
        "expected_head": audit["head_sha"],
        "expected_base_sha": audit["base_sha"],
        "diff_sha256": audit["diff_sha256"],
        "review_evidence": audit,
        "status_projection": projection,
        "status_projection_fresh": True,
        "status_projection_source": projection["source"],
        "status_projection_sha256": core.sha256_json(projection),
        "ci_evidence": {
            "state": "passed", "head_sha": audit["head_sha"],
            "source": ci_source,
            "required_check_count": count, "required_check_names": names,
            **ci_binding,
        },
    })
    context = {"purpose": request["purpose"]}
    if "lease_owner_id" in request:
        context["lease_owner_id"] = request["lease_owner_id"]
    evidence = core._captain_execution_intent_expected_evidence(prepared, actions)
    prepared["execution_intent"] = {
        "schema_version": core.CAPTAIN_EXECUTION_INTENT_SCHEMA_VERSION,
        "kind": core.CAPTAIN_EXECUTION_INTENT_KIND,
        "action": "pr-merge", "target_sha256": actions[0]["target_sha256"],
        "expected_head": audit["head_sha"], "expected_base": target["base"],
        "expected_base_sha": audit["base_sha"],
        "evidence_sha256": {key: value for key, value in evidence.items() if value is not None},
        "actor": {"id": request["actor_id"]},
        "context": context, "issued_at": core._captain_now_utc().isoformat(),
    }
    # Includes the existing authenticated review provenance validation,
    # optional/required external review rules, and authorization gates.
    result = run_captain_preflight(core, spec, prepared, receipt, runner)
    if result["gate_decision"] == "blocked":
        return result
    intent, errors = core._captain_execution_intent_review(prepared, actions)
    if errors:
        raise core.GripPreflightError("settlement_prepare_execution_intent_invalid")
    core._check(receipt, "settlement-request-prepared", "pass", str(intent["intent_sha256"]))
    return {
        **result,
        "decision": "prepared", "status": "passed", "receipt_status": "passed",
        "blocked_reasons": [], "errors": [], "execution_invoked": False,
        "prepared_parameters": prepared,
        "prepared_request_sha256": grabowski_merge_guard.captain_request_sha256(prepared),
        "does_not_establish": [
            *result["does_not_establish"], "merge_authority", "merge_effect",
        ],
    }


def run_captain_preflight(core: CoreModule, spec: Any, parameters: dict[str, Any], receipt: dict[str, Any], runner: Any) -> dict[str, Any]:
    actions = core._captain_actions(parameters, gate_native_validation=True)
    core._mechanic_bool(parameters, "allow_execution", False)
    action_names = ", ".join(action["action"] for action in actions)
    gates, projection_info = core._captain_authority_gates(parameters, actions)
    gates = _bounded_captain_gates(core, gates)
    blocked_reasons = core._captain_blocked_reasons(gates)
    all_gates_pass = not blocked_reasons
    autonomous_ready = core._captain_trusted_owner_autonomy_ready(parameters, actions)
    gate_decision = (
        "ready_for_autonomous_captain_execution"
        if all_gates_pass and autonomous_ready
        else "ready_for_manual_captain_decision"
        if all_gates_pass
        else "blocked"
    )
    manual_decision_candidate = all_gates_pass and not autonomous_ready
    autonomous_execution_candidate = all_gates_pass and autonomous_ready
    if all_gates_pass:
        blocked_reasons = ["captain_preflight_does_not_execute; use captain-run for execution"]
    for gate in gates:
        core._check(receipt, f"captain-gate-{gate['id']}", "pass" if gate["status"] == "pass" else "fail", str(gate["reason"]))
    gate_status = {str(gate["id"]): str(gate["status"]) for gate in gates}
    gate_reason = {str(gate["id"]): str(gate["reason"]) for gate in gates}
    core._check(receipt, "high-impact-marked", "pass", action_names)
    core._check(
        receipt,
        "recovery-or-irreversibility",
        "pass" if gate_status.get("recovery-or-irreversibility") == "pass" else "fail",
        gate_reason.get("recovery-or-irreversibility", "risk gate missing"),
    )
    core._check(
        receipt,
        "target-change-record",
        "pass" if gate_status.get("target-change-record") == "pass" else "fail",
        gate_reason.get("target-change-record", "target-change gate missing"),
    )
    return {
        "schema_version": 2,
        "profile": "captain",
        "decision": "blocked",
        "gate_decision": gate_decision,
        "manual_decision_candidate": manual_decision_candidate,
        "autonomous_execution_candidate": autonomous_execution_candidate,
        "status": "blocked",
        "receipt_status": "blocked",
        "blocked_reasons": blocked_reasons,
        "errors": core._captain_error_records(blocked_reasons, phase="preflight"),
        "gates": gates,
        "status_projection": projection_info,
        "actions_sha256": core._captain_actions_sha256(actions),
        "authority_contract": core._captain_authority_contract("captain-preflight"),
        "high_impact_action_allowlist": sorted(core.CAPTAIN_HIGH_IMPACT_ACTIONS),
        "actions": [core._captain_action_record(action, gate_decision=gate_decision, projection_info=projection_info) for action in actions],
        "why_no_mutation": core.CAPTAIN_NO_MUTATION_REASON,
        "does_not_establish": list(core.CAPTAIN_DOES_NOT_ESTABLISH),
        "non_claims": list(core.CAPTAIN_NON_CLAIMS),
    }


def run_captain_run(
    core: CoreModule,
    spec: Any,
    parameters: dict[str, Any],
    receipt: dict[str, Any],
    runner: Any,
    github_runner: Any,
    resource_authority: grabowski_merge_guard.MergeGuardResourceAuthority,
) -> dict[str, Any]:
    actions = core._captain_actions(parameters)
    allow_execution = core._mechanic_bool(parameters, "allow_execution", False)
    action_names = ", ".join(action["action"] for action in actions)
    gates, projection_info = core._captain_authority_gates(parameters, actions)
    gates = _bounded_captain_gates(core, gates)
    blocked_reasons = core._captain_blocked_reasons(gates)
    if len(actions) != 1:
        blocked_reasons.append("captain_run_supports_exactly_one_action_in_v1")
    if not allow_execution:
        blocked_reasons.append("allow_execution_required")
    unsupported = [action["action"] for action in actions if action["action"] not in core.CAPTAIN_EXECUTABLE_ACTIONS]
    if unsupported:
        blocked_reasons.extend(f"captain_action_execution_not_implemented:{name}" for name in unsupported)
    intent_info, intent_errors = core._captain_execution_intent_review(parameters, actions)
    blocked_reasons.extend(intent_errors)
    if blocked_reasons:
        for gate in gates:
            core._check(receipt, f"captain-gate-{gate['id']}", "pass" if gate["status"] == "pass" else "fail", str(gate["reason"]))
        core._check(receipt, "captain-gates-pass", "fail", "; ".join(blocked_reasons))
        core._check(
            receipt,
            "execution-intent-bound",
            "fail" if intent_errors else "pass",
            "; ".join(intent_errors) if intent_errors else f"intent_sha256={intent_info['intent_sha256']}",
        )
        core._check(receipt, "receipt-bound-execution", "skip", "execution not attempted")
        return {
            "schema_version": 1,
            "profile": "captain",
            "decision": "blocked",
            "gate_decision": "blocked",
            "status": "blocked",
            "receipt_status": "blocked",
            "blocked_reasons": blocked_reasons,
            "errors": core._captain_error_records(blocked_reasons, phase="preflight"),
            "gates": gates,
            "status_projection": projection_info,
            "execution_intent": intent_info,
            "actions_sha256": core._captain_actions_sha256(actions),
            "authority_contract": core._captain_authority_contract("captain-run"),
            "executable_action_allowlist": sorted(core.CAPTAIN_EXECUTABLE_ACTIONS),
            "actions": [
                core._captain_action_record(
                    action,
                    gate_decision="blocked",
                    projection_info=projection_info,
                    execution_intent_sha256=intent_info["intent_sha256"],
                )
                for action in actions
            ],
            "executions": [],
            "non_claims": list(core.CAPTAIN_NON_CLAIMS),
        }

    repo_path = core._captain_execution_cwd(parameters)
    executions: list[dict[str, Any]] = []
    action_records: list[dict[str, Any]] = []
    for action in actions:
        if action["action"] == "pr-merge":
            guarded_runner = grabowski_merge_guard.CaptainMergeGuardRunner(
                repo_path=repo_path,
                action=action,
                parameters=parameters,
                github_runner=github_runner,
                resource_authority=resource_authority,
                execution_intent_sha256=str(intent_info["intent_sha256"]),
                lease_owner_id=str(
                    parameters["execution_intent"]["context"].get("lease_owner_id", "")
                ),
                server_actor_identity=parameters.get("_server_runtime_actor_identity"),
                server_task_lease_delegation=parameters.get(
                    "_server_task_lease_delegation"
                ),
                server_operator_lease_delegation=parameters.get(
                    "_server_operator_lease_delegation"
                ),
                server_bureau_run_lease_delegation=parameters.get(
                    "_server_bureau_run_lease_delegation"
                ),
            )
            execution_result: dict[str, Any] = {
                "action": "pr-merge",
                "repo": action["target"].get("repo"),
                "pr": action["target"].get("pr"),
                "execution_invoked": False,
                "execution_attempted": False,
                "command_returned": False,
                "remote_mutation_observed": False,
                "preflight_passed": False,
                "preflight_errors": [],
                "configured_automatic_platform_effects": [],
                "automatic_platform_effects": [],
                "effect_scope_decision": core._captain_effect_scope_not_evaluated(),
                "verification_passed": False,
            }
            try:
                if guarded_runner.static_errors:
                    execution_result.update(
                        {
                            "preflight_errors": list(guarded_runner.static_errors),
                            "verification_error": "merge lease guard static binding validation failed",
                        }
                    )
                else:
                    execution_result = core._run_captain_pr_merge(
                        repo_path, action, parameters, guarded_runner
                    )
            except Exception as exc:  # defensive cleanup boundary
                execution_result.update(
                    {
                        "execution_invoked": guarded_runner.dispatch_called,
                        "execution_attempted": guarded_runner.dispatch_called,
                        "command_returned": False,
                        "verification_passed": False,
                        "verification_error": "captain pr merge executor raised before receipt completion",
                        "executor_exception": f"{type(exc).__name__}: {core._bounded_command_output(str(exc), limit=512)}",
                    }
                )
            finally:
                guarded_runner.finalize(execution_result)
        elif action["action"] == "runtime-deploy":
            execution_result = core._run_captain_runtime_deploy(action, parameters)
        else:
            raise core.GripPreflightError(f"captain-run has no executor for {action['action']}")
        executions.append(execution_result)
        invoked = execution_result.get("execution_invoked") is True
        command_returned = execution_result.get("command_returned") is True
        verified = execution_result.get("verification_passed") is True
        cleanup_passed = execution_result.get("merge_guard_cleanup_passed") is not False
        operationally_complete = verified and cleanup_passed
        asynchronously_scheduled = verified and (
            (
                execution_result.get("deployment_scheduled") is True
                and execution_result.get("deployment_completion_verified") is False
            )
            or (
                execution_result.get("merge_queued") is True
                and execution_result.get("merge_completion_verified") is False
            )
        )
        successful_decision = "scheduled" if asynchronously_scheduled else "executed"
        execution_label = (
            "scheduled"
            if asynchronously_scheduled
            else "performed"
            if command_returned
            else "attempt-failed"
            if invoked
            else "not-performed"
        )
        action_records.append(
            core._captain_action_record(
                action,
                gate_decision=(
                    successful_decision
                    if operationally_complete
                    else "executed_with_guard_cleanup_failure"
                    if verified
                    else "verification_failed_after_execution"
                    if invoked
                    else "blocked"
                ),
                projection_info=projection_info,
                status="passed" if operationally_complete else "failed" if invoked else "blocked",
                decision=(
                    successful_decision
                    if operationally_complete
                    else "executed_with_guard_cleanup_failure"
                    if verified
                    else "verification_failed_after_execution"
                    if invoked
                    else "blocked"
                ),
                execution=execution_label,
                execution_result=execution_result,
                execution_intent_sha256=intent_info["intent_sha256"],
                does_not_establish=core.CAPTAIN_EXECUTION_DOES_NOT_ESTABLISH if invoked else core.CAPTAIN_DOES_NOT_ESTABLISH,
            )
        )

    reconciled_without_dispatch = [
        result
        for result in executions
        if (
            result.get("execution_invoked") is not True
            and result.get("verification_passed") is True
            and result.get("duplicate_dispatch_prevented") is True
            and (
                (
                    result.get("merge_queued") is True
                    and result.get("merge_completion_verified") is False
                )
                or (
                    result.get("merge_completion_verified") is True
                    and isinstance(result.get("external_merge_reconciliation"), dict)
                    and result["external_merge_reconciliation"].get(
                        "external_merge_observed"
                    )
                    is True
                )
            )
        )
    ]
    pre_execution_failures = [
        result
        for result in executions
        if result.get("execution_invoked") is not True
        and result not in reconciled_without_dispatch
    ]
    verification_failures = [
        result
        for result in executions
        if result.get("execution_invoked") is True and result.get("verification_passed") is not True
    ]
    cleanup_failures = [
        result
        for result in executions
        if result.get("verification_passed") is True
        and result.get("merge_guard_cleanup_passed") is False
    ]
    if pre_execution_failures:
        receipt_status = "blocked"
        decision = "blocked"
    elif verification_failures:
        receipt_status = "failed"
        decision = "verification_failed_after_execution"
    elif cleanup_failures:
        receipt_status = "failed"
        decision = "executed_with_guard_cleanup_failure"
    else:
        receipt_status = "passed"
        decision = (
            "scheduled"
            if any(
                (
                    result.get("deployment_scheduled") is True
                    and result.get("deployment_completion_verified") is False
                )
                or (
                    result.get("merge_queued") is True
                    and result.get("merge_completion_verified") is False
                )
                for result in executions
            )
            else "executed"
        )
    invoked_count = sum(1 for result in executions if result.get("execution_invoked") is True)
    command_returned_count = sum(1 for result in executions if result.get("command_returned") is True)
    attempted_count = sum(1 for result in executions if result.get("execution_attempted") is True)
    reconciled_without_dispatch_count = len(reconciled_without_dispatch)
    verified_count = sum(1 for result in executions if result.get("verification_passed") is True)
    cleanup_failed_count = len(cleanup_failures)
    for gate in gates:
        core._check(receipt, f"captain-gate-{gate['id']}", "pass", str(gate["reason"]))
    core._check(receipt, "captain-gates-pass", "pass", action_names)
    core._check(
        receipt,
        "execution-intent-bound",
        "pass",
        f"intent_sha256={intent_info['intent_sha256']} issued_at={intent_info['issued_at']}",
    )
    core._check(receipt, "trusted-owner-autonomy", "pass" if core._captain_trusted_owner_autonomy_ready(parameters, actions) else "warn", str(parameters.get("autonomy_policy") or "manual evidence mode"))
    core._check(
        receipt,
        "receipt-bound-execution",
        "pass",
        f"execution_records={len(executions)} invoked={invoked_count} "
        f"command_returned={command_returned_count} attempted={attempted_count} "
        f"reconciled_without_dispatch={reconciled_without_dispatch_count} "
        f"verified={verified_count} cleanup_failed={cleanup_failed_count}",
    )
    preflight_reasons = [
        reason
        for result in pre_execution_failures
        for reason in (
            result.get("preflight_errors")
            or [str(result.get("verification_error") or "pre-execution failure")]
        )
    ]
    post_execution_reasons = [
        str(result.get("verification_error") or "post-execution verification failed")
        for result in verification_failures
    ]
    cleanup_reasons = [
        str(result.get("merge_guard_cleanup_error") or "merge guard cleanup failed")
        for result in cleanup_failures
    ]
    post_execution_reasons.extend(cleanup_reasons)
    if pre_execution_failures:
        core._check(receipt, "execution-preflight", "fail", "; ".join(preflight_reasons))
        core._check(receipt, "execution-attempted", "skip", "execution not attempted")
        core._check(receipt, "post-execution-verification", "skip", "execution not attempted")
    else:
        core._check(receipt, "execution-preflight", "pass", "execution preflight passed")
        if invoked_count == 0 and reconciled_without_dispatch_count:
            core._check(
                receipt,
                "execution-attempted",
                "skip",
                "exact remote merge/queue state was reconciled without dispatch; duplicate dispatch prevented",
            )
        else:
            core._check(
                receipt,
                "execution-attempted",
                "pass",
                f"invoked={invoked_count} command_returned={command_returned_count} attempted={attempted_count}",
            )
        if verification_failures:
            core._check(
                receipt,
                "post-execution-verification",
                "fail",
                "; ".join(
                    str(result.get("verification_error") or "post-execution verification failed")
                    for result in verification_failures
                ),
            )
        else:
            core._check(
                receipt,
                "post-execution-verification",
                "pass",
                "all execution receipts verified within their declared verification scope",
            )
        core._check(
            receipt,
            "merge-guard-cleanup",
            "fail" if cleanup_failures else "pass",
            "; ".join(cleanup_reasons) if cleanup_reasons else "all required merge guard leases released",
        )
    return {
        "schema_version": 1,
        "profile": "captain",
        "decision": decision,
        "gate_decision": decision,
        "status": receipt_status,
        "receipt_status": receipt_status,
        "blocked_reasons": preflight_reasons,
        "failed_reasons": post_execution_reasons,
        "errors": [
            *core._captain_error_records(preflight_reasons, phase="execution-preflight"),
            *core._captain_error_records(post_execution_reasons, phase="post-verification"),
        ],
        "gates": gates,
        "status_projection": projection_info,
        "execution_intent": intent_info,
        "actions_sha256": core._captain_actions_sha256(actions),
        "authority_contract": core._captain_authority_contract("captain-run"),
        "executable_action_allowlist": sorted(core.CAPTAIN_EXECUTABLE_ACTIONS),
        "actions": action_records,
        "execution_counts": {
            "invoked_count": invoked_count,
            "command_returned_count": command_returned_count,
            "attempted_count": attempted_count,
            "verified_count": verified_count,
            "cleanup_failed_count": cleanup_failed_count,
        },
        "executions": executions,
        "non_claims": [
            "does not execute actions outside the explicit executable_action_allowlist",
            "does not bypass expected_head, expected_base_sha, review, diff, CI, status-projection or execution-intent gates",
            "does not establish semantic correctness beyond the observed execution receipt",
            "does not echo raw execution_intent, actor or context values; receipts carry only normalized fields and digests",
        ],
    }


# Operator Saga v1 pure contract
SCHEMA_VERSION = 1
PLAN_KIND = "OperatorSagaPlan.v1"
RUN_KIND = "OperatorSagaRunReceipt.v1"
SETTLEMENT_KIND = "OperatorSagaSettlementReceipt.v1"
CAPTAIN_AUDIT_BINDING_KIND = "VerifiedCaptainAuditBinding.v1"
CAPTAIN_AUDIT_RESULT_REF_KIND = "VerifiedCaptainAuditResultRef.v1"
SAGA_RUN_RECEIPT_REF_KIND = "VerifiedSagaRunReceiptRef.v1"
SAGA_RUN_AUDIT_KIND = "grabowski_operator_saga_run_receipt_audit"
SAGA_RUN_AUDIT_OPERATION = "operator-saga-run-receipt"
SAGA_KINDS = frozenset({"pr-settlement", "runtime-deployment"})
PHASES = ("prepare", "plan", "apply", "readback", "settle")
SHA40_RE = re.compile(r"[0-9a-f]{40}\Z")
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
REPOSITORY_RE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
RUN_ID_RE = re.compile(r"BUR-RUN-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{10}\Z")
IDENTIFIER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/-]{0,255}\Z")
PR_MERGE_METHODS = frozenset({"merge", "squash", "rebase"})
GRABOWSKI_REPOSITORY = "heimgewebe/grabowski"
GRABOWSKI_DEPLOY_ADAPTER = "grabowski-self"
GRABOWSKI_RUNTIME_TARGET = "heim-pc"
MAX_IDEMPOTENCY_BYTES = 512
MAX_PLAN_BYTES = 131072
MAX_EVIDENCE_BYTES = 512000


class SagaError(ValueError):
    pass


def canonical_json_bytes(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise SagaError("value is not canonical JSON") from exc


def sha256_json(value: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def _bounded_mapping(value: Any, field: str, *, max_bytes: int = MAX_EVIDENCE_BYTES) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise SagaError(f"{field} must be an object")
    result = dict(value)
    if len(canonical_json_bytes(result)) > max_bytes:
        raise SagaError(f"{field} exceeds the bounded contract size")
    return result


def _text(value: Any, field: str, *, maximum_bytes: int = 1024) -> str:
    if not isinstance(value, str) or not value or value != value.strip() or "\x00" in value:
        raise SagaError(f"{field} must be trimmed non-empty text")
    if len(value.encode("utf-8")) > maximum_bytes:
        raise SagaError(f"{field} exceeds the bounded contract size")
    return value


def _sha40(value: Any, field: str) -> str:
    text = _text(value, field, maximum_bytes=40)
    if SHA40_RE.fullmatch(text) is None:
        raise SagaError(f"{field} must be a lowercase Git SHA")
    return text


def _sha256(value: Any, field: str) -> str:
    text = _text(value, field, maximum_bytes=64)
    if SHA256_RE.fullmatch(text) is None:
        raise SagaError(f"{field} must be a lowercase SHA-256")
    return text


def _repository(value: Any, field: str = "target.repository") -> str:
    text = _text(value, field, maximum_bytes=220)
    if REPOSITORY_RE.fullmatch(text) is None:
        raise SagaError(f"{field} must be one concrete owner/repository")
    return text


def _repository_path(value: Any) -> str:
    text = _text(value, "target.repository_path", maximum_bytes=4096)
    path = Path(text).expanduser()
    if not path.is_absolute():
        raise SagaError("target.repository_path must be absolute")
    return str(path)


def _branch(value: Any, field: str) -> str:
    text = _text(value, field, maximum_bytes=255)
    if (
        text.startswith(("-", "refs/"))
        or text.endswith(("/", ".", ".lock"))
        or ".." in text
        or "@{" in text
        or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in text)
        or any(segment in {"", ".", ".."} for segment in text.split("/"))
    ):
        raise SagaError(f"{field} must be a safe short branch name")
    return text


def _idempotency_key(value: Any) -> str:
    text = _text(value, "idempotency_key", maximum_bytes=MAX_IDEMPOTENCY_BYTES)
    if IDENTIFIER_RE.fullmatch(text) is None:
        raise SagaError("idempotency_key has an invalid format")
    return text


def _optional_bureau_run_id(value: Any) -> str | None:
    if value is None:
        return None
    text = _text(value, "target.bureau_run_id", maximum_bytes=128)
    if RUN_ID_RE.fullmatch(text) is None:
        raise SagaError("target.bureau_run_id is invalid")
    return text


def _normalize_pr_target(value: Any) -> dict[str, Any]:
    raw = _bounded_mapping(value, "target")
    allowed = {
        "repository_path",
        "repository",
        "pr",
        "base",
        "expected_head",
        "expected_base_sha",
        "expected_diff_sha256",
        "self_review_audit",
        "bureau_run_id",
        "merge_method",
    }
    unknown = sorted(set(raw) - allowed)
    required = {
        "repository_path",
        "repository",
        "pr",
        "base",
        "expected_head",
        "expected_base_sha",
        "expected_diff_sha256",
        "self_review_audit",
    }
    missing = sorted(required - set(raw))
    if unknown or missing:
        raise SagaError(f"pr-settlement target shape is invalid: missing={missing}; unknown={unknown}")
    pr = raw.get("pr")
    if type(pr) is not int or pr <= 0:
        raise SagaError("target.pr must be a positive integer")
    repository = _repository(raw.get("repository"))
    path = _repository_path(raw.get("repository_path"))
    base = _branch(raw.get("base"), "target.base")
    expected_head = _sha40(raw.get("expected_head"), "target.expected_head")
    expected_base_sha = _sha40(raw.get("expected_base_sha"), "target.expected_base_sha")
    expected_diff_sha256 = _sha256(
        raw.get("expected_diff_sha256"), "target.expected_diff_sha256"
    )
    self_review_audit = _bounded_mapping(
        raw.get("self_review_audit"), "target.self_review_audit"
    )
    bureau_run_id = _optional_bureau_run_id(raw.get("bureau_run_id"))
    merge_method = raw.get("merge_method")
    if merge_method is not None:
        merge_method = _text(merge_method, "target.merge_method", maximum_bytes=16)
        if merge_method not in PR_MERGE_METHODS:
            raise SagaError("target.merge_method is unsupported")
    return {
        "repository_path": path,
        "repository": repository,
        "pr": pr,
        "base": base,
        "expected_head": expected_head,
        "expected_base_sha": expected_base_sha,
        "expected_diff_sha256": expected_diff_sha256,
        "self_review_audit": self_review_audit,
        "bureau_run_id": bureau_run_id,
        "merge_method": merge_method,
    }


def _normalize_runtime_target(value: Any) -> dict[str, Any]:
    raw = _bounded_mapping(value, "target")
    allowed = {
        "repository_path",
        "repository",
        "adapter",
        "runtime_target",
        "expected_head",
        "source_repository",
        "source_lease_owner_id",
    }
    required = {"repository_path", "repository", "adapter", "runtime_target", "expected_head"}
    unknown = sorted(set(raw) - allowed)
    missing = sorted(required - set(raw))
    if unknown or missing:
        raise SagaError(f"runtime-deployment target shape is invalid: missing={missing}; unknown={unknown}")
    repository = _repository(raw.get("repository"))
    adapter = _text(raw.get("adapter"), "target.adapter", maximum_bytes=64)
    runtime_target = _text(raw.get("runtime_target"), "target.runtime_target", maximum_bytes=128)
    if repository != GRABOWSKI_REPOSITORY:
        raise SagaError("runtime-deployment is limited to the registered Grabowski repository")
    if adapter != GRABOWSKI_DEPLOY_ADAPTER:
        raise SagaError("runtime-deployment is limited to the registered grabowski-self adapter")
    if runtime_target != GRABOWSKI_RUNTIME_TARGET:
        raise SagaError("runtime-deployment is limited to the registered Heim-PC runtime target")
    source_repository = raw.get("source_repository")
    source_owner = raw.get("source_lease_owner_id")
    if (source_repository is None) != (source_owner is None):
        raise SagaError("source_repository and source_lease_owner_id must be supplied together")
    if source_repository is not None:
        source_repository = _repository_path(source_repository)
        source_owner = _text(source_owner, "target.source_lease_owner_id", maximum_bytes=128)
        if re.fullmatch(r"[A-Za-z0-9._:@-]{1,128}", source_owner) is None:
            raise SagaError("target.source_lease_owner_id is invalid")
    return {
        "repository_path": _repository_path(raw.get("repository_path")),
        "repository": repository,
        "adapter": adapter,
        "runtime_target": runtime_target,
        "expected_head": _sha40(raw.get("expected_head"), "target.expected_head"),
        "source_repository": source_repository,
        "source_lease_owner_id": source_owner,
    }


def normalize_target(saga_kind: Any, target: Any) -> tuple[str, dict[str, Any]]:
    kind = _text(saga_kind, "saga_kind", maximum_bytes=64)
    if kind not in SAGA_KINDS:
        raise SagaError(f"saga_kind must be one of {sorted(SAGA_KINDS)}")
    if kind == "pr-settlement":
        return kind, _normalize_pr_target(target)
    return kind, _normalize_runtime_target(target)


def _mechanic_action(
    action: str,
    *,
    parameters: dict[str, Any],
    target: dict[str, Any],
    receipt_name: str,
) -> dict[str, Any]:
    return {
        "action": action,
        "parameters": parameters,
        "allow_mutation": False,
        "target": target,
        "scope": {
            "allowed_effects": ["read"],
            "forbidden_effects": ["pr-merge", "runtime-deploy", "force-push", "privileged-broker-mutation"],
        },
        "receipt_path": f"receipts/sagas/{receipt_name}.json",
        "risk_level": "normal",
    }


def build_plan(
    saga_kind: Any, target: Any, idempotency_key: Any, *, legacy_pr_readiness: bool = False
) -> dict[str, Any]:
    kind, normalized = normalize_target(saga_kind, target)
    key = _idempotency_key(idempotency_key)
    mechanic_actions: list[dict[str, Any]] = []
    if kind == "pr-settlement":
        bureau_run_id = normalized["bureau_run_id"]
        if bureau_run_id is not None:
            mechanic_actions.append(
                _mechanic_action(
                    "bureau-pickup-status",
                    parameters={"run_id": bureau_run_id},
                    target={"bureau_run_id": bureau_run_id},
                    receipt_name="bureau-pickup-status",
                )
            )
        # A Bureau-bound Saga already verifies its live run/lease. Captain-run
        # independently revalidates the exact PR, diff, CI and review evidence.
        # Only stand-alone Sagas retain the legacy readiness preparation step.
        if bureau_run_id is None or legacy_pr_readiness:
            mechanic_actions.append(
                _mechanic_action(
                    "pr-check-readiness",
                    parameters={
                        "repo": normalized["repository_path"],
                        "expected_head": normalized["expected_head"],
                        "expected_diff_sha256": normalized["expected_diff_sha256"],
                        "self_review_audit": normalized["self_review_audit"],
                    },
                    target={
                        "repository": normalized["repository"],
                        "pr": normalized["pr"],
                        "expected_head": normalized["expected_head"],
                    },
                    receipt_name="pr-check-readiness",
                )
            )
        captain_target = {
            "repo": normalized["repository"],
            "pr": normalized["pr"],
            "base": normalized["base"],
        }
        if normalized["merge_method"] is not None:
            captain_target["merge_method"] = normalized["merge_method"]
        expected_identity = {
            "repository": normalized["repository"],
            "pr": normalized["pr"],
            "base": normalized["base"],
            "expected_head": normalized["expected_head"],
            "expected_base_sha": normalized["expected_base_sha"],
            "expected_diff_sha256": normalized["expected_diff_sha256"],
        }
        captain_handoff = {
            "profile": "captain",
            "grip": "captain-run",
            "action": "pr-merge",
            "target": captain_target,
            "required_evidence_contract": "captain-run live action evidence schema",
            "required_parameters": [
                "expected_head",
                "expected_base_sha",
                "diff_sha256",
                "status_projection",
                "status_projection_sha256",
                "review_evidence",
                "ci_evidence",
                "execution_intent",
            ],
        }
        readback = {
            "surface": "grabowski_github",
            "operation": "pr-view",
            "required": {
                "state": "MERGED",
                "headRefOid": normalized["expected_head"],
            },
        }
    else:
        deploy_parameters: dict[str, Any] = {
            "adapter": normalized["adapter"],
            "expected_head": normalized["expected_head"],
        }
        if normalized["source_repository"] is not None:
            deploy_parameters.update(
                {
                    "source_repository": normalized["source_repository"],
                    "source_lease_owner_id": normalized["source_lease_owner_id"],
                }
            )
        mechanic_target = {
            "adapter": normalized["adapter"],
            "expected_head": normalized["expected_head"],
            "repo": normalized["repository"],
            "runtime_target": normalized["runtime_target"],
            "source_repository": normalized["source_repository"],
            "source_lease_owner_id": normalized["source_lease_owner_id"],
        }
        mechanic_actions.append(
            _mechanic_action(
                "runtime-deploy-check",
                parameters=deploy_parameters,
                target=mechanic_target,
                receipt_name="runtime-deploy-check",
            )
        )
        captain_target = {
            "repo": normalized["repository"],
            "runtime_target": normalized["runtime_target"],
            "adapter": normalized["adapter"],
        }
        if normalized["source_repository"] is not None:
            captain_target.update(
                {
                    "source_repository": normalized["source_repository"],
                    "source_lease_owner_id": normalized["source_lease_owner_id"],
                }
            )
        expected_identity = {
            "repository": normalized["repository"],
            "runtime_target": normalized["runtime_target"],
            "expected_head": normalized["expected_head"],
        }
        captain_handoff = {
            "profile": "captain",
            "grip": "captain-run",
            "action": "runtime-deploy",
            "target": captain_target,
            "required_evidence_contract": "captain-run live action evidence schema",
            "required_parameters": [
                "expected_head",
                "status_projection",
                "status_projection_sha256",
                "execution_intent",
            ],
        }
        readback = {
            "surface": "grabowski_deployment_identity",
            "operation": "deployment-identity",
            "required": {
                "identity.repo_head": normalized["expected_head"],
                "identity.completion_status": "complete",
                "serving_process.matches_deployed_manifest": True,
                "serving_process.serves_deployed_release": True,
            },
        }

    plan_body = {
        "schema_version": SCHEMA_VERSION,
        "kind": PLAN_KIND,
        "saga_kind": kind,
        "idempotency_key": key,
        "target": normalized,
        "scope": {
            "mechanic_grips": [item["action"] for item in mechanic_actions],
            "captain_action": captain_handoff["action"],
            "forbidden_effects_before_captain": [
                "pr-merge",
                "runtime-deploy",
                "force-push",
                "privileged-broker-mutation",
            ],
        },
        "expected_identity": expected_identity,
        "phases": [
            {"name": "prepare", "authority": "mechanic-loop", "steps": [item["action"] for item in mechanic_actions]},
            {"name": "plan", "authority": "saga", "steps": ["bind-target-scope-identity-idempotency"]},
            {"name": "apply", "authority": "captain-run", "steps": [captain_handoff["action"]]},
            {"name": "readback", "authority": "typed-read", "steps": [readback["surface"]]},
            {"name": "settle", "authority": "saga", "steps": ["bind-captain-receipt-and-live-readback"]},
        ],
        "mechanic_actions": mechanic_actions,
        "captain_handoff": captain_handoff,
        "readback_contract": readback,
        "retry_contract": {
            "prepare": "repeat only read-only child grips or re-plan after target identity changes",
            "apply": "never retry from a missing response; obtain authoritative target readback first",
            "readback": "read-only repetition is allowed",
            "settle": "read-only repetition is allowed while a scheduled deployment is still pending",
        },
        "does_not_establish": [
            "cross-system-atomicity",
            "captain-execution-authority",
            "merge-authority",
            "deployment-authority",
            "policy-bypass",
            "automatic-retry-authority",
        ],
    }
    if len(canonical_json_bytes(plan_body)) > MAX_PLAN_BYTES:
        raise SagaError("saga plan exceeds the bounded contract size")
    return {**plan_body, "plan_sha256": sha256_json(plan_body)}


def validate_plan(value: Any) -> dict[str, Any]:
    plan = _bounded_mapping(value, "plan", max_bytes=MAX_PLAN_BYTES + 128)
    expected = {
        "schema_version",
        "kind",
        "saga_kind",
        "idempotency_key",
        "target",
        "scope",
        "expected_identity",
        "phases",
        "mechanic_actions",
        "captain_handoff",
        "readback_contract",
        "retry_contract",
        "does_not_establish",
        "plan_sha256",
    }
    if set(plan) != expected:
        raise SagaError("saga plan shape is not canonical")
    # Honor immutable v1 plans issued before Bureau-bound PR readiness became
    # optional. Only the exact legacy shape can pass the normal full-plan
    # reconstruction/hash comparison; new plans never add this extra step.
    old_bureau_pr_plan = (
        plan.get("saga_kind") == "pr-settlement"
        and isinstance(plan.get("target"), Mapping)
        and plan["target"].get("bureau_run_id") is not None
        and isinstance(plan.get("mechanic_actions"), list)
        and any(
            isinstance(action, Mapping) and action.get("action") == "pr-check-readiness"
            for action in plan["mechanic_actions"]
        )
    )
    rebuilt = build_plan(
        plan.get("saga_kind"),
        plan.get("target"),
        plan.get("idempotency_key"),
        legacy_pr_readiness=old_bureau_pr_plan,
    )
    if plan != rebuilt:
        raise SagaError("saga plan identity drifted")
    phase_names = tuple(item.get("name") for item in plan["phases"] if isinstance(item, dict))
    if phase_names != PHASES:
        raise SagaError("saga plan phases are incomplete or reordered")
    return rebuilt


def _validate_grip_result(
    value: Any,
    *,
    expected_grip: str,
    field: str,
    receipt_sha256_json: ReceiptHasher | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    result = _bounded_mapping(value, field)
    receipt = _bounded_mapping(result.get("receipt"), f"{field}.receipt")
    output = _bounded_mapping(result.get("output"), f"{field}.output")
    grip = receipt.get("grip")
    if (
        receipt.get("kind") != "grabowski.operator_grip_receipt"
        or receipt.get("schema_version") != 1
        or not isinstance(grip, Mapping)
        or grip.get("name") != expected_grip
    ):
        raise SagaError(f"{field} lacks a canonical {expected_grip} receipt")
    receipt_hasher = receipt_sha256_json or sha256_json
    receipt_sha = _sha256(receipt.get("receipt_sha256"), f"{field}.receipt.receipt_sha256")
    expected_receipt_sha = receipt_hasher(
        {key: item for key, item in receipt.items() if key != "receipt_sha256"}
    )
    if receipt_sha != expected_receipt_sha:
        raise SagaError(f"{field} receipt digest mismatch")
    if result.get("receipt_sha256") != receipt_sha:
        raise SagaError(f"{field} top-level receipt digest mismatch")
    if receipt.get("output_sha256") != receipt_hasher(output):
        raise SagaError(f"{field} output digest mismatch")
    if result.get("status") != receipt.get("status"):
        raise SagaError(f"{field} status differs from its receipt")
    return receipt, output


def _child_semantically_ready(
    plan: dict[str, Any], planned: Mapping[str, Any], child_output: Mapping[str, Any]
) -> bool:
    if plan.get("saga_kind") != "pr-settlement":
        return True

    action = planned.get("action")
    if action == "bureau-pickup-status":
        coordination = child_output.get("coordination")
        execution_binding = child_output.get("execution_binding")
        if (
            child_output.get("kind") != "grabowski_bureau_pickup_status"
            or not isinstance(coordination, Mapping)
            or not isinstance(execution_binding, Mapping)
        ):
            return False
        run = coordination.get("run")
        lease = coordination.get("lease")
        return (
            coordination.get("status") == "coordinated"
            and coordination.get("blocking") is False
            and isinstance(run, Mapping)
            and run.get("state") in {"assigned", "running", "verifying"}
            and isinstance(lease, Mapping)
            and lease.get("status") == "active-bound"
            and execution_binding.get("classification") == "actively_bound"
            and execution_binding.get("actively_bound") is True
        )

    if action != "pr-check-readiness":
        return True
    blocking_reasons = child_output.get("blocking_reasons")
    return (
        child_output.get("ready") is True
        and child_output.get("verdict") == "ready"
        and isinstance(blocking_reasons, list)
        and not blocking_reasons
    )


def is_saga_run_receipt_ref(value: Any) -> bool:
    return (
        isinstance(value, Mapping)
        and value.get("kind") == SAGA_RUN_RECEIPT_REF_KIND
    )


def validate_saga_run_receipt_ref(value: Any) -> dict[str, Any]:
    ref = _bounded_mapping(value, "run_receipt")
    required = {"schema_version", "kind", "record_sha256"}
    if set(ref) != required:
        raise SagaError("run_receipt audit reference shape is not canonical")
    if ref.get("schema_version") != SCHEMA_VERSION:
        raise SagaError("run_receipt audit reference schema is unsupported")
    if ref.get("kind") != SAGA_RUN_RECEIPT_REF_KIND:
        raise SagaError("run_receipt audit reference kind is invalid")
    _sha256(ref.get("record_sha256"), "run_receipt.record_sha256")
    return ref


def is_captain_audit_result_ref(value: Any) -> bool:
    return (
        isinstance(value, Mapping)
        and value.get("kind") == CAPTAIN_AUDIT_RESULT_REF_KIND
    )


def validate_captain_audit_result_ref(value: Any) -> dict[str, Any]:
    ref = _bounded_mapping(value, "captain_result")
    required = {
        "schema_version",
        "kind",
        "completion_record_sha256",
    }
    if set(ref) != required:
        raise SagaError("captain_result audit reference shape is not canonical")
    if ref.get("schema_version") != SCHEMA_VERSION:
        raise SagaError("captain_result audit reference schema is unsupported")
    if ref.get("kind") != CAPTAIN_AUDIT_RESULT_REF_KIND:
        raise SagaError("captain_result audit reference kind is invalid")
    _sha256(
        ref.get("completion_record_sha256"),
        "captain_result.completion_record_sha256",
    )
    return ref


def _verified_captain_audit_record(
    record_sha256: str,
    *,
    snapshot: Any,
    audit_query_module: Any,
) -> dict[str, Any]:
    wanted = _sha256(record_sha256, "Captain audit record SHA-256")
    needle = f'"record_sha256":"{wanted}"'.encode("ascii")
    for segment in reversed(snapshot.segments):
        try:
            data = (
                segment.captured_data
                if segment.captured_data is not None
                else audit_query_module._load_snapshot_segment(segment)
            )
        except (OSError, RuntimeError, ValueError) as exc:
            raise SagaError(
                f"verified Captain audit segment unavailable: {type(exc).__name__}"
            ) from exc
        if needle not in data:
            continue
        for raw_line in reversed(data.splitlines()):
            if needle not in raw_line:
                continue
            try:
                record = json.loads(raw_line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise SagaError("verified Captain audit record is not valid JSON") from exc
            if isinstance(record, dict) and record.get("record_sha256") == wanted:
                return record
    raise SagaError(
        f"Captain audit record is absent from the verified audit chain: {wanted}"
    )


_CAPTAIN_AUDIT_RESULT_IDENTITY_KEYS = frozenset(
    {"status", "receipt_sha256", "output_sha256"}
)
_CAPTAIN_MERGE_PROVENANCE_KEYS = frozenset(
    {
        "provenance_schema_version",
        "execution_invoked",
        "dispatch_succeeded",
        "verification_passed",
        "remote_mutation_observed",
        "merge_completion_verified",
        "merge_queued",
        "external_merge_observed",
        "observed_merge_sha",
        "provenance_mode",
    }
)
_CAPTAIN_MERGE_PROVENANCE_MODES = frozenset(
    {
        "captain_dispatch_verified",
        "external_merge_reconciled",
        "captain_queue_dispatch_pending",
        "unverified",
    }
)


def _captain_merge_provenance_from_execution_result(
    execution_result: Mapping[str, Any],
) -> dict[str, Any] | None:
    unknown = (
        set(execution_result)
        - _CAPTAIN_AUDIT_RESULT_IDENTITY_KEYS
        - _CAPTAIN_MERGE_PROVENANCE_KEYS
        - {"verified_duplicate_queue"}
    )
    if unknown:
        raise SagaError("Captain audit reference execution result shape is not canonical")
    present = set(execution_result) & _CAPTAIN_MERGE_PROVENANCE_KEYS
    if not present:
        return None
    if present != _CAPTAIN_MERGE_PROVENANCE_KEYS:
        raise SagaError("Captain audit merge provenance is incomplete")

    provenance = {key: execution_result.get(key) for key in _CAPTAIN_MERGE_PROVENANCE_KEYS}
    duplicate_queue = execution_result.get("verified_duplicate_queue")
    if "verified_duplicate_queue" in execution_result:
        if (
            not isinstance(duplicate_queue, dict)
            or set(duplicate_queue) != {
                "preflight_passed",
                "duplicate_dispatch_prevented",
                "queue_entry_id",
                "merge_queue_reconciliation",
            }
            or duplicate_queue.get("preflight_passed") is not True
            or duplicate_queue.get("duplicate_dispatch_prevented") is not True
            or not isinstance(duplicate_queue.get("queue_entry_id"), str)
            or not 1 <= len(duplicate_queue["queue_entry_id"]) <= 256
            or duplicate_queue.get("merge_queue_reconciliation")
            not in {"already_queued_before_dispatch", "queued_during_dispatch_guard"}
        ):
            raise SagaError("Captain audit verified duplicate queue proof is invalid")
        provenance["verified_duplicate_queue"] = dict(duplicate_queue)
    if provenance["provenance_schema_version"] != 2:
        raise SagaError("Captain audit merge provenance schema is unsupported")
    for key in (
        "execution_invoked",
        "dispatch_succeeded",
        "verification_passed",
        "remote_mutation_observed",
        "merge_completion_verified",
        "merge_queued",
        "external_merge_observed",
    ):
        if not isinstance(provenance[key], bool):
            raise SagaError(f"Captain audit merge provenance {key} must be boolean")
    merge_sha = provenance["observed_merge_sha"]
    if merge_sha is not None:
        _sha40(merge_sha, "Captain audit merge provenance observed_merge_sha")
    if provenance["dispatch_succeeded"] and not provenance["execution_invoked"]:
        raise SagaError("Captain audit merge provenance dispatch success lacks invocation")
    if merge_sha is not None and not provenance["merge_completion_verified"]:
        raise SagaError("Captain audit merge provenance SHA lacks completion proof")
    if provenance["merge_completion_verified"] and not (
        provenance["verification_passed"]
        and provenance["remote_mutation_observed"]
        and merge_sha is not None
    ):
        raise SagaError("Captain audit merge completion provenance is internally inconsistent")

    if (
        provenance["dispatch_succeeded"]
        and provenance["verification_passed"]
        and provenance["remote_mutation_observed"]
        and provenance["merge_completion_verified"]
        and merge_sha is not None
        and not provenance["external_merge_observed"]
    ):
        expected_mode = "captain_dispatch_verified"
    elif (
        not provenance["execution_invoked"]
        and not provenance["dispatch_succeeded"]
        and provenance["verification_passed"]
        and provenance["remote_mutation_observed"]
        and provenance["merge_completion_verified"]
        and merge_sha is not None
        and provenance["external_merge_observed"]
    ):
        expected_mode = "external_merge_reconciled"
    elif (
        provenance["verification_passed"]
        and provenance["merge_queued"]
        and not provenance["merge_completion_verified"]
        and merge_sha is None
        and not provenance["external_merge_observed"]
        and (
            (provenance["execution_invoked"] and duplicate_queue is None)
            or (
                not provenance["execution_invoked"]
                and not provenance["dispatch_succeeded"]
                and not provenance["remote_mutation_observed"]
                and duplicate_queue is not None
            )
        )
    ):
        expected_mode = "captain_queue_dispatch_pending"
    else:
        expected_mode = "unverified"
    if duplicate_queue is not None and expected_mode != "captain_queue_dispatch_pending":
        raise SagaError("Captain audit duplicate queue proof is incompatible with provenance")
    if provenance["provenance_mode"] != expected_mode:
        raise SagaError("Captain audit merge provenance mode is internally inconsistent")
    return provenance


def _verified_captain_audit_reference_identity(
    plan: dict[str, Any],
    audit_ref: dict[str, Any],
    *,
    receipt_sha256_json: ReceiptHasher | None = None,
    require_passed: bool = True,
    _audit_snapshot: Any = None,
) -> dict[str, Any]:
    try:
        import grabowski_audit_query

        snapshot = (
            _audit_snapshot if _audit_snapshot is not None
            else grabowski_audit_query.capture_verified_audit_snapshot()
        )
    except (ImportError, OSError, RuntimeError, ValueError) as exc:
        raise SagaError(
            f"verified Captain audit snapshot unavailable: {type(exc).__name__}"
        ) from exc

    completion_sha = _sha256(
        audit_ref.get("completion_record_sha256"),
        "captain_result.completion_record_sha256",
    )
    completion = _verified_captain_audit_record(
        completion_sha, snapshot=snapshot, audit_query_module=grabowski_audit_query
    )
    intent_sha = _sha256(
        completion.get("intent_audit_sha256"),
        "Captain audit completion.intent_audit_sha256",
    )
    intent = _verified_captain_audit_record(
        intent_sha, snapshot=snapshot, audit_query_module=grabowski_audit_query
    )

    receipt_hasher = receipt_sha256_json or sha256_json
    expected_identity = plan["expected_identity"]
    expected_base = (
        expected_identity.get("base") if plan["saga_kind"] == "pr-settlement" else None
    )
    expected_base_sha = (
        expected_identity.get("expected_base_sha")
        if plan["saga_kind"] == "pr-settlement"
        else None
    )
    expected_common = {
        "kind": "grabowski_captain_run_audit",
        "action": plan["captain_handoff"]["action"],
        "target_sha256": receipt_hasher(plan["captain_handoff"]["target"]),
        "expected_head": expected_identity["expected_head"],
        "expected_base": expected_base,
        "expected_base_sha": expected_base_sha,
    }
    for phase, record in (("intent", intent), ("completion", completion)):
        if (
            record.get("operation") != f"captain-run-audit-{phase}"
            or record.get("phase") != phase
        ):
            raise SagaError(f"Captain audit {phase} record has the wrong operation")
        drift = [
            key for key, expected in expected_common.items()
            if record.get(key) != expected
        ]
        if drift:
            raise SagaError(
                f"Captain audit {phase} differs from saga plan: " + ", ".join(drift)
            )
    if completion.get("intent_audit_sha256") != intent_sha:
        raise SagaError("Captain audit completion is not bound to its intent")
    for field in ("actor_id", "context_sha256", "request_sha256"):
        if completion.get(field) != intent.get(field):
            raise SagaError(f"Captain audit {field} changed between intent and completion")

    execution_result = completion.get("execution_result")
    if not isinstance(execution_result, dict):
        raise SagaError("Captain audit completion lacks execution result binding")
    if completion.get("execution_result_sha256") != receipt_hasher(execution_result):
        raise SagaError("Captain audit execution result digest mismatch")
    provenance = _captain_merge_provenance_from_execution_result(execution_result)
    if not _CAPTAIN_AUDIT_RESULT_IDENTITY_KEYS.issubset(execution_result):
        raise SagaError("Captain audit reference execution result identity is incomplete")
    result_status = execution_result.get("status")
    if result_status not in {"passed", "blocked", "failed"}:
        raise SagaError("Captain audit execution result status is invalid")
    if require_passed and result_status != "passed":
        raise SagaError("Captain audit reference requires a passed Captain result")
    receipt_sha = _sha256(
        execution_result.get("receipt_sha256"),
        "Captain audit execution_result.receipt_sha256",
    )
    output_sha = _sha256(
        execution_result.get("output_sha256"),
        "Captain audit execution_result.output_sha256",
    )
    identity = {
        "intent_record_sha256": intent_sha,
        "completion_record_sha256": completion_sha,
        "action": expected_common["action"],
        "target_sha256": expected_common["target_sha256"],
        "expected_head": expected_common["expected_head"],
        "expected_base": expected_base,
        "expected_base_sha": expected_base_sha,
        "receipt_sha256": receipt_sha,
        "output_sha256": output_sha,
        "status": result_status,
    }
    if provenance is not None:
        identity["merge_provenance"] = provenance
    return identity


def _validate_mechanic_result(
    plan: dict[str, Any],
    mechanic_result: Any,
    *,
    receipt_sha256_json: ReceiptHasher | None = None,
) -> tuple[dict[str, Any], dict[str, Any], list[str], bool]:
    receipt_hasher = receipt_sha256_json or sha256_json
    receipt, output = _validate_grip_result(
        mechanic_result,
        expected_grip="mechanic-loop",
        field="mechanic_result",
        receipt_sha256_json=receipt_hasher,
    )
    planned_actions = plan["mechanic_actions"]
    child_actions = output.get("actions")
    if (
        child_actions is None
        and receipt.get("status") == "blocked"
        and receipt.get("phase") == "preflight"
    ):
        return receipt, output, [], False
    if not isinstance(child_actions, list):
        raise SagaError("mechanic_result actions are missing")
    if output.get("requested_action_count") != len(planned_actions):
        raise SagaError("mechanic_result requested action count differs from saga plan")
    if output.get("executed_action_count") != len(child_actions):
        raise SagaError("mechanic_result executed action count is inconsistent")
    if len(child_actions) > len(planned_actions):
        raise SagaError("mechanic_result executed unplanned actions")

    child_receipts: list[str] = []
    semantic_child_results: list[bool] = []
    for index, record_value in enumerate(child_actions):
        if not isinstance(record_value, Mapping):
            raise SagaError(f"mechanic_result.actions[{index}] must be an object")
        record = dict(record_value)
        planned = planned_actions[index]
        expected_fields = {
            "index": index,
            "action": planned["action"],
            "grip": planned["action"],
            "target": planned["target"],
            "scope": planned["scope"],
            "receipt_path": planned["receipt_path"],
            "allow_mutation": planned["allow_mutation"],
        }
        drift = [
            name for name, expected in expected_fields.items() if record.get(name) != expected
        ]
        if drift:
            raise SagaError(
                f"mechanic_result.actions[{index}] differs from saga plan: {', '.join(drift)}"
            )
        child_receipt = _bounded_mapping(
            record.get("receipt"), f"mechanic_result.actions[{index}].receipt"
        )
        child_output = _bounded_mapping(
            record.get("output", {}), f"mechanic_result.actions[{index}].output"
        )
        child_grip = child_receipt.get("grip")
        if (
            child_receipt.get("kind") != "grabowski.operator_grip_receipt"
            or child_receipt.get("schema_version") != 1
            or not isinstance(child_grip, Mapping)
            or child_grip.get("name") != planned["action"]
        ):
            raise SagaError(
                f"mechanic_result.actions[{index}] lacks the planned child grip receipt"
            )
        child_sha = _sha256(
            child_receipt.get("receipt_sha256"),
            f"mechanic_result.actions[{index}].receipt.receipt_sha256",
        )
        if child_sha != receipt_hasher(
            {key: item for key, item in child_receipt.items() if key != "receipt_sha256"}
        ):
            raise SagaError(f"mechanic_result.actions[{index}] child receipt digest mismatch")
        if record.get("child_receipt_sha256") != child_sha:
            raise SagaError(f"mechanic_result.actions[{index}] child receipt binding mismatch")
        if child_receipt.get("output_sha256") != receipt_hasher(child_output):
            raise SagaError(f"mechanic_result.actions[{index}] child output digest mismatch")
        if record.get("receipt_status") != child_receipt.get("status"):
            raise SagaError(f"mechanic_result.actions[{index}] child status mismatch")
        child_receipts.append(child_sha)
        semantic_child_results.append(
            _child_semantically_ready(plan, planned, child_output)
        )

    complete = output.get("complete") is True
    mechanic_passed = (
        receipt.get("status") == "passed"
        and complete
        and len(child_actions) == len(planned_actions)
        and all(
            isinstance(item, Mapping) and item.get("receipt_status") == "passed"
            for item in child_actions
        )
    )
    if receipt.get("status") == "passed" and not mechanic_passed:
        raise SagaError("mechanic_result claims pass without complete planned child success")
    prepare_passed = mechanic_passed and all(semantic_child_results)
    return receipt, output, child_receipts, prepare_passed


def build_run_receipt(
    plan_value: Any,
    mechanic_result: Any,
    *,
    receipt_sha256_json: ReceiptHasher | None = None,
) -> dict[str, Any]:
    plan = validate_plan(plan_value)
    receipt, output, child_receipts, prepare_passed = _validate_mechanic_result(
        plan,
        mechanic_result,
        receipt_sha256_json=receipt_sha256_json,
    )
    state = "captain_required" if prepare_passed else "prepare_blocked"
    body = {
        "schema_version": SCHEMA_VERSION,
        "kind": RUN_KIND,
        "saga_kind": plan["saga_kind"],
        "plan_sha256": plan["plan_sha256"],
        "mechanic_plan_sha256": sha256_json(plan["mechanic_actions"]),
        "idempotency_key": plan["idempotency_key"],
        "state": state,
        "captain_ready": prepare_passed,
        "phase_status": {
            "prepare": "passed" if prepare_passed else "blocked",
            "plan": "passed",
            "apply": "required" if prepare_passed else "blocked",
            "readback": "pending" if prepare_passed else "blocked",
            "settle": "pending" if prepare_passed else "blocked",
        },
        "mechanic_receipt_sha256": receipt["receipt_sha256"],
        "child_receipt_sha256s": child_receipts,
        "captain_handoff": plan["captain_handoff"] if prepare_passed else None,
        "captain_handoff_sha256": sha256_json(plan["captain_handoff"]),
        "required_readback": plan["readback_contract"],
        "recovery": (
            "invoke captain-run only with fresh evidence and this exact handoff; after ambiguous apply, read back before retry"
            if prepare_passed
            else "repair the blocked mechanic evidence and build a fresh saga run receipt"
        ),
        "does_not_establish": [
            "captain-execution-authority",
            "captain-execution-completion",
            "merge-completion",
            "deployment-completion",
        ],
    }
    return {
        **body,
        "run_sha256": sha256_json(body),
        "receipt_status": "passed" if prepare_passed else "blocked",
    }


def validate_run_receipt(value: Any, *, plan_value: Any) -> dict[str, Any]:
    plan = validate_plan(plan_value)
    run = _bounded_mapping(value, "run_receipt")
    run_sha = _sha256(run.get("run_sha256"), "run_receipt.run_sha256")
    material = {
        key: item for key, item in run.items() if key not in {"run_sha256", "receipt_status"}
    }
    expected_sha = sha256_json(material)
    if run_sha != expected_sha:
        raise SagaError("run_receipt digest mismatch")
    if run.get("kind") != RUN_KIND or run.get("schema_version") != SCHEMA_VERSION:
        raise SagaError("run_receipt contract is unsupported")
    if run.get("plan_sha256") != plan["plan_sha256"]:
        raise SagaError("run_receipt is bound to another saga plan")
    if run.get("mechanic_plan_sha256") != sha256_json(plan["mechanic_actions"]):
        raise SagaError("run_receipt Mechanic plan binding drifted")
    if (
        run.get("saga_kind") != plan["saga_kind"]
        or run.get("idempotency_key") != plan["idempotency_key"]
    ):
        raise SagaError("run_receipt saga identity drifted")
    if run.get("captain_handoff_sha256") != sha256_json(plan["captain_handoff"]):
        raise SagaError("run_receipt Captain handoff drifted")
    hashes = run.get("child_receipt_sha256s")
    if not isinstance(hashes, list) or any(
        not isinstance(item, str) or SHA256_RE.fullmatch(item) is None for item in hashes
    ):
        raise SagaError("run_receipt child receipt bindings are invalid")
    captain_ready = run.get("captain_ready") is True
    if captain_ready:
        if run.get("state") != "captain_required" or run.get("captain_handoff") != plan["captain_handoff"]:
            raise SagaError("run_receipt Captain-ready state is inconsistent")
    elif run.get("state") != "prepare_blocked" or run.get("captain_handoff") is not None:
        raise SagaError("run_receipt blocked state is inconsistent")
    return run


def _verified_saga_run_record(
    audit_ref: Any, *, _audit_snapshot: Any = None
) -> dict[str, Any]:
    audit_ref = validate_saga_run_receipt_ref(audit_ref)
    try:
        import grabowski_audit_query

        snapshot = (
            _audit_snapshot if _audit_snapshot is not None
            else grabowski_audit_query.capture_verified_audit_snapshot()
        )
    except (ImportError, OSError, RuntimeError, ValueError) as exc:
        raise SagaError(
            f"verified Saga run audit snapshot unavailable: {type(exc).__name__}"
        ) from exc

    record_sha = _sha256(
        audit_ref.get("record_sha256"), "run_receipt.record_sha256"
    )
    try:
        record = _verified_captain_audit_record(
            record_sha, snapshot=snapshot, audit_query_module=grabowski_audit_query
        )
    except SagaError as exc:
        raise SagaError(
            f"verified Saga run audit record unavailable: {record_sha}"
        ) from exc
    if (
        record.get("schema_version") != SCHEMA_VERSION
        or record.get("kind") != SAGA_RUN_AUDIT_KIND
        or record.get("operation") != SAGA_RUN_AUDIT_OPERATION
    ):
        raise SagaError("verified Saga run audit record contract is invalid")
    return record


def _validate_saga_run_record(
    record: dict[str, Any], plan: dict[str, Any]
) -> dict[str, Any]:
    if record.get("plan_sha256") != plan["plan_sha256"]:
        raise SagaError("verified Saga run audit record is bound to another saga plan")
    if record.get("saga_kind") != plan["saga_kind"]:
        raise SagaError("verified Saga run audit record saga kind drifted")
    if "plan" in record and validate_plan(record["plan"]) != plan:
        raise SagaError("verified Saga run audit stored plan drifted")
    run_value = _bounded_mapping(
        record.get("run_receipt"), "verified Saga run audit.run_receipt"
    )
    if record.get("run_receipt_sha256") != sha256_json(run_value):
        raise SagaError("verified Saga run audit receipt digest mismatch")
    run = validate_run_receipt(run_value, plan_value=plan)
    if record.get("run_sha256") != run["run_sha256"]:
        raise SagaError("verified Saga run audit run digest mismatch")
    return run


def _verified_saga_run_receipt_reference(
    plan: dict[str, Any], audit_ref: dict[str, Any], *, _audit_snapshot: Any = None
) -> dict[str, Any]:
    return _validate_saga_run_record(
        _verified_saga_run_record(audit_ref, _audit_snapshot=_audit_snapshot), plan
    )


def recover_saga_run(
    audit_ref: Any, *, _audit_snapshot: Any = None
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Resolve the exact plan and run from one verified, immutable audit record.

    Older records deliberately require the original explicit plan parameters.
    Neither a guessed plan nor caller-supplied receipt data is recovery evidence.
    """
    record = _verified_saga_run_record(audit_ref, _audit_snapshot=_audit_snapshot)
    if "plan" not in record:
        raise SagaError("legacy Saga run audit lacks the plan; supply original plan parameters")
    plan = validate_plan(record["plan"])
    return plan, _validate_saga_run_record(record, plan)


def resolve_captain_saga_lease_owner(parameters: dict[str, Any]) -> str:
    """Resolve the owner from a verified Captain-ready PR Saga, not merge authority."""
    plan, run = recover_saga_run(parameters["saga_run_ref"])
    if (
        plan["saga_kind"] != "pr-settlement"
        or run.get("captain_ready") is not True
        or run.get("state") != "captain_required"
    ):
        raise SagaError("Captain handoff requires a verified Captain-ready PR Saga")
    run_id = plan["target"].get("bureau_run_id")
    if run_id is None:
        raise SagaError("Captain handoff requires a Bureau-bound PR Saga")
    actions = parameters.get("actions")
    if not isinstance(actions, list) or len(actions) != 1:
        raise SagaError("Captain handoff requires exactly one PR merge action")
    action = actions[0]
    handoff = plan["captain_handoff"]
    if (
        not isinstance(action, dict)
        or action.get("action") != handoff["action"]
        or action.get("target") != handoff["target"]
        or type(action["target"].get("pr")) is not int
    ):
        raise SagaError("Captain handoff action or target differs from verified Saga")
    identity = plan["expected_identity"]
    for parameter, field in (
        ("expected_head", "expected_head"),
        ("expected_base_sha", "expected_base_sha"),
        ("diff_sha256", "expected_diff_sha256"),
    ):
        if parameters.get(parameter) != identity[field]:
            raise SagaError(f"Captain handoff {parameter} differs from verified Saga")
    intent = parameters.get("execution_intent")
    context = intent.get("context") if isinstance(intent, dict) else None
    if not isinstance(context, dict):
        raise SagaError("Captain handoff requires an execution intent context")
    owner = f"bureau-run:{run_id}"
    if "lease_owner_id" in context and context["lease_owner_id"] != owner:
        raise SagaError("Captain handoff owner differs from verified Saga")
    return owner


def _captain_outcome(
    captain_result: dict[str, Any],
    *,
    plan: dict[str, Any],
    receipt_sha256_json: ReceiptHasher | None = None,
) -> tuple[str, dict[str, Any] | None, str | None, str]:
    receipt, output = _validate_grip_result(
        captain_result,
        expected_grip="captain-run",
        field="captain_result",
        receipt_sha256_json=receipt_sha256_json,
    )
    actions = output.get("actions")
    executions = output.get("executions")
    if not isinstance(actions, list) or len(actions) != 1 or not isinstance(actions[0], Mapping):
        raise SagaError("captain_result must contain exactly one action")
    action = actions[0]
    if action.get("action") != plan["captain_handoff"]["action"]:
        raise SagaError("captain_result action differs from saga handoff")
    if action.get("target") != plan["captain_handoff"]["target"]:
        raise SagaError("captain_result target differs from saga handoff")
    execution = (
        executions[0]
        if isinstance(executions, list)
        and len(executions) == 1
        and isinstance(executions[0], Mapping)
        else None
    )
    receipt_status = receipt.get("status")
    invoked = execution.get("execution_invoked") is True if isinstance(execution, Mapping) else False
    verified = execution.get("verification_passed") is True if isinstance(execution, Mapping) else False
    if receipt_status == "passed" and verified:
        return "verified", dict(execution), None, receipt["receipt_sha256"]
    if invoked:
        return (
            "outcome_unknown",
            dict(execution) if isinstance(execution, Mapping) else None,
            str(output.get("decision") or receipt_status or "unknown"),
            receipt["receipt_sha256"],
        )
    return (
        "blocked",
        dict(execution) if isinstance(execution, Mapping) else None,
        str(output.get("decision") or receipt_status or "blocked"),
        receipt["receipt_sha256"],
    )


def validate_captain_audit_binding(
    value: Any,
    *,
    plan_value: Any,
    captain_result_value: Any,
    receipt_sha256_json: ReceiptHasher | None = None,
    _audit_snapshot: Any = None,
) -> dict[str, Any]:
    plan = validate_plan(plan_value)
    captain = _bounded_mapping(captain_result_value, "captain_result")
    receipt_hasher = receipt_sha256_json or sha256_json
    audit_ref = (
        validate_captain_audit_result_ref(captain)
        if is_captain_audit_result_ref(captain)
        else None
    )
    receipt = None
    trusted_audit_identity = None
    if audit_ref is None:
        receipt, _output = _validate_grip_result(
            captain,
            expected_grip="captain-run",
            field="captain_result",
            receipt_sha256_json=receipt_hasher,
        )
    else:
        trusted_audit_identity = _verified_captain_audit_reference_identity(
            plan, audit_ref, receipt_sha256_json=receipt_hasher,
            _audit_snapshot=_audit_snapshot,
        )

    binding = _bounded_mapping(value, "captain_audit_binding")
    required = {
        "schema_version", "kind", "authority", "intent_record_sha256",
        "completion_record_sha256", "action", "target_sha256",
        "expected_head", "expected_base", "expected_base_sha",
        "receipt_sha256", "output_sha256", "status", "binding_sha256",
    }
    allowed = required | {"merge_provenance"}
    if not required.issubset(binding) or not set(binding).issubset(allowed):
        raise SagaError("captain_audit_binding shape is not canonical")
    if (
        binding.get("schema_version") != SCHEMA_VERSION
        or binding.get("kind") != CAPTAIN_AUDIT_BINDING_KIND
        or binding.get("authority") != "verified_grabowski_audit_chain"
    ):
        raise SagaError("captain_audit_binding authority is invalid")

    binding_sha = _sha256(
        binding.get("binding_sha256"), "captain_audit_binding.binding_sha256"
    )
    binding_hasher = receipt_hasher
    if binding_sha != binding_hasher(
        {key: item for key, item in binding.items() if key != "binding_sha256"}
    ):
        raise SagaError("captain_audit_binding digest mismatch")
    _sha256(
        binding.get("intent_record_sha256"),
        "captain_audit_binding.intent_record_sha256",
    )
    _sha256(
        binding.get("completion_record_sha256"),
        "captain_audit_binding.completion_record_sha256",
    )

    if trusted_audit_identity is not None:
        expected_values = trusted_audit_identity
    else:
        assert receipt is not None
        captain_audit = captain.get("captain_audit")
        if isinstance(captain_audit, Mapping) and captain_audit.get("status") == "complete":
            completion_meta = captain_audit.get("completion")
            completion_sha = (
                completion_meta.get("audit_record_sha256")
                if isinstance(completion_meta, Mapping)
                else None
            )
            if not isinstance(completion_sha, str):
                raise SagaError("captain_result complete audit evidence is malformed")
            trusted_audit_identity = _verified_captain_audit_reference_identity(
                plan,
                {
                    "schema_version": SCHEMA_VERSION,
                    "kind": CAPTAIN_AUDIT_RESULT_REF_KIND,
                    "completion_record_sha256": completion_sha,
                },
                receipt_sha256_json=receipt_hasher,
                require_passed=False,
            )
        elif plan["captain_handoff"]["action"] == "pr-merge":
            raise SagaError(
                "captain_result lacks complete audit evidence for pr-merge"
            )
        elif "merge_provenance" in binding:
            raise SagaError(
                "captain_result lacks complete audit evidence for merge provenance"
            )
        expected_identity = plan["expected_identity"]
        expected_base = (
            expected_identity.get("base")
            if plan["saga_kind"] == "pr-settlement"
            else None
        )
        expected_base_sha = (
            expected_identity.get("expected_base_sha")
            if plan["saga_kind"] == "pr-settlement"
            else None
        )
        expected_values = {
            "action": plan["captain_handoff"]["action"],
            "target_sha256": receipt_hasher(plan["captain_handoff"]["target"]),
            "expected_head": expected_identity["expected_head"],
            "expected_base": expected_base,
            "expected_base_sha": expected_base_sha,
            "receipt_sha256": receipt["receipt_sha256"],
            "output_sha256": receipt["output_sha256"],
            "status": receipt["status"],
        }

    if trusted_audit_identity is not None and receipt is not None:
        receipt_identity = {
            "receipt_sha256": receipt["receipt_sha256"],
            "output_sha256": receipt["output_sha256"],
            "status": receipt["status"],
        }
        receipt_drift = [
            key
            for key, observed in receipt_identity.items()
            if trusted_audit_identity.get(key) != observed
        ]
        if receipt_drift:
            raise SagaError(
                "captain_result receipt identity differs from verified audit evidence: "
                + ", ".join(receipt_drift)
            )
        expected_values = trusted_audit_identity

    expected_provenance = (
        trusted_audit_identity.get("merge_provenance")
        if isinstance(trusted_audit_identity, Mapping)
        else None
    )
    if expected_provenance is None:
        if "merge_provenance" in binding:
            raise SagaError(
                "captain_audit_binding merge provenance lacks verified audit evidence"
            )
    elif binding.get("merge_provenance") != expected_provenance:
        raise SagaError(
            "captain_audit_binding merge provenance differs from verified audit evidence"
        )

    drift = [
        key for key, expected in expected_values.items()
        if binding.get(key) != expected
    ]
    if drift:
        raise SagaError(
            "captain_audit_binding differs from saga/Captain evidence: "
            + ", ".join(drift)
        )
    return binding


def _settle_pr(plan: dict[str, Any], readback: dict[str, Any]) -> tuple[str, list[str]]:
    expected = plan["expected_identity"]
    reasons: list[str] = []
    if readback.get("state") != "MERGED":
        reasons.append("pr_not_merged")
    if readback.get("headRefOid") != expected["expected_head"]:
        reasons.append("pr_head_mismatch")
    if readback.get("baseRefName") != expected["base"]:
        reasons.append("pr_base_mismatch")
    if readback.get("number") != expected["pr"]:
        reasons.append("pr_number_mismatch")
    merge_commit = readback.get("mergeCommit")
    merge_oid = merge_commit.get("oid") if isinstance(merge_commit, Mapping) else None
    if not isinstance(merge_oid, str) or SHA40_RE.fullmatch(merge_oid) is None:
        reasons.append("pr_merge_commit_missing")
    return ("settled", []) if not reasons else ("recovery_required", reasons)


def _settle_runtime(plan: dict[str, Any], readback: dict[str, Any]) -> tuple[str, list[str]]:
    expected_head = plan["expected_identity"]["expected_head"]
    identity = readback.get("identity")
    integrity = readback.get("integrity")
    serving = readback.get("serving_process")
    if not isinstance(identity, Mapping) or not isinstance(integrity, Mapping) or not isinstance(serving, Mapping):
        return "recovery_required", ["deployment_identity_incomplete"]
    if identity.get("repo_head") != expected_head:
        return "readback_pending", ["runtime_head_not_converged"]
    reasons: list[str] = []
    if identity.get("completion_status") != "complete":
        reasons.append("deployment_manifest_incomplete")
    if not integrity or any(value is not True for value in integrity.values()):
        reasons.append("runtime_integrity_not_fully_valid")
    if serving.get("matches_deployed_manifest") is not True:
        reasons.append("serving_process_manifest_mismatch")
    if serving.get("serves_deployed_release") is not True:
        reasons.append("serving_process_not_on_deployed_release")
    return ("settled", []) if not reasons else ("recovery_required", reasons)


def settle(
    *,
    plan_value: Any,
    run_receipt_value: Any,
    captain_result_value: Any,
    captain_audit_binding_value: Any,
    readback_value: Any,
    receipt_sha256_json: ReceiptHasher | None = None,
    _audit_snapshot: Any = None,
) -> dict[str, Any]:
    plan = validate_plan(plan_value)
    if is_saga_run_receipt_ref(run_receipt_value):
        run_ref = validate_saga_run_receipt_ref(run_receipt_value)
        run = _verified_saga_run_receipt_reference(
            plan, run_ref, _audit_snapshot=_audit_snapshot
        )
    else:
        run = validate_run_receipt(run_receipt_value, plan_value=plan)
    captain = _bounded_mapping(captain_result_value, "captain_result")
    captain_audit_binding = validate_captain_audit_binding(
        captain_audit_binding_value,
        plan_value=plan,
        captain_result_value=captain,
        receipt_sha256_json=receipt_sha256_json,
        _audit_snapshot=_audit_snapshot,
    )
    readback = _bounded_mapping(readback_value, "readback")
    if run.get("captain_ready") is not True or run.get("state") != "captain_required":
        raise SagaError("blocked saga run cannot be settled as an applied saga")
    if is_captain_audit_result_ref(captain):
        captain_state = "verified"
        execution = {
            "source": "verified_grabowski_audit_chain",
            "completion_record_sha256": captain_audit_binding[
                "completion_record_sha256"
            ],
            "receipt_sha256": captain_audit_binding["receipt_sha256"],
            "output_sha256": captain_audit_binding["output_sha256"],
            "status": captain_audit_binding["status"],
        }
        captain_reason = None
        captain_receipt_sha256 = captain_audit_binding["receipt_sha256"]
    else:
        captain_state, execution, captain_reason, captain_receipt_sha256 = _captain_outcome(
            captain,
            plan=plan,
            receipt_sha256_json=receipt_sha256_json,
        )
    if captain_state == "blocked":
        state = "apply_blocked"
        reasons = [f"captain_blocked:{captain_reason}"]
    elif captain_state == "outcome_unknown":
        state = "recovery_required"
        reasons = [f"captain_outcome_unknown:{captain_reason}"]
    elif plan["saga_kind"] == "pr-settlement":
        state, reasons = _settle_pr(plan, readback)
    else:
        state, reasons = _settle_runtime(plan, readback)
    phase_status = {
        "prepare": "passed",
        "plan": "passed",
        "apply": "passed" if captain_state == "verified" else "blocked" if captain_state == "blocked" else "unknown",
        "readback": "passed" if state == "settled" else "pending" if state == "readback_pending" else "requires_recovery",
        "settle": "passed" if state == "settled" else "pending" if state == "readback_pending" else "blocked",
    }
    body = {
        "schema_version": SCHEMA_VERSION,
        "kind": SETTLEMENT_KIND,
        "saga_kind": plan["saga_kind"],
        "plan_sha256": plan["plan_sha256"],
        "run_sha256": run["run_sha256"],
        "captain_result_sha256": sha256_json(captain),
        "captain_receipt_sha256": captain_receipt_sha256,
        "captain_audit_binding_sha256": captain_audit_binding["binding_sha256"],
        "captain_audit_intent_record_sha256": captain_audit_binding["intent_record_sha256"],
        "captain_audit_completion_record_sha256": captain_audit_binding["completion_record_sha256"],
        "readback_sha256": sha256_json(readback),
        "state": state,
        "phase_status": phase_status,
        "reasons": reasons,
        "captain_execution": execution,
        "retry_allowed": state in {"readback_pending"},
        "required_next_action": (
            "none"
            if state == "settled"
            else "repeat typed deployment identity readback and saga-settle only"
            if state == "readback_pending"
            else "perform authoritative target readback and repair named evidence; never blind-retry Captain"
        ),
        "does_not_establish": [
            "cross-system-atomicity",
            "future-correctness",
            "automatic-Captain-retry-authority",
            "policy-bypass",
        ],
    }
    return {**body, "settlement_sha256": sha256_json(body), "receipt_status": "passed" if state in {"settled", "readback_pending"} else "blocked"}


def settle_external_merge(
    *,
    plan_value: Any,
    run_receipt_value: Any,
    captain_result_value: Any,
    readback_value: Any,
) -> dict[str, Any]:
    """Record an external merge as terminal, never as a Captain apply.

    Both the Saga run and blocked Captain completion must already exist in the
    verified immutable audit chain. Only the caller-owned GitHub readback
    supplies the *subsequent* actual merge identity.
    """
    plan = validate_plan(plan_value)
    if plan["saga_kind"] != "pr-settlement":
        raise SagaError("external merge closeout applies only to PR sagas")
    if not is_saga_run_receipt_ref(run_receipt_value):
        raise SagaError("external merge closeout requires an immutable Saga run audit reference")
    if not is_captain_audit_result_ref(captain_result_value):
        raise SagaError("external merge closeout requires an immutable Captain audit reference")

    run = _verified_saga_run_receipt_reference(
        plan, validate_saga_run_receipt_ref(run_receipt_value)
    )
    if run.get("captain_ready") is not True or run.get("state") != "captain_required":
        raise SagaError("external merge Saga run was not Captain-ready")

    audit = _verified_captain_audit_reference_identity(
        plan, validate_captain_audit_result_ref(captain_result_value),
        require_passed=False,
    )
    # The historical pre-execution block deliberately has no successful
    # merge verification in Captain. It does attest a no-dispatch boundary.
    expected_provenance = {
        "provenance_schema_version": 2,
        "execution_invoked": False,
        "dispatch_succeeded": False,
        "verification_passed": False,
        "remote_mutation_observed": False,
        "merge_completion_verified": False,
        "merge_queued": False,
        "external_merge_observed": True,
        "observed_merge_sha": None,
        "provenance_mode": "unverified",
    }
    if audit.get("status") != "blocked" or audit.get("merge_provenance") != expected_provenance:
        raise SagaError("Captain audit does not prove the exact external-merge no-dispatch boundary")

    readback = _bounded_mapping(readback_value, "external_merge_readback")
    if set(readback) != {"pr", "base_branch", "base_to_merge", "merge_to_current"}:
        raise SagaError("external merge readback has missing or unexpected fields")
    pr = _bounded_mapping(readback["pr"], "external_merge_readback.pr")
    result, reasons = _settle_pr(plan, pr)
    if result != "settled":
        raise SagaError("external merge PR identity is not verified: " + ", ".join(reasons))
    merge_sha = pr["mergeCommit"]["oid"]
    expected = plan["expected_identity"]
    branch = _bounded_mapping(readback["base_branch"], "external_merge_readback.base_branch")
    if (
        set(branch) != {"name", "sha", "protected"}
        or branch["name"] != expected["base"]
        or branch["protected"] is not True
    ):
        raise SagaError("external merge base branch identity or protection is invalid")
    current_head = _sha40(branch.get("sha"), "external merge current protected base SHA")

    def check_ancestry(name: str, left: str, right: str, *, require_ahead: bool) -> None:
        comparison = _bounded_mapping(readback[name], f"external_merge_readback.{name}")
        if set(comparison) != {"status", "ahead_by", "behind_by", "base", "merge_base", "head"}:
            raise SagaError(f"external merge {name} ancestry shape is invalid")
        ahead = comparison.get("ahead_by")
        if (
            comparison.get("base") != left
            or comparison.get("head") != right
            or comparison.get("merge_base") != left
            or type(ahead) is not int
            or type(comparison.get("behind_by")) is not int
            or comparison["behind_by"] != 0
            or ahead < (1 if require_ahead else 0)
            or comparison.get("status") != ("ahead" if require_ahead else "ahead" if ahead else "identical")
        ):
            raise SagaError(f"external merge {name} ancestry is not proven")

    check_ancestry("base_to_merge", expected["expected_base_sha"], merge_sha, require_ahead=True)
    check_ancestry("merge_to_current", merge_sha, current_head, require_ahead=False)
    if merge_sha == current_head and readback["merge_to_current"]["ahead_by"] != 0:
        raise SagaError("external merge current branch identity contradicts ancestry")
    if merge_sha != current_head and readback["merge_to_current"]["ahead_by"] == 0:
        raise SagaError("external merge current branch head is inconsistent")

    body = {
        "schema_version": SCHEMA_VERSION,
        "kind": "grabowski.saga_external_merge_settlement",
        "saga_kind": "pr-settlement",
        "state": "externally_merged",
        "plan_sha256": plan["plan_sha256"],
        "run_sha256": run["run_sha256"],
        "reviewed_diff_sha256": expected["expected_diff_sha256"],
        "captain_audit_intent_record_sha256": audit["intent_record_sha256"],
        "captain_audit_completion_record_sha256": audit["completion_record_sha256"],
        "blocked_captain_receipt_sha256": audit["receipt_sha256"],
        "captain_result_status": "blocked",
        "captain_execution": "not_performed",
        "captain_dispatch_succeeded": False,
        "merge_provenance": "external_no_captain_apply",
        "pr": expected["pr"],
        "repository": expected["repository"],
        "base": expected["base"],
        "expected_base_sha": expected["expected_base_sha"],
        "head_sha": expected["expected_head"],
        "merged_commit_sha": merge_sha,
        "current_protected_base_sha": current_head,
        "readback_sha256": sha256_json(readback),
        "phase_status": {
            "prepare": "passed",
            "plan": "passed",
            "apply": "not_performed_by_captain",
            "readback": "passed",
            "settle": "externally_merged",
        },
        "retry_allowed": False,
        "required_next_action": "none; preserve Captain no-dispatch evidence",
        "does_not_establish": [
            "Captain_merge_compliance",
            "Captain_apply_success",
            "absence_of_external_side_effects",
            "future_correctness",
        ],
    }
    return {**body, "settlement_sha256": sha256_json(body)}
