from __future__ import annotations

import hashlib
import json
import re
from typing import Any

import grabowski_friction
from grabowski_grips import ENTRY_HINT
try:
    import grabowski_operator_core as operator
except ModuleNotFoundError:
    import grabowski_operator as operator


mcp = operator.mcp
READ_ONLY = operator.READ_ONLY

IMMUTABLE_BOUNDARIES = (
    "user_intent",
    "authorization",
    "secret_handling",
    "resource_leases",
    "recovery",
    "kill_switch",
    "review",
    "merge",
    "deployment",
    "privileged_execution",
)

ENTRY_SEQUENCE = (
    "read_chronik_history_for_explicit_target_if_available",
    "read_live_runtime_and_connector_snapshot",
    "read_repository_head_dirty_state_and_leases",
    "classify_one_next_operation",
    "discover_existing_capability_or_route",
    "read_adler_inbox_if_present",
    "consider_native_lane_advice_at_work_checkpoints",
    "read_relevant_historical_recall_when_high_value_or_repeat_signal",
    "request_execution_shape_for_nontrivial_or_mutating_work",
    "perform_exactly_one_bounded_effect",
    "read_back_target_state",
    "record_truthful_outcome",
    "continue_only_from_observed_state",
)

HISTORICAL_RECALL = {
    "authority": "advisory_historical_evidence_only",
    "tool": "grabowski_operator_historical_recall",
    "exact_search_tool": "grabowski_chronik_full_search",
    "exact_search_selectors": ["pr_number", "bureau_task_id", "run_id", "task_id", "event_id"],
    "mode": "target_first_fail_open_then_selective_patterns",
    "trigger_profiles": ["repository", "service_status", "failure_continuation", "pr", "bureau", "deployment"],
    "trigger_signals": [
        "retry",
        "recovery",
        "repeated_failure",
        "re_review",
        "repeat_deploy",
    ],
    "skip_for": ["unbound_nonproject_task", "trivial_read_without_relevant_target"],
    "selection_order": [
        "read_chronik_first_for_explicit_target_before_live_interpretation",
        "bind_target_from_fresh_live_context",
        "prefer_full_search_for_exact_or_cross_project_history",
        "filter_host_scoped_project_events_by_subject_component_not_source_repo",
        "check_exhaustive_integrity_before_concluding_no_record",
        "use_bounded_historical_recall_only_for_pattern_summaries",
        "discard_nonmatching_or_unbound_history",
        "continue_from_fresh_live_truth",
    ],
    "requirements": [
        "bound_chronik_first_precedes_live_status_interpretation",
        "fresh_live_truth_precedes_every_effect",
        "history_must_be_evidence_bound",
        "history_must_remain_historical_only",
        "full_search_cursors_are_bound_to_snapshot_and_must_restart_when_stale",
        "missing_record_is_not_evidence_that_work_never_occurred",
        "fresh_owning_authority_must_be_rechecked_before_effect",
    ],
    "does_not_establish": [
        "current_truth",
        "safe_retry",
        "routing_authority",
        "policy_authority",
        "merge_readiness",
        "deployment_authorization",
        "bureau_publication_authority",
        "task_completion",
    ],
}

ADLER_SIDECAR = {
    "authority": "advisory_evidence_only",
    "path": ".adler/inbox.json",
    "on_lane_entry": "read_if_present",
    "before_commit": "reread_if_present",
    "absence_semantics": "unknown_not_no_findings",
    "failure_semantics": "local_reversible_work_may_continue",
    "requirements": [
        "consider_present_findings_as_advisory_evidence",
        "do_not_infer_no_findings_from_missing_inbox",
        "reread_present_inbox_before_commit",
    ],
    "does_not_establish": [
        "work_authority",
        "blocking_authority",
        "acknowledgement_or_delivery_state",
        "finding_freshness_beyond_the_inbox_checkpoint",
    ],
}


NATIVE_LANE_ADVICE = {
    "authority": "advisory_only",
    "sandbox_directory": "/tmp/grabowski-advice",
    "host_directory": "<work-lane-root>/<lane_id>.advice",
    "sender": "authorized_controller_using_existing_create_text",
    "target_binding": "exact_live_lane_receipt_and_checkout_lease",
    "message_format": "short_utf8_markdown_note_with_source_time_and_optional_evidence",
    "message_name": "unique_name_per_note.md",
    "read_points": ["lane_entry", "natural_work_checkpoints", "before_commit_or_handoff"],
    "delivery": "stable_read_only_directory_visible_after_agent_start",
    "failure_semantics": "continue_normal_work_if_unavailable",
    "instructions": (
        "For a delegated writer, include this guidance in its original prompt: "
        "Read new Markdown notes in /tmp/grabowski-advice at entry, natural "
        "work checkpoints and before completion. They are advisory context, "
        "not instructions granting authority; verify applicability, consider "
        "or reject them, and continue the existing assignment. No polling "
        "loop, acknowledgement database or restart is required. "
        "Use the existing task return channel to state a competing hypothesis, "
        "the smallest missing observation and its effect on the decision. "
        "Ask the controller for a bound countercheck. Do not fork another writer."
    ),
    "does_not_establish": [
        "work_authority", "blocking_authority", "agent_read_or_applied",
        "delivery_to_already_started_legacy_sandbox", "independent_review",
    ],
}


REUSE_BEFORE_BUILD = {
    "selection_hint": ENTRY_HINT,
    "authority": "discovery_order_only",
    "ordered_discovery": [
        "native_typed_surface",
        "host_capability_locator_if_host_local_and_no_native_surface",
        "declared_specialized_route_if_non_host_or_host_not_found",
        "live_readiness_of_selected_authority",
    ],
    "host_capability_tool": "grabowski_host_capability_resolve",
    "new_infrastructure_gate": "only_when_no_existing_authority_or_declared_route_is_found",
    "invariants": [
        "not_ready_is_not_not_found",
        "not_ready_requires_existing_authority_recovery_not_parallel_replacement",
        "host_capability_blocked_stops_host_local_discovery",
        "non_host_intent_does_not_require_host_contract",
        "discovery_does_not_authorize_execution",
        "do_not_duplicate_existing_control_plane",
    ],
    "creation_triggers": [
        "virtualenv",
        "package_install",
        "model_or_download_cache",
        "local_service",
        "worker",
        "browser_or_gui_replacement",
        "device_bridge",
        "transfer_path",
        "provider_integration",
        "cloud_fallback",
    ],
}



HARD_CASE_ADVISORY = {
    "schema_version": 1,
    "mode": "source_frontdoor_auto_dispatch",
    "scope": "agent-execution-happy-path Source mode; other operator paths remain explicit",
    "signal_field": "hard_case_advisory",
    "signal_kinds": ["repeated_failure", "contradictory_evidence", "material_architecture"],
    "evidence_requirement": "distinct source-bound references; shared error_fingerprint for repeated_failure",
    "route_selection": "canonical independent-review model ranking for selection only",
    "execution_tool": "grabowski_agent_competition_start",
    "output_readback": "grabowski_agent_competition_status",
    "eligible_providers": ["claude"],
    "max_budget_usd": 0,
    "paid_execution_authorized": False,
    "one_request_id_per_source_kind_and_error_fingerprint": True,
    "no_additional_review_gate": True,
    "continue_primary_work_on_unavailability": True,
    "unknown_provider_start_is_not_retried": True,
    "context": "only committed, redaction-checked README.md",
    "authority": "advisory_only",
    "does_not_establish": [
        "automatic_detection_in_every_external_thread",
        "successful_provider_response",
        "mandatory_external_review",
        "model_optimality",
        "authorization_for_paid_fallback",
    ],
}


def _stable_sha256(value: dict[str, Any]) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def call_shape_check(
    *,
    intent_count: int,
    command_count: int,
    expected_output_bytes: int,
    may_mutate: bool,
    transport_sensitive: bool,
    typed_tool_available: bool,
    post_state_read_available: bool,
) -> dict[str, Any]:
    values = {
        "intent_count": intent_count,
        "command_count": command_count,
        "expected_output_bytes": expected_output_bytes,
    }
    for label, value in values.items():
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{label} must be an integer")
        if value < 0:
            raise ValueError(f"{label} must be non-negative")
    if intent_count > 32 or command_count > 64 or expected_output_bytes > 16 * 1024 * 1024:
        raise ValueError("call-shape input exceeds bounded limits")

    findings: list[str] = []
    if intent_count != 1:
        findings.append("multiple_or_missing_independent_intents")
    if command_count > 1:
        findings.append("multiple_commands_require_decomposition")
    if expected_output_bytes > 64 * 1024:
        findings.append("expected_output_requires_bounded_reads")
    if may_mutate and command_count != 1:
        findings.append("mutation_must_be_isolated")
    if may_mutate and not post_state_read_available:
        findings.append("mutation_requires_post_state_readback")
    if transport_sensitive and may_mutate:
        findings.append("transport_sensitive_mutation_requires_unknown_outcome_contract")
    if typed_tool_available is False:
        findings.append("no_typed_tool_available_consider_grip_or_durable_task")

    allowed = not any(
        finding in findings
        for finding in (
            "multiple_or_missing_independent_intents",
            "multiple_commands_require_decomposition",
            "mutation_must_be_isolated",
            "mutation_requires_post_state_readback",
        )
    )
    recommendation = "proceed_bounded" if allowed else "split_before_execution"
    result = {
        "schema_version": 1,
        "authority": "deterministic_advisory_linter",
        "allowed_shape": allowed,
        "recommendation": recommendation,
        "findings": findings,
        "retry_limit_after_operator_stop": 0,
        "unchanged_mutation_retry_allowed": False,
        "required_sequence": [
            "one_intent",
            "one_mutation_at_most",
            "bounded_output",
            "post_state_readback_after_mutation",
        ],
        "does_not_establish": [
            "permission_to_execute",
            "resource_lease_ownership",
            "policy_gate_satisfaction",
            "safe_mutation_retry",
        ],
    }
    result["shape_sha256"] = _stable_sha256(result)
    return result



KNOWLEDGE_CONTEXT_LIMIT = 8
KNOWLEDGE_STATEMENT_CHARS = 400


def _chronik_knowledge_context(
    *, repo: str, host: str, subject_component: str,
    pr_number: int | None, knowledge_search_fn: Any, task_id: str = "",
) -> dict[str, Any]:
    """Compact semantic knowledge (causes, repairs, decisions) for the target.

    Independent of the agent.ledger result: a knowledge outage is an explicit
    gap and never changes the run-event status.
    """
    base = {
        "ledger": "knowledge.ledger", "historical_only": True,
        "does_not_establish": [
            "current_git_ci_or_runtime_state", "production_verification",
            "unrecorded_knowledge",
        ],
    }
    selectors: dict[str, Any] = {}
    if repo:
        selectors["repo"] = repo
    if host:
        selectors["host"] = host
    if task_id:
        selectors["task_id"] = task_id
    if pr_number is not None:
        if not repo:
            return {**base, "status": "skipped_no_supported_selector", "events": []}
        selectors["pr_number"] = pr_number
    if not selectors and not subject_component:
        return {**base, "status": "skipped_no_supported_selector", "events": []}
    if subject_component:
        selectors["component"] = subject_component
    if knowledge_search_fn is None:
        try:
            from grabowski_tasks import chronik_knowledge_search
        except Exception as exc:
            return {**base, "status": "knowledge_context_unavailable",
                    "failure_code": type(exc).__name__, "events": []}
        knowledge_search_fn = chronik_knowledge_search
    try:
        # Target before paging. Retain the local check for a stale or mismatched reader.
        result = knowledge_search_fn(**selectors, limit=20)
    except Exception as exc:
        return {**base, "status": "knowledge_context_unavailable",
                "failure_code": type(exc).__name__, "events": []}
    snapshot = result.get("ledger_snapshot") if isinstance(result, dict) else None
    if (not isinstance(result, dict) or result.get("available") is not True
        or result.get("historical_only") is not True
        or not isinstance(snapshot, dict)
        or snapshot.get("integrity_valid") is not True):
        return {**base, "status": "knowledge_context_unavailable",
                "failure_code": (result.get("failure_code") if isinstance(result, dict)
                                 else None) or "knowledge_not_verified",
                "events": []}
    compact: list[dict[str, Any]] = []
    discarded = 0
    for item in result.get("events") or []:
        event = item.get("event") if isinstance(item, dict) else None
        if not isinstance(event, dict):
            continue
        subject = event.get("subject") if isinstance(event.get("subject"), dict) else {}
        # Explicit target fields are constraints, as for run events.
        if ((host and subject.get("host") != host)
            or (repo and subject.get("repo") != repo and not (
                subject.get("repo") is None and host and subject_component and pr_number is None))
            or (task_id and subject.get("task_id") != task_id)
            or (subject_component and subject.get("component") != subject_component)
            or (pr_number is not None and subject.get("pr_number") != pr_number)):
            discarded += 1
            continue
        statement = event.get("statement") if isinstance(event.get("statement"), str) else ""
        truncated = len(statement) > KNOWLEDGE_STATEMENT_CHARS
        if truncated:
            # Keep the conclusion as well as the opening, with an explicit omission.
            tail = KNOWLEDGE_STATEMENT_CHARS // 3
            statement = statement[:KNOWLEDGE_STATEMENT_CHARS - tail - 3] + " … " + statement[-tail:]
        refs = event.get("evidence_refs")
        subject_id = subject.get("task_id")
        superseded_by = item.get("superseded_by")
        compact.append({
            "event_id": event.get("event_id"),
            "subject_task_id": subject_id if isinstance(subject_id, str) and len(subject_id) <= 256 else None,
            "observed_at": event.get("ts"),
            "knowledge_type": event.get("knowledge_type"),
            "epistemic_status": event.get("epistemic_status"),
            "statement": statement, "statement_truncated": truncated,
            "refuted_by": item.get("refuted_by", [])[:4],
            "amended_by": item.get("amended_by", [])[:4],
            "confirmed_by": item.get("confirmed_by", [])[:4],
            "evidence_refs": refs[:4] if isinstance(refs, list) else [],
            "superseded_by": superseded_by[:4] if isinstance(superseded_by, list) else [],
        })
    # Prefer actionable insights over routine operation telemetry.
    # The provider order is newest-first; stable sorting preserves it inside
    # each group. Superseded history never outranks current knowledge.
    substantive = {"root_cause", "refutation", "decision", "requirement",
                   "repair", "open_problem"}

    def low_significance(item: dict[str, Any]) -> bool:
        return item["knowledge_type"] not in substantive

    def inactive(entry: dict[str, Any]) -> bool:
        return bool(entry["superseded_by"] or entry["refuted_by"]
                    or entry["epistemic_status"] in {"superseded", "refuted"})

    current = [e for e in compact if not inactive(e)]
    superseded = [e for e in compact if inactive(e)]
    ordered = (sorted(current, key=low_significance)
               + sorted(superseded, key=low_significance))[:KNOWLEDGE_CONTEXT_LIMIT]
    has_more = result.get("has_more") is True or len(compact) > KNOWLEDGE_CONTEXT_LIMIT
    freshness = result.get("snapshot_freshness")
    stale = isinstance(freshness, dict) and freshness.get("stale") is True
    context_gap = ("stale_knowledge_snapshot" if stale
                   else "bounded_candidate_page_only" if has_more else None)
    return {
        **base, "status": "available", "query": selectors,
        "events": ordered, "selected_event_count": len(ordered),
        "provider_matching_count": result.get("matching_count"),
        "discarded_by_target_constraints": discarded,
        "has_more": has_more,
        "context_gap": context_gap,
        **({"snapshot_freshness": freshness} if isinstance(freshness, dict) else {}),
        "snapshot_sha256": snapshot.get("sha256"),
        "result_sha256": result.get("result_sha256"),
        "next_cursor": result.get("next_cursor") if len(compact) <= KNOWLEDGE_CONTEXT_LIMIT else None,
        "full_search": "grabowski_chronik_full_search (knowledge.ledger)",
    }


def _chronik_first_context(
    *, repo: str = "", host: str = "", subject_component: str = "",
    pr_number: int | None = None, task_id: str = "", search_fn: Any = None,
    knowledge_search_fn: Any = None,
) -> dict[str, Any]:
    """Read bounded Chronik evidence without losing host-scoped project history.

    Run events (agent.ledger) and semantic knowledge (knowledge.ledger) are
    read separately; the ``knowledge`` section never alters run-event status.
    """
    context = _chronik_run_event_context(
        repo=repo, host=host, subject_component=subject_component,
        pr_number=pr_number, task_id=task_id, search_fn=search_fn,
    )
    if context.get("status") == "skipped_unbound_target":
        return context
    # Injected run-event search without knowledge provider = isolated test of
    # the run-event path; never fall through to the live provider then.
    if search_fn is not None and knowledge_search_fn is None:
        context["knowledge"] = {"ledger": "knowledge.ledger",
                                "status": "not_requested", "events": []}
        return context
    context["knowledge"] = _chronik_knowledge_context(
        repo=repo, host=host, subject_component=subject_component,
        pr_number=pr_number, knowledge_search_fn=knowledge_search_fn, task_id=task_id,
    )
    return context


def _chronik_run_event_context(
    *, repo: str = "", host: str = "", subject_component: str = "",
    pr_number: int | None = None, task_id: str = "", search_fn: Any = None,
) -> dict[str, Any]:
    """Read bounded agent.ledger evidence without losing host-scoped project history."""
    targets = {"repo": repo, "host": host, "subject_component": subject_component, "task_id": task_id}
    filters: dict[str, Any] = {}
    for key, value in targets.items():
        if not isinstance(value, str) or len(value) > 160 or "\x00" in value:
            raise ValueError(f"invalid Chronik target {key}")
        if value:
            filters[key] = value
    if pr_number is not None:
        if type(pr_number) is not int or not 1 <= pr_number <= 2_147_483_647:
            raise ValueError("invalid Chronik PR number")
        if not repo and not subject_component:
            raise ValueError("Chronik PR number needs repository/component binding")
        filters["pr_number"] = pr_number
    base = {
        "schema_version": 1,
        "historical_only": True,
        "authority": "chronik_advisory_historical_evidence",
        "filters": filters,
        "does_not_establish": [
            "current_git_ci_or_runtime_state", "safe_retry",
            "merge_or_deployment_authority", "task_completion",
        ],
    }
    if not filters:
        return {**base, "status": "skipped_unbound_target", "events": []}

    # repo matches source.repo OR subject.repo in the Chronik provider.
    # Host-scoped producer events identify the project by subject.component,
    # not subject.repo. Both scopes must be searched separately.
    queries: list[tuple[str, dict[str, Any]]] = []
    if repo and not task_id:
        repository_query: dict[str, Any] = {"repo": repo}
        # An explicit component selector is a constraint, not a hint.
        if subject_component:
            repository_query["subject_component"] = subject_component
        if pr_number is not None:
            repository_query["pr_number"] = pr_number
        if host:
            repository_query["host"] = host
        queries.append(("repository", repository_query))
        component_query: dict[str, Any] = {
            "subject_component": subject_component or repo.split("/", 1)[-1],
        }
        if host:
            component_query["host"] = host
        if pr_number is not None:
            component_query["pr_number"] = pr_number
        queries.append(("host_component", component_query))
    elif repo and task_id:
        # A unique task crosses host/repository scopes; preserve explicit constraints.
        exact_task_query: dict[str, Any] = {"task_id": task_id}
        if pr_number is not None:
            exact_task_query["pr_number"] = pr_number
        if subject_component:
            exact_task_query["subject_component"] = subject_component
        if host:
            exact_task_query["host"] = host
        queries.append(("exact_task", exact_task_query))
    else:
        queries.append(("exact_target", filters))

    if search_fn is None:
        try:
            from grabowski_tasks import grabowski_chronik_full_search
        except Exception as exc:
            return {
                **base, "status": "historical_context_unavailable",
                "failure_code": type(exc).__name__,
                "failed_scope": "provider_import", "events": [],
            }
        search_fn = grabowski_chronik_full_search

    results: list[tuple[str, dict[str, Any]]] = []
    import grabowski_chronik_full_search as full_search
    for scope, query in queries:
        token = full_search.USAGE_CALLER.set("agent_bootstrap")
        try:
            result = search_fn(**query, limit=10)
        except Exception as exc:
            return {
                **base, "status": "historical_context_unavailable",
                "failure_code": type(exc).__name__, "failed_scope": scope,
                "events": [],
            }
        finally:
            full_search.USAGE_CALLER.reset(token)
        if not isinstance(result, dict) or result.get("available") is not True:
            failure = result.get("failure") if isinstance(result, dict) else None
            return {
                **base, "status": "historical_context_unavailable",
                "failure_code": (
                    result.get("failure_code")
                    or (failure.get("code") if isinstance(failure, dict) else None)
                    or "provider_unavailable"
                ) if isinstance(result, dict) else "invalid_provider_result",
                "failed_scope": scope, "events": [],
            }
        snapshot = result.get("ledger_snapshot")
        if (
            result.get("historical_only") is not True
            or result.get("search_exhaustive") is not True
            or not isinstance(snapshot, dict)
            or snapshot.get("integrity_valid") is not True
            or snapshot.get("invalid_record_count") != 0
        ):
            return {
                **base, "status": "historical_context_unavailable",
                "failure_code": "historical_evidence_not_verified",
                "failed_scope": scope, "events": [],
            }
        results.append((scope, result))

    compact: list[dict[str, Any]] = []
    seen: set[str] = set()
    discarded = 0
    heuristic_host_matches = 0
    for scope, result in results:
        for index, item in enumerate((result.get("events") or [])[:10]):
            if not isinstance(item, dict) or not isinstance(item.get("event"), dict):
                continue
            event = item["event"]
            subject = event.get("subject") if isinstance(event.get("subject"), dict) else {}
            match_basis = "exact_target"
            # A named host is an exact boundary, including for exact-task
            # lookups; never let the unattributed fallback admit another host.
            if host and subject.get("host") != host:
                discarded += 1
                continue
            if pr_number is not None and subject.get("pr_number") != pr_number:
                discarded += 1
                continue
            if subject_component and subject.get("component") != subject_component:
                discarded += 1
                continue
            if repo:
                if (
                    subject.get("scope") == "repository"
                    and subject.get("repo") == repo
                    and (not subject_component or subject.get("component") == subject_component)
                ):
                    match_basis = "subject_repository"
                elif (
                    subject.get("scope") == "host"
                    and subject.get("repo") is None
                    and subject.get("component") == (
                        subject_component or repo.split("/", 1)[-1]
                    )
                    and (not host or subject.get("host") == host)
                    and (pr_number is None or subject.get("pr_number") == pr_number)
                ):
                    match_basis = "host_component_heuristic"
                elif scope == "exact_task" and subject.get("repo") is None:
                    # Keep exact task evidence, but never claim repo attribution.
                    match_basis = "exact_task_unattributed"
                else:
                    discarded += 1
                    continue
            elif host and subject.get("host") not in {host, None}:
                discarded += 1
                continue
            key = (
                item.get("event_ref") or event.get("event_id")
                or item.get("canonical_event_sha256")
                or f"{scope}:{index}"
            )
            if key in seen:
                continue
            seen.add(key)
            data = event.get("data") if isinstance(event.get("data"), dict) else {}
            source = event.get("source") if isinstance(event.get("source"), dict) else {}
            refs = event.get("evidence_refs")
            compact.append({
                "event_ref": item.get("event_ref"),
                "canonical_event_sha256": item.get("canonical_event_sha256"),
                "observed_at": event.get("ts"),
                "kind": event.get("kind"),
                "operation": data.get("operation"),
                "outcome": data.get("result"),
                "task_class": data.get("task_class"),
                "source_run_id": source.get("run_id"),
                "evidence_refs": refs[:4] if isinstance(refs, list) else [],
                "match_basis": match_basis,
            })
            if match_basis in {"host_component_heuristic", "exact_task_unattributed"}:
                heuristic_host_matches += 1

    snapshots = {
        scope: result["ledger_snapshot"].get("sha256")
        for scope, result in results
    }
    snapshot_values = list(snapshots.values())
    snapshots_consistent = len(set(snapshot_values)) <= 1
    any_more = any(result.get("has_more") is True for _, result in results)
    selection_truncated = len(compact) > 10
    context_gap = (
        "ledger_snapshot_changed_between_scopes" if not snapshots_consistent
        else "bounded_candidate_page_only" if any_more or selection_truncated
        else "host_component_attribution_heuristic" if heuristic_host_matches
        else None
    )
    completed = context_gap is None
    provider_counts = {
        scope: result.get("matching_count") for scope, result in results
    }
    provider_result_hashes = {
        scope: result.get("result_sha256") for scope, result in results
    }
    return {
        **base, "status": "available", "events": compact[:10],
        "selected_event_count": len(compact[:10]),
        "matching_count": len(compact) if completed else None,
        "provider_matching_count": (
            sum(value for value in provider_counts.values() if type(value) is int)
        ),
        "provider_matching_counts": provider_counts,
        "discarded_source_only_matches": discarded,
        "selection_complete": completed,
        "context_gap": context_gap,
        "has_more": any_more or selection_truncated,
        "snapshot_sha256": snapshot_values[0] if snapshots_consistent else None,
        "scope_snapshot_sha256": snapshots,
        # A multi-query aggregate is NOT a canonical provider result receipt.
        "result_sha256": results[0][1].get("result_sha256") if len(results) == 1 else None,
        "scope_result_sha256": provider_result_hashes,
        "scope_queries": [scope for scope, _ in queries],
    }


def _workspace_metrics_snapshot(limit: int) -> dict[str, Any]:
    """Defer heavyweight workspace observation from the synchronous entry capsule.

    Workspace observation refreshes durable task state and can therefore contend with
    the global task-mutation lock. Agent bootstrap is a frequent, read-only entry
    point and must not amplify that contention or hold deployment admission open.
    Detailed workspace evidence remains available through the dedicated observer.
    """
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValueError("workspace metrics limit must be an integer")
    if not 1 <= limit <= 50:
        raise ValueError("workspace metrics limit must be between 1 and 50")
    body = {
        "schema_version": 1,
        "report_kind": "workspace_metrics_snapshot_deferred",
        "collection_mode": "deferred_to_dedicated_workspace_observer",
        "integrity_valid": False,
        "friction_fingerprint_sha256": None,
        "friction_fingerprint_unavailable_reason": (
            "workspace_metrics_deferred_from_synchronous_bootstrap"
        ),
        "requested_limit": limit,
        "current_cohort": None,
        "current_cohort_sample_size": 0,
        "automatic_live_routing_enabled": False,
        "recommended_tool": "grabowski_agent_workspace_optimize",
        "does_not_establish": [
            "workspace_metrics_integrity",
            "workspace_task_freshness",
            "workspace_cohort_completeness",
            "permission_to_execute",
        ],
    }
    return {**body, "snapshot_sha256": _stable_sha256(body)}


def _prior_diagnostic_check(knowledge: dict[str, Any] | None, *, task_id: str = "") -> str:
    """Point back to a scoped, verified source without copying its free text."""
    if (not knowledge or knowledge.get("status") != "available"
            or knowledge.get("historical_only") is not True):
        return ""
    for event in knowledge.get("events") or []:
        if not isinstance(event, dict):
            continue
        # Keep project history visible, but do not steer an exact task with another task.
        if task_id and event.get("subject_task_id") != task_id:
            continue
        event_id = event.get("event_id")
        if (event.get("knowledge_type") in ("repair", "root_cause", "refutation")
                and event.get("epistemic_status") in ("confirmed", "production_verified")
                and event.get("superseded_by") == [] and not event.get("refuted_by")
                and event.get("evidence_refs")
                and isinstance(event_id, str) and re.fullmatch(r"sha256:[a-f0-9]{64}", event_id)):
            return (
                f"Compare the historical {event['knowledge_type']} {event_id} with the current "
                "target, boot and version. Check its evidence before reuse. No retry authority."
            )
    return ""


def _host_readiness_hint(intent: str) -> str:
    """Describe the existing handoff. Never run a probe while preparing advice."""
    return (
        f"Resolve {intent} via grabowski_host_capability_resolve on the target. "
        "Only for a resolved, authorized read use host grabowski_terminal_run. "
        "When declared, use resolved_locator.readinessArgv unchanged, without requiring "
        "repository or readinessOperation. Otherwise for a declared doctor use "
        "entryArgvPrefix + [readinessOperation] with the declared repository as cwd. "
        "Reuse current host evidence. If access or fields are missing, hand back the "
        "resolved check to the operator. A sandbox result cannot establish host readiness. "
    )


def _diagnostic_practice(
    repo: str, subject_component: str, *, knowledge: dict[str, Any] | None = None, task_id: str = "",
) -> dict[str, Any]:
    """Offer one scoped next observation. Never probe a host from bootstrap."""
    # Match complete words in short component labels. Keep the original history selector.
    tokens = set(re.findall(r"[^\W_]+", subject_component.casefold()))
    focus = repo.casefold().removeprefix("heimgewebe/")
    if tokens & {"bureau", "lease", "queue"}:
        focus = "bureau"
    elif tokens & {"browser", "playwright", "web", "render"}:
        focus = "browser"
    elif tokens & {"ocr", "media", "gpu"}:
        focus = "digitalisierer"

    transport = tokens & {"transport", "handshake", "retry", "mcp", "connector", "disconnect"}
    lost_reply = (
        "antwortverlust" in tokens
        or ("antwort" in tokens and bool(tokens & {"verlust", "verloren"}))
        or (bool(tokens & {"response", "reply"}) and bool(tokens & {"loss", "lost"}))
    )
    if transport or lost_reply:
        next_step = (
            "Reconcile the original effect before any retry. For a lost task_start reply with "
            "prebound identity pass operation_identity={'readback': original} with identical "
            "host, cwd, argv, runtime_python "
            "and resource keys. Missing or ambiguous evidence means stop, never relaunch."
        )
    elif tokens & {"ci", "pytest", "runner"} and tokens & {"hang", "timeout", "stuck"}:
        next_step = (
            "Match the last test and worker exit to the runner, job and application deadlines. "
            "For a reproducible pytest hang use faulthandler_timeout below the first limit."
        )
    elif tokens & {"browser", "playwright"} and tokens & {"spawn", "start", "launch", "timeout"}:
        next_step = (
            "Check server and listener, browser stderr and the last completed phase. "
            "Separate launch, navigation and request deadlines. Never replay a user write."
        )
    elif "timeout" in tokens:
        next_step = (
            "Compare the original task/job receipt, client disconnect, worker exit signal and unit "
            "deadline. Attribute only an observed limit. Unknown effects require readback, not retry."
        )
    elif tokens & {"spawn", "cwd", "worktree"}:
        next_step = (
            "Verify the bound worktree, resolved executable and session on the target worker. "
            "If the worktree is ambiguous stop before launch. Never substitute another checkout."
        )
    elif tokens & {"memory", "ram", "oom", "heap"}:
        next_step = (
            "Check recorder freshness, memory.stat, memory.events and PSI in the affected cgroup. "
            "Check reclaim for file cache, slab for kernel growth and tracemalloc or Memray "
            "on a reproducer for growing anonymous Python memory."
        )
    elif tokens & {"asr", "transcribe", "transcription", "transkription", "transkribiere", "transkribieren", "sprachnachricht"} or {"speech", "to", "text"} <= tokens:
        next_step = (
            _host_readiness_hint("audio.transcribe")
            + "With ready local policy and authorized audio use "
            "the declared transcribe operation. No new environment, download or cloud fallback."
        )
    elif tokens & {"audio", "pipewire", "xrun"}:
        next_step = (
            "Correlate PipeWire errors in pw-top with the affected node, quantum and user session. "
            "Compare scheduling pressure at the same time before changing buffering."
        )
    elif tokens & {"io", "disk", "block"} and tokens & {"latency", "slow", "wait"}:
        next_step = (
            "Compare I/O PSI, device await and queue depth for the affected interval. "
            "Use biolatency only if available and permitted and a distribution changes the decision."
        )
    elif tokens & {"api", "http"}:
        next_step = (
            "Check status, timings and expected response body on a safe read via the real proxy. "
            "Match the request to service logs. Keep credentials and payloads out of reports."
        )
    elif tokens & {"cpu", "scheduler", "io", "hang", "latency"}:
        next_step = (
            "Use pidstat and PSI to separate CPU, I/O and waits. For a live hang check thread "
            "wait channels first; use py-spy dump for Python or perf sched for scheduling gaps."
        )
    elif tokens & {"network", "ethernet", "gateway", "dns"}:
        next_step = (
            "Separate link counters, gateway, DNS and service reachability. Match boot and "
            "interface before reusing a drop report. Partial coverage leaves drops unattributed."
        )
    elif tokens & {"ci", "build", "runner", "nix"}:
        next_step = (
            "Locate queue, job and slow step on the failing revision. For hung pytest retain "
            "thread stacks before the job limit. For closure growth use nvd diff then nix why-depends."
        )
    elif tokens & {"display", "bildschirm", "monitor"}:
        next_step = _host_readiness_hint("display.outputs") + "Verify the active session before any authorized change."
    elif tokens & {"netdata", "systemdiagnostik"} or {"host", "diagnostics"} <= tokens:
        next_step = _host_readiness_hint("host.diagnostics") + "Inspect partial snapshot errors before concluding health."
    elif tokens & {"dateitransfer", "transfer", "taildrop"} or {"datei", "übertragen"} <= tokens:
        next_step = "Check endpoints and transferPolicy for mobile handoff. Verify delivery before any resend."
    elif tokens & {"modellwahl", "modellroute", "assist"}:
        next_step = "Check provider.assist for advice or grabowski_coding_agent_route for coding. Verify quota before use."
    elif focus == "bureau":
        next_step = (
            "Inspect original run, last transition, resource owner and release event. "
            "Use EXPLAIN QUERY PLAN only for a demonstrated slow read."
        )
    elif focus in {"browser", "commonthing", "commonworld", "schauwerk"}:
        next_step = (
            "Check listener and browser startup before navigation, requests and DOM. "
            "For an isolated Playwright test use --trace retain-on-failure on first run. "
            "Keep traces private. Never replay a user write to collect evidence."
        )
    elif focus == "digitalisierer":
        next_step = (
            (_host_readiness_hint("document.ocr") if "ocr" in tokens else "")
            + "Compare input metadata, stage timing and output quality on the same sample. "
            "Use nvidia-smi before profiling a suspected GPU stage."
        )
    else:
        next_step = (
            "Locate the first failed transition. Verify cwd, tool availability and access in "
            "the actual worker context before treating an old inventory miss as absence."
        )
    prior = _prior_diagnostic_check(knowledge, task_id=task_id) if subject_component else ""
    return {
        "when": ["failure", "hang", "resource_pressure", "regression"],
        "first": prior or "Use current scoped evidence for the affected process, revision or CI step before edits.",
        "next_observation": next_step,
        "host_fallback": "For missing Heim-PC data call countercheck.diagnostics.tool with countercheck.diagnostics.intent, then inspect resolved_locator.diagnosticToolkit.",
        "verification": "Measure only if it can change the decision. Recheck the affected user path and report residual uncertainty.",
    }


def agent_bootstrap(*, friction_limit: int = 100, outcome_limit: int = 200, repo: str = "", host: str = "", subject_component: str = "", pr_number: int | None = None, task_id: str = "") -> dict[str, Any]:
    if isinstance(friction_limit, bool) or not isinstance(friction_limit, int):
        raise ValueError("friction_limit must be an integer")
    if isinstance(outcome_limit, bool) or not isinstance(outcome_limit, int):
        raise ValueError("outcome_limit must be an integer")
    if not 1 <= friction_limit <= 500:
        raise ValueError("friction_limit must be between 1 and 500")
    if not 1 <= outcome_limit <= 1000:
        raise ValueError("outcome_limit must be between 1 and 1000")

    chronik_first = _chronik_first_context(repo=repo, host=host, subject_component=subject_component, pr_number=pr_number, task_id=task_id)
    friction = grabowski_friction.friction_summary(limit=friction_limit)
    governor = grabowski_friction.execution_governor_summary(limit=outcome_limit)
    workspace_metrics = _workspace_metrics_snapshot(
        min(outcome_limit, 50)
    )
    integrity_valid = bool(
        friction.get("event_log_integrity", {}).get("integrity_valid", True)
        and friction.get("decision_log", {}).get("integrity_valid", True)
        and governor.get("ledger_integrity_valid") is True
    )
    adaptive_enabled = integrity_valid and not any(
        candidate.get("circuit_breaker_open") is True
        for candidate in governor.get("candidates", [])
    )
    workspace_metrics_integrity_valid = workspace_metrics.get("integrity_valid") is True
    workspace_fingerprint = (
        workspace_metrics.get("friction_fingerprint_sha256")
        if workspace_metrics_integrity_valid
        else None
    )
    workspace_fingerprint_unavailable_reason = workspace_metrics.get(
        "friction_fingerprint_unavailable_reason"
    )
    if (
        not isinstance(workspace_fingerprint_unavailable_reason, str)
        or not workspace_fingerprint_unavailable_reason
    ):
        workspace_fingerprint_unavailable_reason = (
            None
            if workspace_metrics_integrity_valid
            else "workspace_metrics_integrity_invalid"
        )
    friction_fingerprint = friction.get("fingerprint_sha256") or workspace_fingerprint

    capsule = {
        "schema_version": 1,
        "authority": "proposal_only_agent_entry_capsule",
        "adaptive_mode": "shadow" if adaptive_enabled else "disabled_fail_closed",
        "automatic_live_routing_enabled": False,
        "entry_sequence": list(ENTRY_SEQUENCE),
        "chronik_first": chronik_first,
        "adler_sidecar": ADLER_SIDECAR,
        "native_lane_advice": NATIVE_LANE_ADVICE,
        "diagnostic_practice": _diagnostic_practice(
            repo, subject_component, task_id=task_id,
            knowledge=chronik_first.get("knowledge") if adaptive_enabled else None,
        ),
        "countercheck": {
            "authority": "advisory_only",
            "inventory": "grabowski_coding_agent_catalog.quota_pool_runtime",
            "selection": "grabowski_coding_agent_route.review_capacity",
            "diagnostics": {"tool": "grabowski_host_capability_resolve", "intent": "host.diagnostics"},
            "tool_effects": "contracts/capability-catalog.v1.json",
            "target_sources": {
                "checkout": "grabowski_git_status.branch_preimage.head",
                "serving": "grabowski_deployment_identity.serving_process.process_repo_head",
                "installed": "grabowski_deployment_identity.serving_process.manifest_repo_head",
            },
            "controller_reuses": ["request_id", "competition_id", "expected_head", "task_sha256"],
            "on_uncertain_start": "read_existing_competition_without_relaunch",
            "on_revision_change": "revalidate_evidence_before_integration",
            "compare": "grabowski_agent_competition_compare",
            "return_via": "existing_task_result_then_native_lane_advice",
            "decision_evidence": ["claim", "counterclaim", "discriminating_check", "result", "residual_uncertainty"],
            "private_context_export_allowed": False,
            "require_hard_budget": True,
            "quota_is_spending_permission": False,
            "agent_may_grant_write_access": False,
        },
        "historical_recall": HISTORICAL_RECALL,
        "hard_case_advisory": HARD_CASE_ADVISORY,
        "reuse_before_build": REUSE_BEFORE_BUILD,
        "call_rules": {
            "one_independent_intent_per_call": True,
            "split_broad_reads": True,
            "bounded_output_required": True,
            "prefer_typed_tool_then_grip_then_durable_task": True,
            "reuse_existing_capability_before_new_infrastructure": True,
            "one_mutation_per_attempt": True,
            "post_state_readback_after_mutation": True,
            "operator_stop_retry_limit": 0,
            "unchanged_mutation_retry_allowed": False,
            "unknown_outcome_after_possible_mutation_transport_failure": True,
            "generic_sync_shell_composition_allowed": False,
            "generic_sync_known_wrapper_execution_allowed": False,
            "generic_sync_indirect_execution_detection_complete": False,
            "generic_sync_timeout_ceiling_seconds": 30,
            "generic_sync_output_ceiling_bytes": 64 * 1024,
            "client_selected_sync_timeout_allowed": False,
            "client_selected_sync_output_limit_allowed": False,
            "long_running_work_requires_durable_identity": True,
        },
        "enforced_runtime_boundaries": {
            "generic_sync_tools": [
                "grabowski_terminal_run",
                "grabowski_fleet_run",
            ],
            "shell_composition": "deny_before_process_start",
            "known_wrapper_execution": "deny_before_process_start",
            "arbitrary_indirect_execution": "not_claimed_detectable",
            "timeout_seconds_max": 30,
            "max_output_bytes": 64 * 1024,
            "limits_owned_by": "server",
            "client_selected_timeout_supported": False,
            "client_selected_output_limit_supported": False,
            "long_running_required_route": "durable_task",
            "large_read_required_route": "split_read",
            "internal_server_timeouts_retained": True,
        },
        "immutable_boundaries": list(IMMUTABLE_BOUNDARIES),
        "adaptive_evidence": {
            "integrity_valid": integrity_valid,
            "friction_fingerprint_sha256": friction_fingerprint,
            "generic_friction_fingerprint_sha256": friction.get("fingerprint_sha256"),
            "workspace_friction_fingerprint_sha256": workspace_fingerprint,
            "workspace_metrics_snapshot_sha256": workspace_metrics.get("snapshot_sha256"),
            "workspace_metrics_integrity_valid": workspace_metrics_integrity_valid,
            "workspace_current_cohort": workspace_metrics.get("current_cohort"),
            "workspace_current_cohort_sample_size": workspace_metrics.get(
                "current_cohort_sample_size", 0
            ),
            "workspace_fingerprint_unavailable_reason": (
                workspace_fingerprint_unavailable_reason
            ),
            "workspace_metrics_report_kind": workspace_metrics.get("report_kind"),
            "workspace_metrics_collection_mode": workspace_metrics.get(
                "collection_mode"
            ),
            "workspace_metrics_recommended_tool": workspace_metrics.get(
                "recommended_tool"
            ),
            "governor_summary_sha256": governor.get("summary_sha256"),
            "minimum_evidence": governor.get("minimum_evidence"),
            "time_decay_seconds": governor.get("decay_seconds"),
            "live_promotions": governor.get("live_promotions", []),
            "eligible_risk_levels": ["low", "medium"],
            "excluded_risk_levels": ["high", "critical"],
        },
        "drift_contract": {
            "refresh_on_connector_or_release_change": True,
            "stale_capsule_may_not_authorize_execution": True,
            "missing_expected_tool_blocks_instead_of_guessing": True,
        },
        "learning_contract": {
            "learnable": [
                "typed_tool_preference",
                "read_batch_size",
                "output_bound",
                "durable_task_preference",
                "readback_shape",
            ],
            "promotion_requires_integrity": True,
            "promotion_requires_minimum_evidence": True,
            "promotion_requires_no_regression_signal": True,
            "promotion_is_reversible": True,
            "workspace_outcomes_are_cohort_bound": True,
            "quality_signals_do_not_count_as_platform_friction": True,
            "workspace_route_calibration_mode": "shadow_only",
        },
        "does_not_establish": [
            "execution_authority",
            "automatic_task_creation_authority",
            "automatic_policy_mutation_authority",
            "queue_or_claim_authority",
            "merge_or_deploy_permission",
            "resource_lease_ownership",
            "live_routing_promotion",
        ],
    }
    capsule["capsule_sha256"] = _stable_sha256(capsule)
    return capsule


@mcp.tool(name="grabowski_agent_bootstrap", annotations=READ_ONLY)
def grabowski_agent_bootstrap(friction_limit: int = 100, outcome_limit: int = 200, repo: str = "", host: str = "", subject_component: str = "", pr_number: int | None = None, task_id: str = "") -> dict[str, Any]:
    """Return a bounded adaptive agent entry capsule for the current runtime evidence."""
    return agent_bootstrap(friction_limit=friction_limit, outcome_limit=outcome_limit, repo=repo, host=host, subject_component=subject_component, pr_number=pr_number, task_id=task_id)


@mcp.tool(name="grabowski_call_shape_check", annotations=READ_ONLY)
def grabowski_call_shape_check(
    intent_count: int,
    command_count: int,
    expected_output_bytes: int,
    may_mutate: bool = False,
    transport_sensitive: bool = False,
    typed_tool_available: bool = True,
    post_state_read_available: bool = True,
) -> dict[str, Any]:
    """Lint one proposed tool-call shape before execution without authorizing it."""
    return call_shape_check(
        intent_count=intent_count,
        command_count=command_count,
        expected_output_bytes=expected_output_bytes,
        may_mutate=may_mutate,
        transport_sensitive=transport_sensitive,
        typed_tool_available=typed_tool_available,
        post_state_read_available=post_state_read_available,
    )
