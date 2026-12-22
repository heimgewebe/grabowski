from __future__ import annotations

from collections import Counter
import hashlib
import re
import sys
from typing import Any

import grabowski_consumer_surface as consumer_surface

AUDIT_FUTURE_TOLERANCE_SECONDS = 300
AUDIT_PROJECTION_LABEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,79}")
AUDIT_TASK_ATTEMPT_UNIT_RE = re.compile(r".+-a(?P<attempt>[1-9][0-9]*)\.service\Z")
AUDIT_SIGNAL_WINDOW_SECONDS = 604_800
AUDIT_SIGNAL_GRACE_SECONDS = 300
AUDIT_SIGNAL_MAX_EVIDENCE_REFS = 20
# Exact native reads are bounded independently of the size of the audit cohort.
AUDIT_KNOWLEDGE_READBACK_LIMIT = 8
AUDIT_SIGNAL_IDS = (
    "uncertain_outcome",
    "contract_contradiction",
    "transition_gap",
    "repeated_blockade",
    "stale_attention",
)
AUDIT_TRANSITION_PAIRS = (
    ("runtime-state-retention-intent", "runtime-state-retention-complete"),
    ("runtime-deploy-schedule-intent", "runtime-deploy-scheduled"),
)
# New transition families fail closed under prefix truncation until their
# positive-gap semantics are explicitly proven prefix-monotonic.
AUDIT_PREFIX_MONOTONIC_TRANSITION_INTENTS = frozenset(
    {"runtime-deploy-schedule-intent"}
)
RETENTION_COMPLETION_AUDIT_RECONCILIATION_OPERATION = (
    "runtime-state-retention-completion-audit-reconciled"
)
AUDIT_EVIDENCE_RECORD_SHA256_FIELD = "__grabowski_audit_evidence_record_sha256"
AUDIT_CONTRADICTION_OPERATION_TERMS = (
    "contract",
    "envelope",
    "projection",
    "receipt",
    "result",
    "schema",
)
AUDIT_CONTRADICTION_STRONG_TERMS = (
    "contradict",
    "inconsistent",
    "mismatch",
    "widerspr",
)
AUDIT_CONTRADICTION_DUAL_REPORT_MARKERS = ("while", "simultaneously")


def _label(value: Any, *, fallback: str = "unknown") -> str:
    if not isinstance(value, str) or not value:
        return fallback
    return value if AUDIT_PROJECTION_LABEL_RE.fullmatch(value) else "<redacted>"


def _audit_sha256_valid(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def _runtime_snapshot_timestamp_valid(value: Any, *, end_unix: int) -> bool:
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and 0 <= value <= end_unix + AUDIT_FUTURE_TOLERANCE_SECONDS
    )


def _audit_record_evidence_sha256(record: dict[str, Any]) -> str | None:
    stored = record.get("record_sha256")
    if _audit_sha256_valid(stored):
        return stored
    derived = record.get(AUDIT_EVIDENCE_RECORD_SHA256_FIELD)
    return derived if _audit_sha256_valid(derived) else None


def _audit_record_ref(record: dict[str, Any]) -> str | None:
    value = _audit_record_evidence_sha256(record)
    return f"audit-record-sha256:{value}" if value is not None else None


def _audit_signal_refs(values: list[str]) -> tuple[list[str], bool]:
    ordered = list(dict.fromkeys(value for value in values if value))
    return ordered[:AUDIT_SIGNAL_MAX_EVIDENCE_REFS], len(
        ordered
    ) > AUDIT_SIGNAL_MAX_EVIDENCE_REFS


def _audit_signal_entry(
    signal_id: str,
    *,
    status: str,
    severity: str,
    count: int | None,
    observed_count: int | None,
    evidence_refs: list[str],
    evidence_quality: str,
    recommended_action: str,
    details: dict[str, Any] | None = None,
    does_not_establish: list[str] | None = None,
) -> dict[str, Any]:
    if signal_id not in AUDIT_SIGNAL_IDS:
        raise RuntimeError(f"unknown audit signal id: {signal_id}")
    refs, truncated = _audit_signal_refs(evidence_refs)
    return {
        "id": signal_id,
        "status": status,
        "severity": severity,
        "count": count,
        "observed_count": observed_count,
        "evidence_refs": refs,
        "evidence_refs_truncated": truncated,
        "evidence_quality": evidence_quality,
        "recommended_action": recommended_action,
        "details": details or {},
        "does_not_establish": does_not_establish or [],
    }


def _retention_transition_identity(record: dict[str, Any]) -> tuple[str, int] | None:
    plan_sha256 = record.get("plan_sha256")
    attempt = record.get("attempt")
    if (
        not _audit_sha256_valid(plan_sha256)
        or isinstance(attempt, bool)
        or not isinstance(attempt, int)
        or attempt < 1
    ):
        return None
    return plan_sha256, attempt


def _audit_transition_identity(
    intent: str, record: dict[str, Any]
) -> tuple[str, int] | None:
    if intent == "runtime-state-retention-intent":
        return _retention_transition_identity(record)
    return None


def _audit_transition_identity_fields_present(
    intent: str, record: dict[str, Any]
) -> bool:
    return intent == "runtime-state-retention-intent" and (
        "plan_sha256" in record or "attempt" in record
    )


def _audit_transition_match_index(
    intent: str,
    entries: list[tuple[dict[str, Any], int]],
    completion_record: dict[str, Any],
) -> int | None:
    completion_fields_present = _audit_transition_identity_fields_present(
        intent, completion_record
    )
    completion_identity = _audit_transition_identity(intent, completion_record)
    if completion_fields_present:
        if completion_identity is None:
            return None
        for index, (candidate, _timestamp_unix) in enumerate(entries):
            if _audit_transition_identity(intent, candidate) == completion_identity:
                return index
        return None
    for index, (candidate, _timestamp_unix) in enumerate(entries):
        if not _audit_transition_identity_fields_present(intent, candidate):
            return index
    return None


def _retention_intent_index_key(
    record: dict[str, Any],
) -> tuple[str, int, str] | None:
    identity = _retention_transition_identity(record)
    record_sha256 = _audit_record_evidence_sha256(record)
    if identity is None or record_sha256 is None:
        return None
    return identity[0], identity[1], record_sha256


def _retention_reconciliation_target_key(
    reconciliation_record: dict[str, Any],
) -> tuple[str, int, str] | None:
    identity = _retention_transition_identity(reconciliation_record)
    intent_record_sha256 = reconciliation_record.get("intent_record_sha256")
    if (
        reconciliation_record.get("operation")
        != RETENTION_COMPLETION_AUDIT_RECONCILIATION_OPERATION
        or identity is None
        or not _audit_sha256_valid(intent_record_sha256)
    ):
        return None
    return identity[0], identity[1], intent_record_sha256


def _retention_reconciliation_record_valid(
    reconciliation_record: dict[str, Any],
) -> bool:
    return bool(
        _retention_reconciliation_target_key(reconciliation_record) is not None
        and reconciliation_record.get("reconciliation_kind") == "completion_audit_gap"
        and reconciliation_record.get("completed") is True
        and reconciliation_record.get("retention_effect_retried") is False
        and _audit_sha256_valid(reconciliation_record.get("receipt_sha256"))
    )


def _retention_reconciliation_target_index(
    entries: list[tuple[dict[str, Any], int]],
    reconciliation_record: dict[str, Any],
) -> int | None:
    target_key = _retention_reconciliation_target_key(reconciliation_record)
    if target_key is None:
        return None
    for index, (candidate, _timestamp_unix) in enumerate(entries):
        if _retention_intent_index_key(candidate) == target_key:
            return index
    return None


def _retention_reconciliation_match_index(
    entries: list[tuple[dict[str, Any], int]],
    reconciliation_record: dict[str, Any],
) -> int | None:
    if not _retention_reconciliation_record_valid(reconciliation_record):
        return None
    return _retention_reconciliation_target_index(entries, reconciliation_record)


def _audit_transition_gap_signal(
    prepared_records: list[tuple[dict[str, Any], int | None]],
    *,
    start_unix: int,
    end_unix: int,
) -> dict[str, Any]:
    retention_pair = (
        "runtime-state-retention-intent",
        "runtime-state-retention-complete",
    )
    pending: dict[tuple[str, str], list[tuple[dict[str, Any], int]]] = {
        pair: [] for pair in AUDIT_TRANSITION_PAIRS
    }
    pending_retention: dict[
        tuple[str, int, str], tuple[dict[str, Any], int]
    ] = {}
    pending_retention_keys_by_identity: dict[
        tuple[str, int], dict[tuple[str, int, str], None]
    ] = {}
    historical_retention_intents: dict[
        tuple[str, int, str], tuple[dict[str, Any], int]
    ] = {}
    historical_retention_intents_by_digest: dict[
        str, tuple[tuple[str, int, str], dict[str, Any], int]
    ] = {}
    historical_reconciled_keys: set[tuple[str, int, str]] = set()
    historical_completed_keys: set[tuple[str, int, str]] = set()
    historical_open_keys_by_identity: dict[
        tuple[str, int], dict[tuple[str, int, str], None]
    ] = {}
    historical_unmatched: dict[
        tuple[str, int, str], tuple[str, dict[str, Any], int]
    ] = {}
    consumed_retention_receipts: dict[str, tuple[str, int, str]] = {}
    completed_counts: Counter[str] = Counter()
    reconciled_counts: Counter[str] = Counter()
    reconciled_records: list[dict[str, Any]] = []

    def _remember_pending_retention(
        key: tuple[str, int, str], record: dict[str, Any], timestamp_unix: int
    ) -> None:
        pending_retention[key] = (record, timestamp_unix)
        keys = pending_retention_keys_by_identity.setdefault(key[:2], {})
        keys.setdefault(key, None)

    def _pop_pending_retention(
        key: tuple[str, int, str]
    ) -> tuple[dict[str, Any], int] | None:
        item = pending_retention.pop(key, None)
        keys = pending_retention_keys_by_identity.get(key[:2])
        if keys is not None:
            keys.pop(key, None)
            if not keys:
                pending_retention_keys_by_identity.pop(key[:2], None)
        return item

    def _remember_historical_open(key: tuple[str, int, str]) -> None:
        keys = historical_open_keys_by_identity.setdefault(key[:2], {})
        keys.setdefault(key, None)

    def _pop_historical_open(key: tuple[str, int, str]) -> bool:
        keys = historical_open_keys_by_identity.get(key[:2])
        if keys is None or key not in keys:
            return False
        keys.pop(key, None)
        if not keys:
            historical_open_keys_by_identity.pop(key[:2], None)
        return True

    def _peek_latest_historical_open(
        identity: tuple[str, int],
    ) -> tuple[str, int, str] | None:
        keys = historical_open_keys_by_identity.get(identity)
        return next(reversed(keys)) if keys else None

    def _latest_open_retention_key(
        identity: tuple[str, int],
    ) -> tuple[str, int, str] | None:
        # In-window intents necessarily follow historical intents in verified
        # audit order, so prefer their ordered index when one exists.
        pending_keys = pending_retention_keys_by_identity.get(identity)
        if pending_keys:
            return next(reversed(pending_keys))
        return _peek_latest_historical_open(identity)

    def _remember_historical_unmatched(
        key: tuple[str, int, str], record: dict[str, Any], timestamp_unix: int
    ) -> None:
        historical_unmatched[key] = (
            retention_pair[0],
            record,
            timestamp_unix,
        )

    def _pop_historical_unmatched(
        key: tuple[str, int, str]
    ) -> tuple[str, dict[str, Any], int] | None:
        return historical_unmatched.pop(key, None)

    def _receipt_consumed(record: dict[str, Any]) -> bool:
        receipt_sha256 = record.get("receipt_sha256")
        return bool(
            _audit_sha256_valid(receipt_sha256)
            and receipt_sha256 in consumed_retention_receipts
        )

    def _claim_receipt(
        record: dict[str, Any], key: tuple[str, int, str]
    ) -> bool:
        receipt_sha256 = record.get("receipt_sha256")
        if not _audit_sha256_valid(receipt_sha256):
            return True
        existing = consumed_retention_receipts.get(receipt_sha256)
        if existing is not None:
            return existing == key
        consumed_retention_receipts[receipt_sha256] = key
        return True

    def _reserve_unbound_completion_receipt(record: dict[str, Any]) -> None:
        receipt_sha256 = record.get("receipt_sha256")
        if (
            not _audit_sha256_valid(receipt_sha256)
            or receipt_sha256 in consumed_retention_receipts
        ):
            return
        record_digest = _audit_record_evidence_sha256(record)
        _claim_receipt(
            record,
            (
                "__unbound_retention_completion__",
                0,
                record_digest if record_digest is not None else receipt_sha256,
            ),
        )

    for record, timestamp_unix in prepared_records:
        if timestamp_unix is None or timestamp_unix > end_unix:
            continue
        operation = record.get("operation")

        if timestamp_unix < start_unix:
            if operation == retention_pair[0]:
                key = _retention_intent_index_key(record)
                if key is not None:
                    historical_retention_intents[key] = (record, timestamp_unix)
                    historical_retention_intents_by_digest[key[2]] = (
                        key, record, timestamp_unix
                    )
                    _remember_historical_open(key)
            elif operation == retention_pair[1]:
                identity = _retention_transition_identity(record)
                historical_matched = False
                if identity is not None and not _receipt_consumed(record):
                    completed_key = _peek_latest_historical_open(identity)
                    if completed_key is not None and _claim_receipt(
                        record, completed_key
                    ):
                        _pop_historical_open(completed_key)
                        _pop_historical_unmatched(completed_key)
                        historical_completed_keys.add(completed_key)
                        historical_matched = True
                if not historical_matched:
                    # Even when no report-window intent can be paired, a verified
                    # completion carrying a valid terminal receipt proves that the
                    # receipt is already occupied by an earlier/unknown execution.
                    _reserve_unbound_completion_receipt(record)
            elif operation == RETENTION_COMPLETION_AUDIT_RECONCILIATION_OPERATION:
                target_key = _retention_reconciliation_target_key(record)
                if (
                    target_key in historical_retention_intents
                    and _retention_reconciliation_record_valid(record)
                    and target_key not in historical_completed_keys
                    and target_key
                    == _latest_open_retention_key(target_key[:2])
                    and not _receipt_consumed(record)
                    and _claim_receipt(record, target_key)
                    and _pop_historical_open(target_key)
                ):
                    historical_reconciled_keys.add(target_key)
            continue

        if operation == retention_pair[0]:
            key = _retention_intent_index_key(record)
            if key is None:
                # Preserve legacy/malformed fail-closed FIFO behavior separately.
                pending[retention_pair].append((record, timestamp_unix))
            else:
                _remember_pending_retention(key, record, timestamp_unix)
            continue

        if operation == RETENTION_COMPLETION_AUDIT_RECONCILIATION_OPERATION:
            target_key = _retention_reconciliation_target_key(record)
            if target_key is not None and target_key in pending_retention:
                if (
                    _retention_reconciliation_record_valid(record)
                    and target_key
                    == _latest_open_retention_key(target_key[:2])
                    and not _receipt_consumed(record)
                    and _claim_receipt(record, target_key)
                ):
                    _pop_pending_retention(target_key)
                    reconciled_counts[retention_pair[0]] += 1
                    reconciled_records.append(record)
                # Invalid or ambiguously ordered evidence leaves the exact
                # in-window intent pending/HIGH.
                continue

            intent_record_sha256 = record.get("intent_record_sha256")
            historical_target = (
                historical_retention_intents_by_digest.get(intent_record_sha256)
                if _audit_sha256_valid(intent_record_sha256)
                else None
            )
            if historical_target is None:
                continue
            historical_key, historical_record, historical_timestamp = historical_target
            if (
                historical_key in historical_reconciled_keys
                or historical_key in historical_completed_keys
            ):
                continue
            if (
                target_key == historical_key
                and _retention_reconciliation_record_valid(record)
                and historical_key
                == _latest_open_retention_key(historical_key[:2])
                and not _receipt_consumed(record)
                and _claim_receipt(record, historical_key)
            ):
                _pop_historical_unmatched(historical_key)
                _pop_historical_open(historical_key)
                historical_reconciled_keys.add(historical_key)
                reconciled_counts[retention_pair[0]] += 1
                reconciled_records.append(record)
            else:
                # Resolve the referenced historical intent by its immutable digest
                # before trusting the reconciliation's claimed plan/attempt or
                # receipt. Ambiguous identity order and receipt reuse therefore
                # remain visible as HIGH execution gaps.
                _remember_historical_unmatched(
                    historical_key,
                    historical_record,
                    historical_timestamp,
                )
            continue

        if operation == retention_pair[1]:
            completion_fields_present = _audit_transition_identity_fields_present(
                retention_pair[0], record
            )
            identity = _retention_transition_identity(record)
            matched = False
            if completion_fields_present:
                if identity is not None and not _receipt_consumed(record):
                    latest_key = _latest_open_retention_key(identity)
                    if latest_key is not None and _claim_receipt(record, latest_key):
                        if latest_key in pending_retention:
                            _pop_pending_retention(latest_key)
                        else:
                            _pop_historical_open(latest_key)
                            _pop_historical_unmatched(latest_key)
                            historical_completed_keys.add(latest_key)
                        matched = True
            else:
                match_index = _audit_transition_match_index(
                    retention_pair[0], pending[retention_pair], record
                )
                if match_index is not None:
                    legacy_record, _legacy_timestamp = pending[retention_pair][
                        match_index
                    ]
                    legacy_digest = _audit_record_evidence_sha256(legacy_record)
                    receipt_sha256 = record.get("receipt_sha256")
                    legacy_consumer_key = (
                        "__legacy_retention_intent__",
                        0,
                        legacy_digest
                        if legacy_digest is not None
                        else (
                            receipt_sha256
                            if _audit_sha256_valid(receipt_sha256)
                            else "unbound"
                        ),
                    )
                    if (
                        not _receipt_consumed(record)
                        and _claim_receipt(record, legacy_consumer_key)
                    ):
                        pending[retention_pair].pop(match_index)
                        matched = True
            if not matched:
                # Preserve receipt uniqueness even when audit ordering or legacy
                # evidence prevents this completion from matching a visible intent.
                _reserve_unbound_completion_receipt(record)
            if matched:
                completed_counts[retention_pair[0]] += 1
            continue

        for intent, completion in AUDIT_TRANSITION_PAIRS:
            key = (intent, completion)
            if key == retention_pair:
                continue
            if operation == intent:
                pending[key].append((record, timestamp_unix))
                break
            if operation == completion:
                match_index = _audit_transition_match_index(
                    intent, pending[key], record
                )
                if match_index is not None:
                    pending[key].pop(match_index)
                    completed_counts[intent] += 1
                break

    gaps: list[tuple[str, dict[str, Any], int]] = list(
        historical_unmatched.values()
    )
    for record, timestamp_unix in pending_retention.values():
        if timestamp_unix <= end_unix - AUDIT_SIGNAL_GRACE_SECONDS:
            gaps.append((retention_pair[0], record, timestamp_unix))
    for (intent, _completion), entries in pending.items():
        for record, timestamp_unix in entries:
            if timestamp_unix <= end_unix - AUDIT_SIGNAL_GRACE_SECONDS:
                gaps.append((intent, record, timestamp_unix))

    by_transition = Counter(intent for intent, _record, _timestamp in gaps)
    execution_refs = [
        ref
        for _intent, record, _timestamp in gaps
        if (ref := _audit_record_ref(record))
    ]
    execution_gap_refs, execution_gap_refs_truncated = _audit_signal_refs(
        execution_refs
    )
    unique_execution_ref_count = len(set(ref for ref in execution_refs if ref))
    prefix_monotonic_gaps = [
        (intent, record, timestamp_unix)
        for intent, record, timestamp_unix in gaps
        if intent in AUDIT_PREFIX_MONOTONIC_TRANSITION_INTENTS
    ]
    prefix_monotonic_by_transition = Counter(
        intent for intent, _record, _timestamp in prefix_monotonic_gaps
    )
    prefix_monotonic_refs_all = [
        ref
        for _intent, record, _timestamp in prefix_monotonic_gaps
        if (ref := _audit_record_ref(record))
    ]
    (
        prefix_monotonic_refs,
        prefix_monotonic_refs_truncated,
    ) = _audit_signal_refs(prefix_monotonic_refs_all)
    unique_prefix_monotonic_ref_count = len(
        set(ref for ref in prefix_monotonic_refs_all if ref)
    )
    reconciliation_refs_all = [
        ref for record in reconciled_records if (ref := _audit_record_ref(record))
    ]
    reconciliation_refs, reconciliation_refs_truncated = _audit_signal_refs(
        reconciliation_refs_all
    )
    unique_reconciliation_ref_count = len(
        set(ref for ref in reconciliation_refs_all if ref)
    )
    observed_count = len(gaps) + len(reconciled_records)
    if gaps:
        severity = "high"
        count = len(gaps)
        primary_evidence_refs = execution_refs
        recommended_action = "trace each unmatched intent and read the exact target state before retry"
    elif reconciled_records:
        severity = "medium"
        count = len(reconciled_records)
        primary_evidence_refs = reconciliation_refs_all
        recommended_action = (
            "review append-only completion-audit reconciliation evidence; "
            "do not retry the retention effect"
        )
    else:
        severity = "none"
        count = 0
        primary_evidence_refs = []
        recommended_action = "none"
    return _audit_signal_entry(
        "transition_gap",
        status="observed" if observed_count else "clear",
        severity=severity,
        count=count,
        observed_count=observed_count,
        evidence_refs=primary_evidence_refs,
        evidence_quality=(
            "explicit_identity_with_terminal_receipt_reconciliation_and_legacy_fifo_fallback"
        ),
        recommended_action=recommended_action,
        details={
            "grace_seconds": AUDIT_SIGNAL_GRACE_SECONDS,
            "execution_gap_count": len(gaps),
            "completion_audit_gap_count": len(reconciled_records),
            "count_semantics": "execution_gaps_when_present_else_completion_audit_gaps",
            "observed_count_semantics": "execution_gaps_plus_completion_audit_gaps",
            "execution_gap_evidence_refs": execution_gap_refs,
            "execution_gap_evidence_refs_truncated": execution_gap_refs_truncated,
            "execution_gap_evidence_refs_omitted_count": max(
                0, unique_execution_ref_count - len(execution_gap_refs)
            ),
            "prefix_monotonic_execution_gap_count": len(prefix_monotonic_gaps),
            "prefix_monotonic_execution_gap_evidence_refs": prefix_monotonic_refs,
            "prefix_monotonic_execution_gap_evidence_refs_truncated": (
                prefix_monotonic_refs_truncated
            ),
            "prefix_monotonic_execution_gap_evidence_refs_omitted_count": max(
                0,
                unique_prefix_monotonic_ref_count - len(prefix_monotonic_refs),
            ),
            "prefix_monotonic_unmatched_intents_by_transition": dict(
                sorted(prefix_monotonic_by_transition.items())
            ),
            "unmatched_intents_by_transition": dict(sorted(by_transition.items())),
            "completed_pairs_by_transition": dict(sorted(completed_counts.items())),
            "completion_audit_gaps_by_transition": dict(sorted(reconciled_counts.items())),
            "completion_audit_gap_evidence_refs": reconciliation_refs,
            "completion_audit_gap_evidence_refs_truncated": reconciliation_refs_truncated,
            "completion_audit_gap_evidence_refs_omitted_count": max(
                0, unique_reconciliation_ref_count - len(reconciliation_refs)
            ),
            "pairing_semantics": (
                "retention identities are indexed by (plan_sha256, attempt, "
                "intent_record_sha256); completions and reconciliations consume "
                "exactly the latest still-open intent in verified audit order; "
                "a valid terminal receipt may be consumed at most once; "
                "append-only reconciliations still bind the exact indexed intent; "
                "invalid, ambiguously ordered, or receipt-reusing reconciliation "
                "evidence keeps the affected intent visible as an execution_gap; "
                "records with both identity fields absent retain legacy FIFO behavior; "
                "other transition families use FIFO"
            ),
        },
        does_not_establish=[
            "effect_absence_outside_the_audit_chain",
            "causality",
            "safe_retry",
            "exact_cross-operation_identity_when_no_transaction_id_is_logged",
            "that_the_original_completion_audit_record_existed",
            "cause_of_the_completion_audit_gap",
        ],
    )


def _audit_friction_signal_source() -> dict[str, Any]:
    module = sys.modules.get("grabowski_friction")
    if module is None:
        return {
            "available": False,
            "integrity_valid": False,
            "reason": "friction_module_not_loaded",
            "events": [],
            "snapshot_sha256": None,
        }
    summary_func = getattr(module, "friction_summary", None)
    classifier = getattr(module, "classify_friction_event", None)
    if not callable(summary_func) or not callable(classifier):
        return {
            "available": False,
            "integrity_valid": False,
            "reason": "friction_provider_incomplete",
            "events": [],
            "snapshot_sha256": None,
        }
    try:
        summary = summary_func(limit=500, view="evidence")
    except Exception as exc:  # pragma: no cover - defensive provider boundary
        return {
            "available": False,
            "integrity_valid": False,
            "reason": "friction_provider_failed",
            "error_type": type(exc).__name__,
            "events": [],
            "snapshot_sha256": None,
        }
    event_integrity = summary.get("event_log_integrity", {})
    decision_integrity = summary.get("decision_log", {})
    events = summary.get("events", [])
    if not isinstance(events, list):
        events = []
    enriched: list[dict[str, Any]] = []
    for event in events:
        if not isinstance(event, dict):
            continue
        bounded = dict(event)
        bounded["failure_class"] = classifier(event)
        enriched.append(bounded)
    pagination = summary.get("pagination", {})
    return {
        "available": True,
        "integrity_valid": (
            event_integrity.get("integrity_valid") is True
            and decision_integrity.get("integrity_valid") is True
        ),
        "reason": None,
        "events": enriched,
        "snapshot_sha256": pagination.get("snapshot_sha256"),
        "returned": len(enriched),
        "has_more": pagination.get("has_more") is True,
    }


def _runtime_signal_source(runtime_status_provider: Any) -> dict[str, Any]:
    status_func = runtime_status_provider
    if not callable(status_func):
        return {"available": False, "reason": "runtime_status_unavailable"}
    try:
        try:
            status = status_func(view="evidence")
        except TypeError:
            status = status_func()
    except Exception as exc:  # pragma: no cover - defensive provider boundary
        return {
            "available": False,
            "reason": "runtime_status_failed",
            "error_type": type(exc).__name__,
        }
    if not isinstance(status, dict):
        return {"available": False, "reason": "runtime_status_invalid"}
    tool_contract = status.get("tool_contract", {})
    if not isinstance(tool_contract, dict):
        tool_contract = {}
    client_snapshot = tool_contract.get("client_snapshot", {})
    if not isinstance(client_snapshot, dict):
        client_snapshot = {}
    return {
        "available": True,
        "healthy": status.get("healthy") is True,
        "runtime_matches_contract": (
            tool_contract.get("runtime_matches_deployment_contract") is True
        ),
        "client_snapshot_observable": (
            tool_contract.get("client_snapshot_observable") is True
        ),
        "client_snapshot_fresh": client_snapshot.get("fresh") is True,
        "client_snapshot_matched": client_snapshot.get("matched") is True,
        "client_snapshot_created_at_unix": client_snapshot.get("created_at_unix"),
        "client_snapshot_receipt_sha256": client_snapshot.get("receipt_sha256"),
    }


def _audit_event_unresolved(event: dict[str, Any]) -> bool:
    resolution_status = event.get("resolution_status")
    return event.get("resolved") is not True or resolution_status in {
        "unresolved",
        "reopened",
    }


def _audit_contract_contradiction_kind(event: dict[str, Any]) -> str | None:
    operation = str(event.get("operation") or "").lower()
    symptom = str(event.get("symptom") or "").lower()
    contradiction_language = any(
        term in symptom for term in AUDIT_CONTRADICTION_STRONG_TERMS
    ) or (
        "reported" in symptom
        and any(marker in symptom for marker in AUDIT_CONTRADICTION_DUAL_REPORT_MARKERS)
    )
    if (
        event.get("failure_class") == "contract_error"
        or event.get("kind") == "ci_contract"
    ):
        return "structured_contract_mismatch" if contradiction_language else None
    if event.get("kind") != "operator_bug":
        return None
    if (
        any(term in operation for term in AUDIT_CONTRADICTION_OPERATION_TERMS)
        and contradiction_language
    ):
        return "heuristic_projection_or_receipt_mismatch"
    return None


def _audit_friction_window_complete(source: dict[str, Any], *, start_unix: int) -> bool:
    if source.get("has_more") is not True:
        return True
    timestamps = [
        event.get("recorded_at_unix")
        for event in source.get("events", [])
        if isinstance(event, dict) and isinstance(event.get("recorded_at_unix"), int)
    ]
    return bool(timestamps and min(timestamps) <= start_unix)


def _audit_stale_attention_signal(
    events: list[dict[str, Any]],
    runtime_source: dict[str, Any],
    *,
    window_complete: bool,
    end_unix: int,
) -> dict[str, Any]:
    if runtime_source.get("available") is not True:
        return {
            "status": "indeterminate",
            "severity": "unknown",
            "count": None,
            "observed_count": None,
            "evidence_refs": [],
            "evidence_quality": "runtime_status_unavailable",
            "recommended_action": "restore live runtime observation before classifying attention as stale",
            "details": {"reason": runtime_source.get("reason")},
        }

    runtime_contract_clean = bool(
        runtime_source.get("healthy") is True
        and runtime_source.get("runtime_matches_contract") is True
        and runtime_source.get("client_snapshot_observable") is True
        and runtime_source.get("client_snapshot_fresh") is True
        and runtime_source.get("client_snapshot_matched") is True
    )
    if not runtime_contract_clean:
        return {
            "status": "indeterminate",
            "severity": "unknown",
            "count": None,
            "observed_count": None,
            "evidence_refs": [],
            "evidence_quality": "live_runtime_not_clean",
            "recommended_action": "restore a healthy contract-matched runtime snapshot before classifying attention as stale",
            "details": {
                "live_runtime_clean": False,
                "window_complete": window_complete,
                "reason": "runtime_or_client_snapshot_not_healthy_fresh_and_matched",
            },
        }

    snapshot_created = runtime_source.get("client_snapshot_created_at_unix")
    if not _runtime_snapshot_timestamp_valid(snapshot_created, end_unix=end_unix):
        return {
            "status": "indeterminate",
            "severity": "unknown",
            "count": None,
            "observed_count": None,
            "evidence_refs": [],
            "evidence_quality": "runtime_snapshot_timestamp_unavailable",
            "recommended_action": "restore a valid client snapshot timestamp before classifying attention as stale",
            "details": {
                "live_runtime_clean": False,
                "window_complete": window_complete,
                "reason": "client_snapshot_created_at_unix_missing_or_invalid",
            },
        }

    snapshot_receipt = runtime_source.get("client_snapshot_receipt_sha256")
    if not _audit_sha256_valid(snapshot_receipt):
        return {
            "status": "indeterminate",
            "severity": "unknown",
            "count": None,
            "observed_count": None,
            "evidence_refs": [],
            "evidence_quality": "runtime_snapshot_receipt_unavailable",
            "recommended_action": "restore a valid client snapshot receipt before classifying attention as stale",
            "details": {
                "live_runtime_clean": False,
                "window_complete": window_complete,
                "reason": "client_snapshot_receipt_sha256_missing_or_invalid",
            },
        }

    stale_candidates = [
        event
        for event in events
        if event.get("kind") == "connector_snapshot"
        and _audit_event_unresolved(event)
        and isinstance(event.get("recorded_at_unix"), int)
        and event["recorded_at_unix"] < snapshot_created
    ]
    stale_refs = [
        f"friction-event:{event['event_id']}"
        for event in stale_candidates
        if isinstance(event.get("event_id"), str) and event.get("event_id")
    ]
    return {
        "status": (
            "observed"
            if stale_candidates
            else ("clear" if window_complete else "indeterminate")
        ),
        "severity": (
            "medium" if stale_candidates else ("none" if window_complete else "unknown")
        ),
        "count": len(stale_candidates),
        "observed_count": len(stale_candidates),
        "evidence_refs": stale_refs,
        "evidence_quality": "friction_event_bound_to_later_fresh_matched_client_snapshot",
        "recommended_action": (
            "review and close or reopen each candidate with the current runtime receipt"
            if stale_candidates
            else "none"
        ),
        "details": {
            "live_runtime_clean": True,
            "client_snapshot_created_at_unix": snapshot_created,
            "client_snapshot_receipt_sha256": snapshot_receipt,
            "candidate_semantics": "closeout review only; no automatic resolution",
            "window_complete": window_complete,
            "count_semantics": "exact" if window_complete else "lower_bound",
        },
    }


def _audit_friction_signals(
    source: dict[str, Any],
    runtime_source: dict[str, Any],
    *,
    start_unix: int,
    end_unix: int,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    if source.get("available") is not True or source.get("integrity_valid") is not True:
        reason = str(source.get("reason") or "friction_integrity_invalid")
        indeterminate = {
            "status": "indeterminate",
            "severity": "unknown",
            "count": None,
            "observed_count": None,
            "evidence_refs": [],
            "evidence_quality": "unavailable",
            "recommended_action": "restore and verify the friction evidence provider",
            "details": {"reason": reason},
        }
        return indeterminate, indeterminate, indeterminate

    window_complete = _audit_friction_window_complete(source, start_unix=start_unix)
    events = [
        event
        for event in source.get("events", [])
        if isinstance(event.get("recorded_at_unix"), int)
        and start_unix
        <= event["recorded_at_unix"]
        <= end_unix + AUDIT_FUTURE_TOLERANCE_SECONDS
    ]
    contradictions: list[tuple[dict[str, Any], str]] = []
    for event in events:
        contradiction_kind = _audit_contract_contradiction_kind(event)
        if contradiction_kind is not None:
            contradictions.append((event, contradiction_kind))
    active_contradictions = [
        (event, kind)
        for event, kind in contradictions
        if _audit_event_unresolved(event)
    ]
    contradiction_refs = [
        f"friction-event:{event['event_id']}"
        for event, _kind in active_contradictions
        if isinstance(event.get("event_id"), str) and event.get("event_id")
    ]
    contradiction_kinds = Counter(kind for _event, kind in contradictions)
    contradiction_operations = Counter(
        _label(event.get("operation"), fallback="unknown")
        for event, _kind in active_contradictions
    )
    contradiction = {
        "status": (
            "observed"
            if active_contradictions
            else ("clear" if window_complete else "indeterminate")
        ),
        "severity": (
            "high"
            if active_contradictions
            else ("none" if window_complete else "unknown")
        ),
        "count": len(active_contradictions),
        "observed_count": len(contradictions),
        "evidence_refs": contradiction_refs,
        "evidence_quality": (
            "structured_and_bounded_heuristic_friction_classification"
            if contradictions
            else "structured_friction_classification"
        ),
        "recommended_action": (
            "trace each event to producer, consumer and live readback before changing the contract"
            if active_contradictions
            else "none"
        ),
        "details": {
            "observed_by_classification": dict(sorted(contradiction_kinds.items())),
            "active_by_operation": dict(sorted(contradiction_operations.items())),
            "window_complete": window_complete,
            "count_semantics": "exact" if window_complete else "lower_bound",
        },
    }

    # A display label is not an identity. Apply the threshold before
    # redaction and preserve source order without sorting by private text.
    blockades = [
        event
        for event in events
        if event.get("failure_class") == "policy_gate" and _audit_event_unresolved(event)
    ]
    operations = Counter(
        op
        for event in blockades
        if isinstance(op := event.get("operation"), str)
        and op.strip()
        and not op.endswith("…")
        and "<redacted" not in op.lower()
    )
    # The friction provider can already have truncated or masked an operation.
    identities_complete = operations.total() == len(blockades)
    blockade_complete = window_complete and identities_complete
    repeated_events = [
        event
        for event in blockades
        if isinstance(op := event.get("operation"), str) and operations[op] >= 3
    ]
    public_counts = Counter(_label(event["operation"]) for event in repeated_events)
    blockade_refs = [
        f"friction-event:{event['event_id']}"
        for event in repeated_events
        if isinstance(event.get("event_id"), str) and event.get("event_id")
    ]
    repeated_blockade = {
        "status": (
            "observed"
            if repeated_events
            else ("clear" if blockade_complete else "indeterminate")
        ),
        "severity": (
            "medium" if repeated_events else ("none" if blockade_complete else "unknown")
        ),
        "count": len(repeated_events),
        "observed_count": len(blockades),
        "evidence_refs": blockade_refs,
        "evidence_quality": "structured_unresolved_policy_gate_grouping",
        "recommended_action": (
            "prepare the missing gate evidence or deliberately revise the owning policy; do not retry unchanged"
            if repeated_events
            else "none"
        ),
        "details": {
            "repeat_threshold": 3,
            "repeated_by_operation": dict(sorted(public_counts.items())),
            "window_complete": window_complete,
            "operation_identities_complete": identities_complete,
            "count_semantics": "exact" if blockade_complete else "lower_bound",
        },
    }

    stale_attention = _audit_stale_attention_signal(
        events,
        runtime_source,
        window_complete=window_complete,
        end_unix=end_unix,
    )
    return contradiction, repeated_blockade, stale_attention


def _audit_signal_semantic_details(signal: dict[str, Any]) -> dict[str, Any]:
    details = signal.get("details", {})
    if not isinstance(details, dict):
        return {}
    semantic = dict(details)
    semantic.pop("client_snapshot_created_at_unix", None)
    semantic.pop("client_snapshot_receipt_sha256", None)
    return semantic


def findings_payload(signal_projection: dict[str, Any]) -> dict[str, Any]:
    source_health = signal_projection.get("source_health", {})
    if not isinstance(source_health, dict):
        source_health = {}
    semantic_source_health = {
        key: value
        for key, value in source_health.items()
        if not key.endswith("_sha256")
    }
    return {
        "signals": [
            {
                key: signal.get(key)
                for key in (
                    "id",
                    "status",
                    "severity",
                    "count",
                    "observed_count",
                    "evidence_refs",
                    "evidence_refs_truncated",
                    "evidence_quality",
                    "recommended_action",
                    "does_not_establish",
                )
            }
            | {"details": _audit_signal_semantic_details(signal)}
            for signal in signal_projection.get("signals", [])
            if isinstance(signal, dict)
        ],
        "source_health": semantic_source_health,
    }


def _uncertain_terminal_resolution(
    record: dict[str, Any],
    *,
    audit_timestamp_unix: int | None,
    task_terminal_provider: Any,
) -> dict[str, Any] | None:
    """Resolve uncertainty from exact completed tasks or proven no-dispatch refusals."""
    if task_terminal_provider is None or not callable(task_terminal_provider):
        return None
    if (
        isinstance(audit_timestamp_unix, bool)
        or not isinstance(audit_timestamp_unix, int)
        or audit_timestamp_unix < 0
    ):
        return None
    task_id = record.get("task_id")
    if not isinstance(task_id, str) or re.fullmatch(r"[0-9a-f]{24}", task_id) is None:
        return None
    audit_unit = record.get("authoritative_unit") or record.get("unit")
    if not isinstance(audit_unit, str):
        return None
    attempt_match = AUDIT_TASK_ATTEMPT_UNIT_RE.fullmatch(audit_unit)
    if attempt_match is None:
        return None
    audit_attempt = int(attempt_match.group("attempt"))
    try:
        current = task_terminal_provider(task_id)
    except Exception:
        return None
    if not isinstance(current, dict) or current.get("task_id") != task_id:
        return None
    current_unit = current.get("authoritative_unit") or current.get("unit")
    attempt = current.get("attempt")
    if (
        current_unit != audit_unit
        or isinstance(attempt, bool)
        or not isinstance(attempt, int)
        or attempt != audit_attempt
        or current.get("state") not in {"completed", "failed"}
        or current.get("terminal_evidence_valid") is not True
    ):
        return None
    lifecycle_receipt = current.get("lifecycle_receipt_sha256")
    terminalization = current.get("terminalization_sha256")
    terminalized_at = current.get("terminalized_at_unix")
    if not _audit_sha256_valid(lifecycle_receipt) or not _audit_sha256_valid(terminalization):
        return None
    if (
        isinstance(terminalized_at, bool)
        or not isinstance(terminalized_at, int)
        or terminalized_at < 0
    ):
        return None
    state = current["state"]
    if state == "failed":
        # The task-start audit may be appended a second after its terminal
        # pre-claim refusal. Event timestamps are not a lifecycle ordering
        # guarantee; the immutable task/attempt/unit and terminal receipt are.
        created = current.get("created_at_unix")
        if (
            record.get("operation") != "task-start"
            or record.get("recovery_required") is not True
            or record.get("outcome_unknown") is True
            or record.get("launcher_outcome_unknown") is not False
            or type(record.get("launcher_returncode")) is not int
            or record["launcher_returncode"] != 1
            or audit_unit != f"grabowski-task-{task_id}-a{attempt}.service"
            or current.get("pre_effect_refusal_proven") is not True
            or type(created) is not int
            or not 0 <= created <= terminalized_at
            or audit_timestamp_unix < created
        ):
            return None
    elif terminalized_at < audit_timestamp_unix:
        return None
    result = {
        "task_id": task_id,
        "attempt": attempt,
        "state": state,
        "authoritative_unit": current_unit,
        "lifecycle_receipt_sha256": lifecycle_receipt,
        "terminalization_sha256": terminalization,
        "terminalized_at_unix": terminalized_at,
    }
    if state == "failed":
        result["resolution_kind"] = "verified_rootbroker_preclaim_no_dispatch"
    return result


def build_projection(
    prepared_records: list[tuple[dict[str, Any], int | None]],
    *,
    as_of_unix: int,
    audit_source_binding: dict[str, Any],
    audit_window_complete: bool = True,
    runtime_status_provider: Any = None,
    task_terminal_provider: Any = None,
    knowledge_publication_provider: Any = None,
) -> dict[str, Any]:
    start_unix = as_of_unix - AUDIT_SIGNAL_WINDOW_SECONDS
    uncertain_records: list[tuple[dict[str, Any], int]] = []
    for record, timestamp_unix in prepared_records:
        if (
            timestamp_unix is None
            or timestamp_unix < start_unix
            or timestamp_unix > as_of_unix
        ):
            continue
        if (
            record.get("outcome_unknown") is True
            or record.get("launcher_outcome_unknown") is True
            or record.get("recovery_required") is True
        ):
            uncertain_records.append((record, timestamp_unix))
    terminal_resolutions: list[dict[str, Any]] = []
    publication_resolutions: list[dict[str, Any]] = []
    publication_status: Counter[str] = Counter()
    publication_cache: dict[tuple[str, str], dict[str, Any]] = {}
    unresolved_records: list[dict[str, Any]] = []
    for record, timestamp_unix in uncertain_records:
        if record.get("operation") == "chronik-knowledge-publication":
            from grabowski_chronik import knowledge_uncertainty_identity

            identity = knowledge_uncertainty_identity(record)
            observation: dict[str, Any] = {"status": "unbound_original_receipt"}
            if identity is not None:
                if identity in publication_cache:
                    observation = publication_cache[identity]
                elif not callable(knowledge_publication_provider):
                    observation = {"status": "readback_unavailable"}
                elif len(publication_cache) >= AUDIT_KNOWLEDGE_READBACK_LIMIT:
                    observation = {"status": "readback_budget_exhausted"}
                else:
                    try:
                        candidate = knowledge_publication_provider(*identity)
                    except Exception:
                        candidate = None
                    observation = {"status": "readback_unavailable"}
                    if (
                        isinstance(candidate, dict)
                        and candidate.get("event_id") == identity[0]
                        and candidate.get("knowledge_record_sha256") == identity[1]
                        and candidate.get("status") in {"verified", "absent", "conflict"}
                        and _audit_sha256_valid(candidate.get("ledger_sha256"))
                    ):
                        observation = candidate
                    publication_cache[identity] = observation
            status = observation["status"]
            publication_status[status] += 1
            if identity is not None and status == "verified":
                publication_resolutions.append({
                    "resolution_kind": "verified_chronik_knowledge_publication",
                    "event_id": identity[0],
                    "knowledge_record_sha256": identity[1],
                    "original_receipt_sha256": record["receipt_sha256"],
                    "ledger_sha256": observation["ledger_sha256"],
                    "audit_ref": _audit_record_ref(record),
                })
            else:
                unresolved_records.append(record)
            continue
        resolution = _uncertain_terminal_resolution(
            record,
            audit_timestamp_unix=timestamp_unix,
            task_terminal_provider=task_terminal_provider,
        )
        if resolution is None:
            unresolved_records.append(record)
        else:
            terminal_resolutions.append(resolution)
    uncertain_refs = [
        ref for record, _timestamp_unix in uncertain_records if (ref := _audit_record_ref(record))
    ]
    # Keep historical signal references intact. Bound the actionable subset
    # independently so resolved records cannot crowd it out before truncation.
    unresolved_refs, unresolved_truncated = _audit_signal_refs([
        ref for record in unresolved_records if (ref := _audit_record_ref(record))
    ])
    # The cache contains at most AUDIT_KNOWLEDGE_READBACK_LIMIT bound pairs.
    # Multiple attempts may refer to the same pair. Never expose provider payloads.
    conflicts = [
        {"event_id": event_id, "knowledge_record_sha256": digest,
         "ledger_sha256": observation["ledger_sha256"]}
        for (event_id, digest), observation in publication_cache.items()
        if observation["status"] == "conflict"
    ]
    unresolved_count = len(unresolved_records)
    resolution_details = [
        {
            "task_id": item["task_id"],
            "attempt": item["attempt"],
            "state": item["state"],
            **(
                {"resolution_kind": item["resolution_kind"]}
                if "resolution_kind" in item else {}
            ),
            "lifecycle_receipt_sha256": item["lifecycle_receipt_sha256"],
            "terminalization_sha256": item["terminalization_sha256"],
            "terminalized_at_unix": item["terminalized_at_unix"],
        }
        for item in terminal_resolutions[:AUDIT_SIGNAL_MAX_EVIDENCE_REFS]
    ]
    uncertain_outcome = _audit_signal_entry(
        "uncertain_outcome",
        status=(
            "observed"
            if unresolved_count
            else ("clear" if audit_window_complete else "indeterminate")
        ),
        severity=(
            "critical"
            if unresolved_count
            else ("none" if audit_window_complete else "unknown")
        ),
        count=(
            unresolved_count
            if unresolved_count or audit_window_complete
            else None
        ),
        observed_count=len(uncertain_records),
        evidence_refs=uncertain_refs,
        evidence_quality=(
            "partial_verified_audit_window"
            if not audit_window_complete
            else (
                "direct_verified_audit_fields_plus_exact_chronik_readback"
                if publication_resolutions
                else ("direct_verified_audit_fields_plus_exact_task_terminality"
                      if terminal_resolutions else "direct_verified_audit_fields")
            )
        ),
        recommended_action=(
            "Chronik returned different content for the same event ID. Compare the "
            "original digest with the ledger entry. Do not republish on ID alone. "
            "Read the exact target state and recovery evidence before any retry."
            if conflicts else
            "read the exact target state and recovery evidence before any retry"
            if unresolved_count
            else (
                "inspect a complete verified audit window before classifying uncertain outcomes as clear"
                if not audit_window_complete
                else "none"
            )
        ),
        details={
            "window_seconds": AUDIT_SIGNAL_WINDOW_SECONDS,
            "audit_window_complete": audit_window_complete,
            "historical_observed_count": len(uncertain_records),
            "terminally_resolved_count": len(terminal_resolutions) + len(publication_resolutions),
            "unresolved_current_count": unresolved_count,
            "unresolved_evidence_refs": unresolved_refs,
            "unresolved_evidence_refs_truncated": unresolved_truncated,
            "knowledge_publication_conflicts": conflicts,
            "terminal_resolutions": resolution_details,
            "knowledge_publication_status": dict(publication_status),
            "knowledge_publication_readbacks": len(publication_cache),
            "knowledge_publication_readback_limit": AUDIT_KNOWLEDGE_READBACK_LIMIT,
            "knowledge_publication_resolutions": publication_resolutions[:AUDIT_SIGNAL_MAX_EVIDENCE_REFS],
        },
        does_not_establish=[
            "mutation_failure",
            "safe_retry",
            "root_cause",
            "historical_uncertainty_was_false",
            "completion_of_one_task_authorizes_any_new_effect",
            *(
                ["absence_of_uncertain_outcomes_outside_the_verified_scan"]
                if not audit_window_complete
                else []
            ),
        ],
    )
    transition_gap = _audit_transition_gap_signal(
        prepared_records,
        start_unix=start_unix,
        end_unix=as_of_unix,
    )
    if not audit_window_complete:
        partial_status = transition_gap["status"]
        partial_count = transition_gap["count"]
        partial_observed_count = transition_gap["observed_count"]
        partial_evidence_refs = list(transition_gap["evidence_refs"])
        partial_evidence_refs_truncated = bool(
            transition_gap["evidence_refs_truncated"]
        )
        transition_details = transition_gap["details"]
        prefix_monotonic_count = transition_details.get(
            "prefix_monotonic_execution_gap_count"
        )
        prefix_monotonic_refs = transition_details.get(
            "prefix_monotonic_execution_gap_evidence_refs"
        )
        prefix_monotonic_by_transition = transition_details.get(
            "prefix_monotonic_unmatched_intents_by_transition"
        )
        if (
            isinstance(prefix_monotonic_count, int)
            and not isinstance(prefix_monotonic_count, bool)
            and prefix_monotonic_count > 0
            and isinstance(prefix_monotonic_refs, list)
            and isinstance(prefix_monotonic_by_transition, dict)
        ):
            # An omitted audit prefix precedes every visible intent. Only transition
            # families explicitly proven prefix-monotonic may retain positive gaps:
            # truncation can hide an older intent/completion, but cannot invent a
            # completion after a visible intent. Receipt-sensitive families remain
            # indeterminate across the scan boundary.
            transition_gap = {
                **transition_gap,
                "status": "observed",
                "severity": "high",
                "count": prefix_monotonic_count,
                "observed_count": prefix_monotonic_count,
                "evidence_refs": list(prefix_monotonic_refs),
                "evidence_refs_truncated": bool(
                    transition_details.get(
                        "prefix_monotonic_execution_gap_evidence_refs_truncated"
                    )
                ),
                "evidence_quality": (
                    "partial_verified_audit_window_prefix_monotonic_positive_evidence"
                ),
                "recommended_action": (
                    "trace each unmatched intent and read the exact target state before retry"
                ),
                "details": {
                    **transition_details,
                    "execution_gap_count": prefix_monotonic_count,
                    "completion_audit_gap_count": 0,
                    "count_semantics": (
                        "prefix_monotonic_execution_gaps_only_in_partial_verified_audit_window"
                    ),
                    "observed_count_semantics": (
                        "prefix_monotonic_execution_gaps_only_in_partial_verified_audit_window"
                    ),
                    "execution_gap_evidence_refs": list(prefix_monotonic_refs),
                    "execution_gap_evidence_refs_truncated": bool(
                        transition_details.get(
                            "prefix_monotonic_execution_gap_evidence_refs_truncated"
                        )
                    ),
                    "execution_gap_evidence_refs_omitted_count": transition_details.get(
                        "prefix_monotonic_execution_gap_evidence_refs_omitted_count",
                        0,
                    ),
                    "unmatched_intents_by_transition": dict(
                        prefix_monotonic_by_transition
                    ),
                    # Completed-pair attribution is not prefix-monotonic: an omitted
                    # older intent can consume a visible completion. Do not publish
                    # suffix-only pairings as canonical evidence.
                    "completed_pairs_by_transition": {},
                    "completion_audit_gaps_by_transition": {},
                    "completion_audit_gap_evidence_refs": [],
                    "completion_audit_gap_evidence_refs_truncated": False,
                    "completion_audit_gap_evidence_refs_omitted_count": 0,
                    "audit_window_complete": False,
                    "partial_status": partial_status,
                    "partial_count": partial_count,
                    "partial_observed_count": partial_observed_count,
                    "partial_evidence_refs": partial_evidence_refs,
                    "partial_evidence_refs_truncated": partial_evidence_refs_truncated,
                    "partial_execution_gap_count": transition_details.get(
                        "execution_gap_count"
                    ),
                    "partial_completion_audit_gap_count": transition_details.get(
                        "completion_audit_gap_count"
                    ),
                    "partial_unmatched_intents_by_transition": transition_details.get(
                        "unmatched_intents_by_transition"
                    ),
                    "partial_completed_pairs_by_transition": transition_details.get(
                        "completed_pairs_by_transition"
                    ),
                    "partial_completion_audit_gaps_by_transition": transition_details.get(
                        "completion_audit_gaps_by_transition"
                    ),
                    "partial_execution_gap_evidence_refs": transition_details.get(
                        "execution_gap_evidence_refs"
                    ),
                    "partial_execution_gap_evidence_refs_truncated": transition_details.get(
                        "execution_gap_evidence_refs_truncated"
                    ),
                    "partial_execution_gap_evidence_refs_omitted_count": transition_details.get(
                        "execution_gap_evidence_refs_omitted_count"
                    ),
                    "partial_completion_audit_gap_evidence_refs": transition_details.get(
                        "completion_audit_gap_evidence_refs"
                    ),
                    "partial_completion_audit_gap_evidence_refs_truncated": transition_details.get(
                        "completion_audit_gap_evidence_refs_truncated"
                    ),
                    "partial_completion_audit_gap_evidence_refs_omitted_count": transition_details.get(
                        "completion_audit_gap_evidence_refs_omitted_count"
                    ),
                },
                "does_not_establish": [
                    *transition_gap["does_not_establish"],
                    "absence_or_presence_of_retention_transition_gaps_across_the_scan_boundary",
                    "absence_of_additional_transition_gaps_outside_the_verified_scan",
                ],
            }
        else:
            # Retention completion/reconciliation matching can depend on receipt
            # ownership in the omitted prefix, so suffix-only counts, pairings and
            # evidence are diagnostic rather than canonical in this branch.
            transition_gap = {
                **transition_gap,
                "status": "indeterminate",
                "severity": "unknown",
                "count": None,
                "evidence_refs": [],
                "evidence_refs_truncated": False,
                "evidence_quality": "partial_verified_audit_window",
                "recommended_action": (
                    "inspect a complete verified audit window before classifying transition gaps"
                ),
                "details": {
                    **transition_details,
                    "execution_gap_count": None,
                    "completion_audit_gap_count": None,
                    "count_semantics": "indeterminate_in_partial_verified_audit_window",
                    "observed_count_semantics": (
                        "partial_suffix_diagnostic_count_in_indeterminate_window"
                    ),
                    "execution_gap_evidence_refs": [],
                    "execution_gap_evidence_refs_truncated": False,
                    "execution_gap_evidence_refs_omitted_count": 0,
                    "unmatched_intents_by_transition": {},
                    "completed_pairs_by_transition": {},
                    "completion_audit_gaps_by_transition": {},
                    "completion_audit_gap_evidence_refs": [],
                    "completion_audit_gap_evidence_refs_truncated": False,
                    "completion_audit_gap_evidence_refs_omitted_count": 0,
                    "audit_window_complete": False,
                    "partial_status": partial_status,
                    "partial_count": partial_count,
                    "partial_observed_count": partial_observed_count,
                    "partial_evidence_refs": partial_evidence_refs,
                    "partial_evidence_refs_truncated": partial_evidence_refs_truncated,
                    "partial_execution_gap_count": transition_details.get(
                        "execution_gap_count"
                    ),
                    "partial_completion_audit_gap_count": transition_details.get(
                        "completion_audit_gap_count"
                    ),
                    "partial_unmatched_intents_by_transition": transition_details.get(
                        "unmatched_intents_by_transition"
                    ),
                    "partial_completed_pairs_by_transition": transition_details.get(
                        "completed_pairs_by_transition"
                    ),
                    "partial_completion_audit_gaps_by_transition": transition_details.get(
                        "completion_audit_gaps_by_transition"
                    ),
                    "partial_execution_gap_evidence_refs": transition_details.get(
                        "execution_gap_evidence_refs"
                    ),
                    "partial_execution_gap_evidence_refs_truncated": transition_details.get(
                        "execution_gap_evidence_refs_truncated"
                    ),
                    "partial_execution_gap_evidence_refs_omitted_count": transition_details.get(
                        "execution_gap_evidence_refs_omitted_count"
                    ),
                    "partial_completion_audit_gap_evidence_refs": transition_details.get(
                        "completion_audit_gap_evidence_refs"
                    ),
                    "partial_completion_audit_gap_evidence_refs_truncated": transition_details.get(
                        "completion_audit_gap_evidence_refs_truncated"
                    ),
                    "partial_completion_audit_gap_evidence_refs_omitted_count": transition_details.get(
                        "completion_audit_gap_evidence_refs_omitted_count"
                    ),
                },
                "does_not_establish": [
                    *transition_gap["does_not_establish"],
                    "absence_or_presence_of_transition_gaps_across_the_scan_boundary",
                ],
            }
    friction_source = _audit_friction_signal_source()
    runtime_source = _runtime_signal_source(runtime_status_provider)
    contradiction_raw, blockade_raw, stale_raw = _audit_friction_signals(
        friction_source,
        runtime_source,
        start_unix=start_unix,
        end_unix=as_of_unix,
    )
    contract_contradiction = _audit_signal_entry(
        "contract_contradiction",
        **contradiction_raw,
        does_not_establish=[
            "root_cause",
            "which_side_of_the_contract_is_wrong",
            "automatic_contract_change_authority",
        ],
    )
    repeated_blockade = _audit_signal_entry(
        "repeated_blockade",
        **blockade_raw,
        does_not_establish=[
            "policy_is_wrong",
            "policy_bypass_authority",
            "shared_root_cause",
        ],
    )
    stale_attention = _audit_signal_entry(
        "stale_attention",
        **stale_raw,
        does_not_establish=[
            "automatic_closeout_authority",
            "historical_event_was_false",
            "current_transport_reliability",
        ],
    )
    signals = [
        uncertain_outcome,
        contract_contradiction,
        transition_gap,
        repeated_blockade,
        stale_attention,
    ]
    friction_available = friction_source.get("available") is True
    friction_integrity_valid = friction_source.get("integrity_valid") is True
    friction_recent_window_complete = bool(
        friction_available
        and friction_integrity_valid
        and _audit_friction_window_complete(friction_source, start_unix=start_unix)
    )
    client_snapshot_timestamp_valid = _runtime_snapshot_timestamp_valid(
        runtime_source.get("client_snapshot_created_at_unix"), end_unix=as_of_unix
    )
    client_snapshot_receipt_valid = _audit_sha256_valid(
        runtime_source.get("client_snapshot_receipt_sha256")
    )
    source_health = {
        "audit_chain_verified": True,
        "friction_available": friction_available,
        "friction_integrity_valid": friction_integrity_valid,
        "friction_recent_window_complete": friction_recent_window_complete,
        "runtime_status_available": runtime_source.get("available") is True,
        "runtime_healthy": runtime_source.get("healthy") is True,
        "client_snapshot_fresh_and_matched": bool(
            runtime_source.get("client_snapshot_observable") is True
            and runtime_source.get("client_snapshot_fresh") is True
            and runtime_source.get("client_snapshot_matched") is True
            and client_snapshot_timestamp_valid
            and client_snapshot_receipt_valid
        ),
        "client_snapshot_timestamp_valid": client_snapshot_timestamp_valid,
        "client_snapshot_receipt_valid": client_snapshot_receipt_valid,
    }
    payload: dict[str, Any] = {
        "schema_version": 1,
        "projection_kind": "audit-signal.v1",
        "authority": "derived_read_only_projection",
        "as_of_unix": as_of_unix,
        "window": {
            "label": "7d",
            "start_unix": start_unix,
            "end_unix": as_of_unix,
        },
        "source_binding": {
            "audit_snapshot_sha256": audit_source_binding.get("snapshot_sha256"),
            "audit_last_record_sha256": audit_source_binding.get("last_record_sha256"),
            "friction_snapshot_sha256": friction_source.get("snapshot_sha256"),
            "runtime_client_snapshot_receipt_sha256": runtime_source.get(
                "client_snapshot_receipt_sha256"
            ),
        },
        "source_health": source_health,
        "signals": signals,
        "recommended_next_action": next(
            (
                signal["recommended_action"]
                for signal in signals
                if signal["status"] == "observed"
                and signal["recommended_action"] != "none"
            ),
            next(
                (
                    signal["recommended_action"]
                    for signal in signals
                    if signal["status"] == "indeterminate"
                    and signal["recommended_action"] != "none"
                ),
                "none",
            ),
        ),
        "does_not_establish": [
            "causality",
            "root_cause",
            "automatic_task_creation_authority",
            "automatic_closeout_authority",
            "safe_mutation_retry",
            "future_failure_probability",
        ],
    }
    payload["findings_sha256"] = hashlib.sha256(
        consumer_surface.canonical_json_bytes(findings_payload(payload))
    ).hexdigest()
    payload["projection_sha256"] = hashlib.sha256(
        consumer_surface.canonical_json_bytes(payload)
    ).hexdigest()
    return payload
