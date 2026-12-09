"""Retired automatic external review dispatch.

The first-party session must not create decision-bound provider debt by
itself. Explicitly requested independent review continues through the
existing job-start decision-review binding, and prior findings and role
receipts retain their original semantics.
"""
from __future__ import annotations

from typing import Any


# Historical role-schema compatibility: do not change these prompt bytes.
PROMPT = (
    "Independently review the complete frozen Git diff for correctness, "
    "regressions, security, concurrency, data integrity and recovery. "
    "Use only source evidence; identify concrete file/line findings and "
    "negative tests. Do not modify files. A genuine serious finding must "
    "be reported as NEEDS_CHANGE or BLOCK with concrete findings, "
    "not a generic risk reminder. Follow the review-role JSON schema."
)


def maybe_start_claude_review(plan: dict[str, Any]) -> dict[str, Any]:
    """Compatibility projection for session-start clients; never dispatch."""
    return {
        "kind": "grabowski.critical_claude_advisory_v1",
        "provider": "claude",
        "mandatory_external_pass": False,
        "independent_review_required": False,
        "additional_cost_authorized": False,
        "state": "not_applicable",
        "reason": "external_review_requires_explicit_request",
    }
