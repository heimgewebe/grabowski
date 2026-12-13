"""RepoGround retirement must not weaken the existing Captain audit."""
import types
from unittest.mock import patch

from test_agent_instructions import grabowski_mcp as mcp_server

grips = mcp_server.grabowski_grips


def test_captain_merge_retains_audit_without_publication_obligation():
    params = {
        "actions": [{"action": "pr-merge", "high_impact": True}],
        "allow_execution": True,
    }
    intent = {"audit_chain_valid": True, "audit_record_sha256": "a" * 64}
    completion = {"audit_chain_valid": True, "audit_record_sha256": "b" * 64}
    with (
        patch.object(mcp_server, "_require_mutations_enabled"),
        patch.object(mcp_server, "_session_grip_policy_decision", return_value={
            "allowed": True,
            "session_profile": {"profile": "trusted-owner"},
        }),
        patch.object(mcp_server, "_captain_audit_intent", return_value=intent),
        patch.object(mcp_server, "_captain_audit_completion", return_value=completion) as audit,
        patch.object(grips, "grip_run", return_value={
            "status": "passed", "output": {"decision": "scheduled"}
        }),
    ):
        result = mcp_server._grip_run_core(
            "captain-run", params, profile="captain", allow_mutation=True,
            ctx=types.SimpleNamespace(session=object()),
        )
    audit.assert_called_once()
    assert result["status"] == "passed"
    assert result["output"]["decision"] == "scheduled"
    assert result["captain_audit"] == {
        "status": "complete", "intent": intent, "completion": completion,
    }
    assert "repoground_freshness_followup" not in result
