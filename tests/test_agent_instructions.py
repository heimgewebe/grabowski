from __future__ import annotations

import hashlib
import json
import importlib.util
from pathlib import Path
import re
import sys
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


class _FakeFastMCP:
    def __init__(self, _name: str, *, instructions: str | None = None, **_kwargs):
        self._mcp_server = types.SimpleNamespace(instructions=instructions)

    def tool(self, *args, **kwargs):
        return lambda function: function


class _FakeToolAnnotations:
    def __init__(self, **kwargs):
        self.values = kwargs


def _load_source_module():
    fake_mcp = types.ModuleType("mcp")
    fake_server = types.ModuleType("mcp.server")
    fake_fastmcp = types.ModuleType("mcp.server.fastmcp")
    fake_types = types.ModuleType("mcp.types")
    fake_fastmcp.FastMCP = _FakeFastMCP
    fake_types.ToolAnnotations = _FakeToolAnnotations
    module_name = "grabowski_mcp_agent_instructions_test"
    spec = importlib.util.spec_from_file_location(
        module_name,
        ROOT / "src/grabowski_mcp.py",
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load grabowski_mcp source")
    module = importlib.util.module_from_spec(spec)
    source_path = str(ROOT / "src")
    with (
        patch.dict(
            sys.modules,
            {
                "mcp": fake_mcp,
                "mcp.server": fake_server,
                "mcp.server.fastmcp": fake_fastmcp,
                "mcp.types": fake_types,
                module_name: module,
            },
            clear=False,
        ),
        patch.object(sys, "path", [source_path, *sys.path]),
    ):
        spec.loader.exec_module(module)
    return module


grabowski_mcp = _load_source_module()


class AgentInstructionsTests(unittest.TestCase):
    def test_contract_is_versioned_bounded_hash_bound_and_fastmcp_bound(self) -> None:
        encoded = grabowski_mcp.AGENT_INSTRUCTIONS.encode("utf-8")
        metadata = grabowski_mcp._agent_instructions_metadata()
        self.assertEqual(metadata["schema_version"], 1)
        self.assertEqual(grabowski_mcp.DEPLOYMENT_MANIFEST_SCHEMA_VERSION, 6)
        self.assertEqual(
            metadata["version"],
            "grabowski-agent-facing-contract-v1",
        )
        self.assertEqual(metadata["bytes"], len(encoded))
        self.assertLessEqual(metadata["bytes"], metadata["max_bytes"])
        self.assertEqual(metadata["sha256"], hashlib.sha256(encoded).hexdigest())
        self.assertEqual(
            grabowski_mcp.mcp._mcp_server.instructions,
            grabowski_mcp.AGENT_INSTRUCTIONS,
        )

    def test_discovery_survives_short_client_preview_and_reaches_workers(self) -> None:
        preview = grabowski_mcp.mcp._mcp_server.instructions[:500]
        worker = grabowski_mcp.grabowski_grips.DIAGNOSTIC_HINT
        for hint in (preview, worker):
            for token in ("grabowski_host_capability_resolve", "Transkribiere=audio.transcribe",
                          "doctor", "document.ocr", "display.outputs", "host.diagnostics",
                          "provider.assist", "transferPolicy"):
                self.assertIn(token, hint)
        self.assertIn("entryArgvPrefix", worker)
        self.assertIn("grabowski_coding_agent_route", worker)

    def test_wire_payload_preserves_all_rules_and_reserves_headroom(self) -> None:
        instructions = grabowski_mcp.mcp._mcp_server.instructions
        expected = [
            f"{number}. {text}"
            for number, (_, text) in enumerate(grabowski_mcp.AGENT_INSTRUCTION_RULES, 1)
        ]
        self.assertEqual(instructions.splitlines()[1:], expected)
        remaining = grabowski_mcp.AGENT_INSTRUCTIONS_MAX_BYTES - len(instructions.encode("utf-8"))
        self.assertGreaterEqual(remaining, 384)

    def test_mandatory_outcome_tool_is_available_in_core_profile(self) -> None:
        profiles = json.loads(
            (ROOT / "contracts/publication-profiles.v1.json").read_text(encoding="utf-8")
        )
        for profile in ("core", "operator", "full"):
            with self.subTest(profile=profile):
                self.assertIn("report_outcome", profiles["profiles"][profile])

    def test_direct_module_entrypoint_configures_flowlines_before_run(self) -> None:
        source = (ROOT / "src/grabowski_mcp.py").read_text(encoding="utf-8")
        marker = 'if __name__ == "__main__":'
        self.assertEqual(source.count(marker), 1)
        direct_entrypoint = source.split(marker, 1)[1]
        configure = "grabowski_flowlines.configure_flowlines_observability("
        self.assertIn("import grabowski_flowlines", direct_entrypoint)
        self.assertIn(configure, direct_entrypoint)
        self.assertIn("READ_ANNOTATIONS", direct_entrypoint)
        self.assertIn("load_environment_exporter=False", direct_entrypoint)
        self.assertLess(
            direct_entrypoint.index(configure),
            direct_entrypoint.index("mcp.run()"),
        )

    def test_rules_cover_routing_mutation_retry_and_authority_boundaries(self) -> None:
        rules = dict(grabowski_mcp.AGENT_INSTRUCTION_RULES)
        self.assertEqual(len(rules), len(grabowski_mcp.AGENT_INSTRUCTION_RULES))
        self.assertIn("live runtime state", rules["truth-hierarchy"].lower())
        narrow = rules["narrowest-typed-read-first"].lower()
        self.assertIn("narrowest read", narrow)
        self.assertIn("no extra health ping if read probes", narrow)
        self.assertNotIn("no health ping.", narrow)
        for phrase in (
            "grabowski_systemkatalog_query",
            "system=system",
            "repo=repository",
            "domain=truth-owner",
            "relation=relations",
            "entry=entrypoints",
            "else=authority-matrix",
            "decision=>hash-bound",
            "tools/systemkatalog_usage_receipt.py",
            "fixed fields/no prose",
        ):
            self.assertIn(phrase, narrow)
        host_resolution = rules["host-capability-resolution"].lower()
        for phrase in (
            "native typed first",
            "host-local/no native",
            "host.diagnostics",
            "grabowski_host_capability_resolve",
            "host not_found/non-host",
            "host blocked: stop",
            "follow selected authority",
            "reread live policy/readiness at execution",
            "not-ready!=not-found",
            "reuse before new infra",
            "discovery: no execution/setup authority",
            "provider/model pinning",
        ):
            self.assertIn(phrase, host_resolution)
        mutation = rules["mutation-preconditions"].lower()
        for phrase in (
            "target",
            "expected result",
            "validation",
            "stop condition",
            "rollback",
        ):
            self.assertIn(phrase, mutation)
        retry = rules["state-check-before-retry"].lower()
        self.assertIn("verify target state", retry)
        self.assertIn("do not repeat an unchanged call", retry)
        pre_runtime = rules["pre-runtime-platform-denial"].lower()
        for phrase in (
            "before host dispatch",
            "no grabowski receipt",
            "platform_filter",
            "do not attribute it to grabowski runtime",
            "retry unchanged",
            "lane/task receipts",
            "supported conversation",
        ):
            self.assertIn(phrase, pre_runtime)
        narrowing = rules["platform-filter-narrowing"].lower()
        for phrase in (
            "readback",
            "upstream platform filter",
            "semantically narrower typed operation",
            "do not weaken",
            "bypass",
        ):
            self.assertIn(phrase, narrowing)
        transport = rules["transport-roundtrip-before-mutation"].lower()
        for phrase in (
            "fresh shared_unlabeled challenge",
            "grip_run transport-roundtrip",
            "action=execute",
            "challenge_receipt_sha256",
            "exact target_tool_name",
            "exact unchanged target_arguments",
            "same-process optimization",
            "stable scope may action=ack",
            "unchanged target once",
            "action=begin requires exact target_tool_name/target_arguments",
            "read back ambiguous effects",
        ):
            self.assertIn(phrase, transport)
        self.assertNotIn("only challenge_receipt_sha256", transport)
        self.assertNotIn("remains for compatibility", transport)
        typed = rules["typed-operation-preference"].lower()
        for phrase in (
            "typed operations",
            "terminal",
            "git",
            "github",
            "ranges",
            "grabowski_read_text",
            "terminal_run/sed",
        ):
            self.assertIn(phrase, typed)
        github = rules["github-connector-first"].lower()
        for phrase in (
            "platform github connector first",
            "github pr reads",
            "typed pr mutations",
            "local gh",
            "observed connector unavailability",
            "authorization failure",
            "gha helper workflows",
            "observer lanes",
            "coordination leases",
            "local gh auth/keyring",
            "expected_head_sha",
            "read back state",
        ):
            self.assertIn(phrase, github)
        direction = rules["goal-fidelity-before-continuation"].lower()
        for phrase in (
            "user outcome", "minimum sufficient mechanism",
            "persistent complexity", "proof of benefit", "simpler path",
            "fresh evidence", "continue", "change", "park-stop",
            "tool failure", "strategic evidence", "managed dirty checkout",
            "lane/lifecycle/checkout evidence", "fresh git preimage",
            "never reset/clean/stash",
        ):
            self.assertIn(phrase, direction)
        obligation = rules["operator-obligation-lifecycle"].lower()
        for phrase in (
            "grip_run",
            "operator-obligation-list",
            "operator-obligation-open",
            "operator-obligation-status",
            "operator-obligation-close",
            "operator-obligation-resolve",
            "completed",
            "explicitly blocked",
            "durably delegated",
            "defers",
            "supersedes",
            "continuation_required=false",
            "work_complete=false",
            "new obligation",
        ):
            self.assertIn(phrase, obligation)
        authority = rules["no-authority-escalation"].lower()
        for phrase in (
            "action",
            "merge",
            "deploy",
            "secret",
            "retry",
            "reason+user_intent",
            "report_outcome",
            "final tool call",
            "every final answer",
            "read-only/partial/failed/blocked",
        ):
            self.assertIn(phrase, authority)

    def test_selective_repoground_rule_is_optional_git_first_and_freshness_bound(self) -> None:
        rules = dict(grabowski_mcp.AGENT_INSTRUCTION_RULES)
        text = rules["selective-repoground-retrieval"].lower()
        for phrase in (
            "git first",
            "code/diffs/pins/history/cross-repo",
            "no repoground preflight",
            "history only",
            "optional revision-pinned",
            "repoground read",
            "check manifest/artifact/pack/evidence sha",
            "no bundle=unknown",
            "historical!=live",
            "s1!=runtime",
            "git fallback",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, text)
        self.assertEqual(
            grabowski_mcp.mcp._mcp_server.instructions,
            grabowski_mcp.AGENT_INSTRUCTIONS,
        )
        self.assertEqual(
            grabowski_mcp.AGENT_INSTRUCTIONS,
            grabowski_mcp._render_agent_instructions(),
        )
        self.assertLessEqual(grabowski_mcp.AGENT_INSTRUCTIONS_BYTES, 4096)

    def test_selective_tool_choice_does_not_weaken_mutation_boundaries(self) -> None:
        rules = dict(grabowski_mcp.AGENT_INSTRUCTION_RULES)
        self.assertIn(
            "authorized goal via existing semantically narrower typed operation",
            rules["platform-filter-narrowing"],
        )
        self.assertIn("if available", rules["platform-filter-narrowing"])
        self.assertIn(
            "Merges require expected_head_sha",
            rules["github-connector-first"],
        )
        self.assertIn(
            "End only via operator-obligation-close",
            rules["operator-obligation-lifecycle"],
        )
        self.assertIn(
            "No action/merge/deploy/secret/retry authority",
            rules["no-authority-escalation"],
        )

    def test_contract_documentation_rule_numbers_are_sequential(self) -> None:
        contract = (ROOT / "docs" / "agent-facing-contract.md").read_text(encoding="utf-8")
        numbers = [
            int(match.group(1))
            for line in contract.splitlines()
            if (match := re.match(r"^(\d+)\. ", line)) is not None
        ]
        self.assertEqual(numbers, list(range(1, len(numbers) + 1)))

    def test_contract_documentation_states_integrity_and_observability_boundaries(self) -> None:
        documentation = (ROOT / "docs/agent-facing-contract.md").read_text(
            encoding="utf-8"
        )
        for phrase in (
            "immutable deployment identity",
            "client_compliance_observable: false",
            "client_instruction_compliance",
            "no inference about private reasoning",
            "breaking contract change",
        ):
            self.assertIn(phrase, documentation)

    def test_lower_hex_validation_is_explicit(self) -> None:
        self.assertTrue(grabowski_mcp._is_lower_hex("a" * 64, 64))
        self.assertFalse(grabowski_mcp._is_lower_hex("A" * 64, 64))
        self.assertFalse(grabowski_mcp._is_lower_hex("a" * 63, 64))


if __name__ == "__main__":
    unittest.main()
