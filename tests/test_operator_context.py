from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "contracts" / "capability-catalog.v1.json"
CONTEXT = ROOT / "docs" / "generated" / "operator-context.v1.json"


class OperatorContextTests(unittest.TestCase):
    @staticmethod
    def _builder_module():
        path = ROOT / "tools" / "build_operator_context.py"
        spec = importlib.util.spec_from_file_location("operator_context_builder_test", path)
        if spec is None or spec.loader is None:
            raise RuntimeError("could not load operator-context builder")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_ast_contract_ignores_empty_parser_version_type_params(self) -> None:
        builder = self._builder_module()
        node = builder.ast.parse(
            "def sample(value: int = 1) -> str:\n    return str(value)\n"
        ).body[0]

        contract = builder._ast_contract(node)

        self.assertIsNotNone(contract)
        self.assertNotIn("type_params=[]", contract)
        self.assertIn("FunctionDef(name='sample'", contract)

    def test_ast_contract_keeps_empty_ast_call_fields_on_all_python_versions(self) -> None:
        builder = self._builder_module()
        node = builder.ast.parse("value = run()\n").body[0]
        contract = builder._ast_contract(node)
        self.assertIn("args=[]", contract)
        self.assertIn("keywords=[]", contract)

    def test_ast_contract_uses_show_empty_only_if_supported(self) -> None:
        builder = self._builder_module()
        node = builder.ast.parse("value = run()\n").body[0]
        with mock.patch.object(builder.ast, "dump", wraps=builder.ast.dump) as call:
            builder._ast_contract(node)
        self.assertEqual(call.call_count, 1)
        kwargs = call.call_args.kwargs
        self.assertTrue(kwargs["annotate_fields"])
        self.assertFalse(kwargs["include_attributes"])
        if sys.version_info >= (3, 13):
            self.assertIs(kwargs["show_empty"], True)
        else:
            self.assertNotIn("show_empty", kwargs)

    def test_semantic_source_digest_ignores_non_contract_function_bodies(self) -> None:
        builder = self._builder_module()
        baseline = """\
from typing import Annotated
Limit = Annotated[int, 5]
@mcp.tool(name="sample", annotations=READ_ONLY)
def sample(limit: Limit = 3) -> dict[str, int]:
    \"\"\"Read a sample.\"\"\"
    return {"limit": limit}

def unrelated_helper() -> int:
    return 1
"""
        changed_body = baseline.replace(
            'return {"limit": limit}',
            'return {"limit": limit + 1}',
        ).replace("return 1", "return 2")
        hashes = builder._semantic_source_hashes
        first = hashes({"src/sample.py": baseline}, {"sample": "src/sample.py"})
        second = hashes(
            {"src/sample.py": changed_body},
            {"sample": "src/sample.py"},
        )
        self.assertEqual(first, second)

    def test_semantic_source_digest_tracks_public_tool_contract(self) -> None:
        builder = self._builder_module()
        baseline = """\
from typing import Annotated
Limit = Annotated[int, 5]
@mcp.tool(name="sample", annotations=READ_ONLY)
def sample(limit: Limit = 3) -> dict[str, int]:
    \"\"\"Read a sample.\"\"\"
    return {"limit": limit}
"""
        variants = [
            baseline.replace("Annotated[int, 5]", "Annotated[int, 6]"),
            baseline.replace("limit: Limit = 3", "limit: Limit = 4"),
            baseline.replace("Read a sample.", "Read a bounded sample."),
            baseline.replace("annotations=READ_ONLY", "annotations=MUTATING"),
            baseline.replace('name="sample"', 'name="sample-v2"'),
        ]
        hashes = builder._semantic_source_hashes
        expected = hashes({"src/sample.py": baseline}, {"sample": "src/sample.py"})
        for variant in variants:
            with self.subTest(variant=variant):
                observed = hashes(
                    {"src/sample.py": variant},
                    {"sample": "src/sample.py"},
                )
                self.assertNotEqual(expected, observed)

    def test_semantic_source_digest_tracks_imported_contract_dependency(self) -> None:
        builder = self._builder_module()
        tool_source = """\
from shared_contract import Limit
@mcp.tool(name="sample", annotations=READ_ONLY)
def sample(limit: Limit) -> dict[str, int]:
    \"\"\"Read a sample.\"\"\"
    return {"limit": limit}
"""
        shared_v1 = """\
from typing import Annotated
Limit = Annotated[int, 5]
"""
        shared_v2 = shared_v1.replace("Annotated[int, 5]", "Annotated[int, 6]")
        module_map = {
            "sample": "src/sample.py",
            "shared_contract": "src/shared_contract.py",
        }
        first = builder._semantic_source_hashes(
            {
                "src/sample.py": tool_source,
                "src/shared_contract.py": shared_v1,
            },
            module_map,
        )
        second = builder._semantic_source_hashes(
            {
                "src/sample.py": tool_source,
                "src/shared_contract.py": shared_v2,
            },
            module_map,
        )
        self.assertNotEqual(first["src/sample.py"], second["src/sample.py"])
        self.assertEqual(
            first["src/shared_contract.py"],
            second["src/shared_contract.py"],
        )

    def test_semantic_source_digest_is_stable_for_tool_free_support_source(self) -> None:
        builder = self._builder_module()
        first = builder._semantic_source_hashes(
            {"src/support.py": "def helper():\n    return 1\n"},
            {"support": "src/support.py"},
        )
        second = builder._semantic_source_hashes(
            {"src/support.py": "def helper(value=2):\n    return value * 9\n"},
            {"support": "src/support.py"},
        )
        self.assertEqual(first, second)
        self.assertEqual(first, builder._semantic_source_hashes(
            {"src/support.py": "def helper():\n    return 1\n"},
            {"support": "src/support.py"},
        ))

    def test_generated_context_is_current(self) -> None:
        completed = subprocess.run(
            [sys.executable, "tools/build_operator_context.py", "--check"],
            cwd=ROOT,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(
            completed.returncode,
            0,
            msg=completed.stdout + completed.stderr,
        )

    def test_repo_state_context_uses_native_typed_reads(self) -> None:
        root_contract = (ROOT / "GRABOWSKI.md").read_text(encoding="utf-8")
        blocked_protocol = (ROOT / "docs" / "blocked-action-protocol-v0.md").read_text(encoding="utf-8")
        relay_source = (ROOT / "src" / "grabowski_operator_relay.py").read_text(encoding="utf-8")
        for token in ("grabowski_git_status", "grabowski_checkout_inventory", "grabowski_github_pr_view"):
            self.assertIn(token, root_contract)
        self.assertIn("Native Repo-State Reads", blocked_protocol)
        self.assertIn("typed_git_checkout_reads", relay_source)
        self.assertNotIn("reposkop_target_bound_report", relay_source)
        self.assertNotIn("reposkop_report_action_approval", relay_source)

    def test_catalog_covers_runtime_contract_exactly(self) -> None:
        contract = json.loads(
            (ROOT / "config" / "runtime-entrypoint.json").read_text(
                encoding="utf-8"
            )
        )
        catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
        tools = [item["tool"] for item in catalog["tools"]]
        self.assertEqual(tools, contract["expected_tools"])
        self.assertNotIn("grabowski_agent_workspace_adopt", tools)
        self.assertEqual(
            catalog["publication_staging"]["implemented_unpublished_tools"],
            ["grabowski_agent_workspace_adopt"],
        )
        context = json.loads(CONTEXT.read_text(encoding="utf-8"))
        self.assertEqual(
            context["publication_staging"], catalog["publication_staging"]
        )
        self.assertTrue(
            all(not values for values in catalog["integrity"].values())
        )
        self.assertTrue(
            all(
                item["risk_class"] != "unclassified"
                for item in catalog["tools"]
            )
        )

    def test_secret_use_is_generated_as_mutating_capability(self) -> None:
        catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
        by_tool = {item["tool"]: item for item in catalog["tools"]}
        self.assertIs(by_tool["grabowski_secret_use"]["read_only"], False)

    def test_state_refresh_cannot_be_advertised_as_read_only(self) -> None:
        catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
        self.assertEqual(catalog["integrity"]["read_only_state_changes"], [])
        by_tool = {item["tool"]: item for item in catalog["tools"]}
        for suffix in ("browser_worker_status", "gui_worker_status"):
            self.assertIs(by_tool["grabowski_" + suffix]["read_only"], False)
        for suffix in ("agent_workspace_status", "agent_workspace_observe",
                       "agent_workspace_optimize", "agent_competition_status"):
            self.assertIs(by_tool["grabowski_" + suffix]["read_only"], True)
            self.assertEqual(by_tool["grabowski_" + suffix]["effects"], [])

    def test_host_capability_resolver_is_generated_as_read_only_knowledge(self) -> None:
        catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
        by_tool = {item["tool"]: item for item in catalog["tools"]}
        resolver = by_tool["grabowski_host_capability_resolve"]
        self.assertIs(resolver["read_only"], True)
        self.assertEqual(resolver["category"], "knowledge")
        self.assertEqual(resolver["risk_class"], "low")
        self.assertEqual(resolver["effects"], [])

    @staticmethod
    def _host_capability_contract() -> dict[str, object]:
        return {
            "schemaVersion": 1,
            "kind": "heim_pc_operator_entry",
            "authority": "static_local_entry_contract",
            "operatorModel": {"liveStateRequiresFreshRead": True},
            "host": {
                "canonicalEntryFile": "${HOME}/repos/heim-pc/manifest/operator-entry.v1.json",
            },
            "projection": {"byteIdenticalContractRequired": True},
            "pathResolution": {
                "variables": {
                    "HOME": {
                        "source": "operator_process_home",
                        "required": True,
                        "mustResolveToAbsoluteDirectory": True,
                    }
                }
            },
            "capabilityLocators": {
                "audioTranscription": {
                    "schemaVersion": 1,
                    "purpose": "Transcribe local audio",
                    "intents": [
                        "audio.transcribe",
                        "speech_to_text",
                        "transcription",
                        "asr",
                    ],
                    "authority": "heim_pc_asr_open_engine",
                    "authorityKind": "capability_locator_only",
                    "policy": "${HOME}/repos/heim-pc/manifest/asr-engine-policy.v1.json",
                    "entryArgvPrefix": [
                        "python3",
                        "${HOME}/repos/heim-pc/scripts/asr_engine.py",
                    ],
                    "policyResolution": "read_at_execution_time",
                    "consumerEnginePinningAllowed": False,
                    "cloudOrMeteredUseAuthorizedByLocator": False,
                }
            },
        }

    def _run_host_capability_resolution(
        self,
        *,
        intent: str,
        drift_canonical: bool = False,
        git_main_blob: bool = False,
        tamper_installed: bool = False,
        commonserver: bool = False,
        commonserver_contract: bool | None = None,
        missing_asset: bool = False,
        missing_snapshot: bool = False,
        bad_asset_integrity: bool = False,
        bad_snapshot_integrity: bool = False,
        bad_runtime_binding: bool = False,
        bad_expected_asset_hash: bool = False,
        wrong_source: bool = False,
        unbound_release: bool = False,
        wrong_override: bool = False,
        extra_locator: dict[str, object] | None = None,
    ) -> dict[str, object]:
        with tempfile.TemporaryDirectory(prefix="qwen-fixture-") as directory:
            home = Path(directory)
            installed = home / ".config/heimgewebe/operator-entry.v1.json"
            canonical = home / "repos/heim-pc/manifest/operator-entry.v1.json"
            installed.parent.mkdir(parents=True)
            canonical.parent.mkdir(parents=True)
            use_commonserver_contract = commonserver if commonserver_contract is None else commonserver_contract
            if commonserver:
                asset = Path("config/commonserver-operator-entry.v1.json")
                installed = home / "release" / asset
                canonical = home / "release" / "inputs" / asset
                installed.parent.mkdir(parents=True)
                canonical.parent.mkdir(parents=True)
            contract = (
                json.loads((ROOT / "config/commonserver-operator-entry.v1.json").read_text())
                if use_commonserver_contract else self._host_capability_contract()
            )
            if extra_locator is not None:
                contract["capabilityLocators"]["extraFixture"] = extra_locator
            if wrong_source:
                contract["host"]["canonicalEntryFile"] = "${HOME}/repos/other/config/entry.json"
            encoded = json.dumps(contract, ensure_ascii=False, indent=2) + "\n"
            expected_asset_hash = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
            if bad_expected_asset_hash:
                expected_asset_hash = "f" * 64
            installed.write_text(encoded, encoding="utf-8")
            canonical.write_text(encoded, encoding="utf-8")
            if git_main_blob:
                repo = home / "repos/heim-pc"
                for arguments in (
                    ["init", "-q"],
                    ["add", "--", "manifest/operator-entry.v1.json"],
                    ["-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                     "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgSign=false", "commit", "-qm", "contract"],
                    ["update-ref", "refs/remotes/origin/main", "HEAD"],
                ):
                    subprocess.run(
                        ["git", "-C", str(repo), *arguments],
                        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    )
            if drift_canonical:
                changed = dict(contract)
                changed["testDrift"] = True
                canonical.write_text(
                    json.dumps(changed, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8",
                )
            if tamper_installed:
                changed_installed = json.loads(json.dumps(contract))
                first_locator = next(iter(changed_installed["capabilityLocators"].values()))
                first_locator["authority"] = "fake_engine"
                installed.write_text(
                    json.dumps(changed_installed, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8",
                )
            if missing_asset:
                installed.unlink()
            if missing_snapshot:
                canonical.unlink()
            code = f"""
import json
import os
from pathlib import Path
import subprocess as _subprocess
import sys
import types

class FakeMCP:
    def tool(self, *args, **kwargs):
        return lambda function: function

operator = types.ModuleType('grabowski_operator_core')
operator.mcp = FakeMCP()
operator.HOME = Path.home()
operator.EVIDENCE_ROOT = Path.home() / '.local/state/grabowski/evidence'
operator.PROTECTED_BRANCHES = {{'main', 'master'}}
operator.READ_ONLY = object()
operator.MUTATING = object()
operator.MAX_OUTPUT_BYTES = 1024 * 1024
operator._require_operator_capability = lambda capability: None
operator._safe_environment = lambda: {{
    "PATH": os.environ.get("PATH", ""),
    "GIT_NO_LAZY_FETCH": "0",
}}

sys.modules['grabowski_operator_core'] = operator
sys.modules['grabowski_capabilities'] = types.ModuleType('grabowski_capabilities')
sys.modules['grabowski_mcp'] = types.ModuleType('grabowski_mcp')
sys.modules['grabowski_consumer_surface'] = types.ModuleType('grabowski_consumer_surface')

import grabowski_runtime_extensions as runtime
runtime.socket.gethostname = lambda: {"commonserver" if commonserver else "heim-pc"!r}
if {commonserver!r}:
    if {unbound_release!r}:
        sys.prefix = sys.base_prefix
    else:
        sys.prefix = str(Path.home() / "release" / ".venv")
        runtime.__file__ = str(Path(sys.prefix) / "lib" / "grabowski_runtime_extensions.py")
        runtime.base.DEPLOYMENT_MANIFEST = Path.home() / "release" / "deployment-manifest.json"
    runtime.base._deployment_metadata = lambda: {{
        "artifact_integrity_valid": True,
        "runtime_binding_valid": {not bad_runtime_binding!r},
        "runtime_asset_sha256s": {{
            "config/commonserver-operator-entry.v1.json": {expected_asset_hash!r},
        }},
        "runtime_asset_identity_by_destination": {{
            "config/commonserver-operator-entry.v1.json": {not bad_asset_integrity!r},
        }},
        "runtime_asset_snapshot_identity_by_destination": {{
            "config/commonserver-operator-entry.v1.json": {not bad_snapshot_integrity!r},
        }},
        "repo_head": "a" * 40,
    }}

_original_run = _subprocess.run
def _checked_git_run(argv, *args, **kwargs):
    if isinstance(argv, list) and argv and argv[0] == "git":
        environment = kwargs.get("env")
        assert isinstance(environment, dict)
        assert environment.get("GIT_NO_LAZY_FETCH") == "1"
        assert environment.get("GIT_OPTIONAL_LOCKS") == "0"
    return _original_run(argv, *args, **kwargs)
_subprocess.run = _checked_git_run

print(json.dumps(runtime.resolve_host_capability({intent!r}), sort_keys=True))
"""
            environment = dict(os.environ)
            environment.update(
                {
                    "HOME": str(home),
                    "PYTHONPATH": str(ROOT / "src"),
                    "GRABOWSKI_HOST_OPERATOR_ENTRY": str(home / "wrong-entry.json" if wrong_override else installed),
                }
            )
            if commonserver and not wrong_override:
                environment.pop("GRABOWSKI_HOST_OPERATOR_ENTRY", None)
            completed = subprocess.run(
                [sys.executable, "-c", code],
                cwd=ROOT,
                env=environment,
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(
                completed.returncode,
                0,
                msg=completed.stdout + completed.stderr,
            )
            return json.loads(completed.stdout)

    def test_host_capability_resolver_resolves_transcription_without_model_pinning(self) -> None:
        result = self._run_host_capability_resolution(intent="transcription")
        self.assertEqual(result["status"], "resolved")
        self.assertNotIn("discovery", result)
        self.assertEqual(result["authority"], "heim_pc_asr_open_engine")
        self.assertEqual(result["authority_kind"], "capability_locator_only")
        self.assertEqual(result["matching"]["locator_id"], "audioTranscription")
        self.assertEqual(result["policy_resolution"], "read_at_execution_time")
        self.assertIs(result["locator"]["consumerEnginePinningAllowed"], False)
        self.assertIs(result["locator"]["cloudOrMeteredUseAuthorizedByLocator"], False)
        self.assertTrue(result["contract_identity"]["matches"])
        self.assertEqual(
            result["contract_identity"]["installed"]["sha256"],
            result["contract_identity"]["canonical"]["sha256"],
        )
        self.assertTrue(Path(result["resolved_locator"]["policy"]).is_absolute())
        # The fixture home is random and may itself contain a model name.
        # Strip only its known path prefix, not any semantic locator fields.
        fixture_home = Path(result["contract_identity"]["canonical"]["path"]).parents[3]
        rendered = json.dumps(result, ensure_ascii=False).replace(
            json.dumps(str(fixture_home), ensure_ascii=False)[1:-1] + "/", "${home}/"
        ).lower()
        for engine_name in ("faster-whisper", "qwen", "parakeet"):
            self.assertNotIn(engine_name, rendered)

    def test_host_capability_resolver_blocks_installed_projection_drift(self) -> None:
        result = self._run_host_capability_resolution(
            intent="transcription",
            drift_canonical=True,
        )
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["error"]["code"], "installed_projection_drift")

    def test_host_capability_resolver_accepts_exact_origin_main_blob_on_stale_checkout(self) -> None:
        result = self._run_host_capability_resolution(
            intent="transcription", drift_canonical=True, git_main_blob=True,
        )
        self.assertEqual(result["status"], "resolved")
        identity = result["contract_identity"]
        self.assertTrue(identity["matches"])
        self.assertTrue(identity["working_tree_drift"])
        self.assertEqual(identity["canonical"]["source"], "local_origin_main_blob")
        self.assertEqual(identity["canonical"]["sha256"], identity["installed"]["sha256"])

    def test_host_capability_resolver_rejects_tampered_installed_copy_despite_main_blob(self) -> None:
        result = self._run_host_capability_resolution(
            intent="transcription", drift_canonical=True,
            git_main_blob=True, tamper_installed=True,
        )
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["error"]["code"], "installed_projection_drift")

    def test_host_capability_resolver_returns_not_found_without_guessing(self) -> None:
        result = self._run_host_capability_resolution(intent="nonexistent.intent")
        self.assertEqual(result["status"], "not_found")
        self.assertEqual(result["matching"]["match_count"], 0)
        self.assertNotIn("authority", result)
        self.assertNotIn("locator", result)
        self.assertNotIn("resolved_locator", result)
        self.assertEqual(result["discovery"], {
            "advisory_only": True,
            "candidates": [
                {"intent": intent, "purpose": "Transcribe local audio"}
                for intent in ("asr", "audio.transcribe", "speech_to_text", "transcription")
            ],
            "truncated": False,
        })

    def test_host_discovery_lists_diagnostic_intents_without_private_locator_fields(self) -> None:
        result = self._run_host_capability_resolution(
            intent="diagnostic",
            extra_locator={
                "schemaVersion": 1,
                "intents": ["HOST.Diagnostics", "netdata.diagnostics"],
                "purpose": "Host health and profiling",
                "authority": "fixture_diagnostics",
                "authorityKind": "capability_locator_only",
                "entryArgvPrefix": ["/private/diagnostic"],
                "runbook": "${HOME}/private/runbook.md",
            },
        )
        self.assertEqual(result["status"], "not_found")
        hints = result["discovery"]
        self.assertTrue(hints["advisory_only"])
        self.assertEqual(hints["candidates"], [
            {"intent": "asr", "purpose": "Transcribe local audio"},
            {"intent": "audio.transcribe", "purpose": "Transcribe local audio"},
            {"intent": "host.diagnostics", "purpose": "Host health and profiling"},
            {"intent": "netdata.diagnostics", "purpose": "Host health and profiling"},
            {"intent": "speech_to_text", "purpose": "Transcribe local audio"},
            {"intent": "transcription", "purpose": "Transcribe local audio"},
        ])
        self.assertNotIn("authority", result)
        self.assertNotIn("private", json.dumps(hints))

    def test_host_discovery_bounds_hints_and_omits_invalid_purpose(self) -> None:
        result = self._run_host_capability_resolution(
            intent="diagnostic",
            extra_locator={
                "schemaVersion": 1,
                "intents": [f"probe.{index:02d}" for index in reversed(range(40))],
                "purpose": "x" * 513,
                "authority": "fixture_diagnostics",
                "authorityKind": "capability_locator_only",
            },
        )
        hints = result["discovery"]
        self.assertEqual(result["status"], "not_found")
        self.assertEqual(result["matching"]["available_intent_count"], 44)
        self.assertTrue(hints["truncated"])
        self.assertEqual(len(hints["candidates"]), 32)
        self.assertEqual(hints["candidates"][2], {"intent": "probe.00"})
        self.assertEqual(hints["candidates"][-1], {"intent": "probe.29"})

    def test_host_discovery_never_offers_hints_on_blocked_contract(self) -> None:
        result = self._run_host_capability_resolution(
            intent="diagnostic", drift_canonical=True,
        )
        self.assertEqual(result["status"], "blocked")
        self.assertNotIn("discovery", result)
        self.assertNotIn("authority", result)

    def test_commonserver_host_diagnostics_resolves_bound_native_asset(self) -> None:
        result = self._run_host_capability_resolution(intent="host.diagnostics", commonserver=True)
        self.assertEqual(result["status"], "resolved")
        self.assertEqual(result["authority"], "commonserver_native_diagnostics")
        self.assertEqual(result["authority_kind"], "capability_locator_only")
        self.assertEqual(result["resolved_locator"]["entryArgvPrefix"],
                         ["/usr/bin/iostat", "-y", "-o", "JSON", "-dx", "1", "1"])
        self.assertEqual(result["resolved_locator"]["diagnosticArgv"]["diskIo"],
                         result["resolved_locator"]["entryArgvPrefix"])
        self.assertEqual(result["resolved_locator"]["diagnosticArgv"]["memory"], ["/usr/bin/free", "-b"])
        self.assertEqual(result["contract_identity"]["canonical"]["source"],
                         "native_release_source_snapshot")
        self.assertEqual(result["contract_identity"]["repo_head"], "a" * 40)
        self.assertEqual(result["contract_identity"]["canonical"]["sha256"],
                         result["contract_identity"]["installed"]["sha256"])
        self.assertIn("execution_authority", result["does_not_establish"])

    def test_commonserver_host_diagnostics_rejects_missing_or_tampered_asset(self) -> None:
        for arguments, expected in (
            ({"missing_asset": True}, "installed_contract_missing"),
            ({"missing_snapshot": True}, "canonical_contract_missing"),
            ({"tamper_installed": True}, "installed_projection_drift"),
            ({"drift_canonical": True}, "installed_projection_drift"),
            ({"bad_asset_integrity": True}, "installed_projection_drift"),
            ({"bad_snapshot_integrity": True}, "installed_projection_drift"),
            ({"bad_runtime_binding": True}, "installed_projection_drift"),
            ({"bad_expected_asset_hash": True}, "installed_projection_drift"),
            ({"wrong_source": True}, "contract_invalid"),
            ({"wrong_override": True}, "contract_path_invalid"),
            ({"unbound_release": True}, "commonserver_release_unbound"),
            ({"commonserver_contract": False}, "contract_invalid"),
        ):
            with self.subTest(arguments=arguments):
                result = self._run_host_capability_resolution(
                    intent="host.diagnostics", commonserver=True, **arguments)
                self.assertEqual(result["status"], "blocked")
                self.assertEqual(result["error"]["code"], expected)
                self.assertNotIn("authority", result)
        result = self._run_host_capability_resolution(
            intent="host.diagnostics", commonserver_contract=True)
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["error"]["code"], "contract_invalid")

    def test_commonserver_resolver_does_not_invent_transcription_capability(self) -> None:
        result = self._run_host_capability_resolution(intent="audio.transcribe", commonserver=True)
        self.assertEqual(result["status"], "not_found")
        self.assertNotIn("authority", result)
        intents = [hint["intent"] for hint in result["discovery"]["candidates"]]
        self.assertIn("host.diagnostics", intents)
        self.assertNotIn("audio.transcribe", intents)

    def test_browser_operator_default_is_runtime_bound_and_generated(self) -> None:
        contract = json.loads(
            (ROOT / "config" / "runtime-entrypoint.json").read_text(encoding="utf-8")
        )
        browser = contract["browser_operator_default"]
        self.assertEqual(browser["authority"], "grabowski")
        self.assertEqual(browser["canonical_browser"]["family"], "chrome-stable")
        self.assertEqual(browser["canonical_browser"]["adapter"], "chrome-cdp")
        self.assertEqual(browser["transport"]["primary"], "direct-cdp")
        self.assertEqual(browser["semantic_gateway"]["coverage"], "partial")
        self.assertEqual(
            browser["semantic_gateway"]["tool"],
            "grabowski_browser_worker_semantic",
        )
        self.assertEqual(browser["semantic_gateway"]["operations"], ["observe", "act"])
        self.assertEqual(
            browser["semantic_gateway"]["supported_intents"],
            ["read_state", "navigate", "scroll_into_view", "activate"],
        )
        self.assertEqual(browser["semantic_gateway"]["uncovered_intents"], {})
        self.assertEqual(
            browser["semantic_gateway"]["public_target_contract"],
            "opaque-handles-and-validated-navigation-targets",
        )
        self.assertEqual(
            browser["semantic_gateway"]["implemented_effect_classes"],
            ["read", "local_ui", "network_navigation"],
        )
        self.assertFalse(
            browser["semantic_gateway"]["ambiguous_effect_retry_authorized"]
        )
        self.assertIs(browser["transport"]["loopback_only"], True)
        self.assertEqual(browser["profile"]["default"], "ephemeral")
        self.assertIn("recurring authenticated provider work", browser["decision_rule"])
        self.assertIn("operator_profile", browser["decision_rule"])
        self.assertIn(
            "${HOME}/.local/state/grabowski/browser-profiles",
            browser["decision_rule"],
        )
        self.assertIn("controlled worker restarts", browser["decision_rule"])
        self.assertIn("target_unavailable", browser["decision_rule"])
        self.assertIn("unbounded retry", browser["decision_rule"])
        self.assertEqual(
            browser["profile"]["persistent_profile_policy"],
            "explicit-configured-root-only",
        )
        self.assertIs(browser["human_browser_default"]["preserve"], True)
        self.assertEqual(browser["human_browser_default"]["browser"], "brave")

        context = json.loads(CONTEXT.read_text(encoding="utf-8"))
        self.assertEqual(context["browser_operator_contract"], browser)

        capability = next(
            item
            for item in context["capabilities"]
            if item["tool"] == "grabowski_browser_worker_semantic"
        )
        self.assertEqual(capability["risk_class"], "high")
        self.assertIn("browser-network-navigation", capability["effects"])

        entry = (ROOT / "GRABOWSKI.md").read_text(encoding="utf-8")
        self.assertIn("browser_operator_contract", entry)
        self.assertIn("operator_profile", entry)
        self.assertIn("~/.local/state/grabowski/browser-profiles", entry)
        self.assertIn("reuse that same name", entry)
        runtime = (ROOT / "src" / "grabowski_runtime_extensions.py").read_text(
            encoding="utf-8"
        )
        self.assertIn('"browser_operator_contract": browser_operator_contract', runtime)
        consumer = (ROOT / "src" / "grabowski_consumer_surface.py").read_text(
            encoding="utf-8"
        )
        self.assertIn('CONTEXT_REQUIRED_FIELDS = (', consumer)
        self.assertIn('required=consumer_surface.CONTEXT_REQUIRED_FIELDS', runtime)

    def test_secret_reveal_is_not_read_only_in_generated_contracts(self) -> None:
        catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
        context = json.loads(CONTEXT.read_text(encoding="utf-8"))
        catalog_tool = next(
            item for item in catalog["tools"]
            if item["tool"] == "grabowski_secret_reveal"
        )
        context_tool = next(
            item for item in context["capabilities"]
            if item["tool"] == "grabowski_secret_reveal"
        )
        self.assertIs(catalog_tool["read_only"], False)
        self.assertIs(context_tool["read_only"], False)

    def test_repository_context_points_to_live_context(self) -> None:
        context = json.loads(CONTEXT.read_text(encoding="utf-8"))
        self.assertEqual(context["kind"], "repository-operator-context")
        self.assertIn(
            "grabowski_context",
            context["runtime_contract"]["expected_tools"],
        )
        entry = (ROOT / "GRABOWSKI.md").read_text(encoding="utf-8")
        self.assertIn('grabowski_context(profile="concise")', entry)
        self.assertIn("make context-refresh", entry)
        self.assertIn("make validate", entry)
        self.assertIn("docs/blocked-action-protocol-v0.md", entry)
        self.assertIn("Operator Relay v0", entry)

    def test_operator_relay_protocol_is_in_generated_context(self) -> None:
        context = json.loads(CONTEXT.read_text(encoding="utf-8"))
        protocol = context["operating_protocol"]
        self.assertEqual(protocol["name"], "Operator Relay v0")
        self.assertEqual(
            protocol["doc_path"],
            "docs/blocked-action-protocol-v0.md",
        )
        self.assertEqual(
            protocol["control_loop"],
            [
                "typed_grabowski_tool",
                "grabowski_micro_task",
                "receipt_before_next_step",
            ],
        )
        self.assertEqual(
            protocol["execution_priority"],
            ["chatgpt_operator", "claude", "codex", "antigravity", "opencode", "openhands", "cline"],
        )
        self.assertEqual(
            protocol["coding_agent_priority"],
            ["claude", "codex", "antigravity", "opencode", "openhands", "cline"],
        )
        self.assertEqual(
            protocol["review_and_contrast_agent_priority"],
            ["claude", "grok", "codex", "antigravity", "opencode", "openhands", "cline"],
        )
        self.assertEqual(
            protocol["coding_agent_priority_semantics"],
            "routing_preference_not_authority",
        )
        self.assertEqual(
            protocol["execution_priority_semantics"],
            "routing_preference_not_model_authority",
        )
        self.assertEqual(
            protocol["authority_principle"],
            "model_identity_does_not_grant_authority",
        )
        self.assertEqual(
            protocol["authority_roles"],
            {
                "controller": {
                    "authoritative": True,
                    "may_delegate": True,
                    "owns": [
                        "planning",
                        "integration",
                        "merge",
                        "deployment",
                        "closeout",
                    ],
                },
                "scoped_writer": {
                    "authoritative_within_lane": True,
                    "requires": [
                        "explicit_lane",
                        "resource_scope",
                        "controller_binding",
                    ],
                    "allowed_effects": [
                        "implement",
                        "test",
                        "commit",
                        "push",
                        "pull_request_create_or_update",
                    ],
                    "forbidden_without_controller": [
                        "merge",
                        "deployment",
                        "bureau_terminalization",
                        "closeout",
                    ],
                },
                "reviewer": {
                    "authoritative": False,
                    "mode": "advisory",
                    "read_only": True,
                },
                "observer": {
                    "authoritative": False,
                    "mode": "evidence",
                    "read_only": True,
                },
            },
        )
        self.assertEqual(
            protocol["workspace_execution_model"],
            {
                "default": "controller_direct_or_delegated_scoped_writer",
                "lane_owner": "controller",
                "operator_self_serves_lanes": [
                    "captain",
                    "writer",
                    "tests",
                    "review",
                    "integration",
                    "merge",
                    "deployment",
                    "closeout",
                ],
                "role_evidence_isolated": True,
                "workspace_not_universal": True,
                "direct_operator_for": [
                    "unscoped_or_ambiguous_work",
                    "integration",
                    "merge",
                    "deployment",
                    "closeout",
                    "recovery",
                ],
                "full_workspace_for": [],
                "external_agent_delegation": "role_bound_scoped_writer_reviewer_or_observer",
                "delegation_triggers": [
                    "bounded_implementation_lane",
                    "disjoint_capacity_lane",
                    "independent_review",
                    "security_or_architecture_review",
                    "explicit_contrast_request",
                    "multiple_plausible_implementations_for_comparison",
                ],
                "external_programming_modes": ["scoped_writer", "competitor", "contrast"],
                "max_external_candidates": 2,
                "external_candidate_authority": "role_dependent",
                "external_primary_writer_forbidden": False,
                "external_primary_reviewer_forbidden": True,
                "capacity_fallback_to_external_writer": True,
                "automatic_patch_apply": False,
                "automatic_winner_selection": False,
            },
        )
        self.assertEqual(
            protocol["routing_roles"]["complex_code_task"],
            "controller_or_lane_bound_scoped_writer",
        )
        self.assertIn(
            "blocked_action_protocol",
            context["sources"],
        )
        self.assertEqual(
            protocol["routing_roles"]["patch_file_relay"],
            "operator_patch_relay",
        )
        self.assertIn(
            "automatic_merge",
            protocol["does_not_establish"],
        )
        self.assertEqual(
            protocol["routing_roles"]["repo_state_context"],
            "typed_git_checkout_reads",
        )

    def test_branch_control_is_typed_and_guarded(self) -> None:
        source = (
            ROOT / "src" / "grabowski_runtime_extensions.py"
        ).read_text(encoding="utf-8")
        self.assertIn('name="grabowski_git_branch"', source)
        self.assertIn('"check-ref-format"', source)
        self.assertIn("PROTECTED_BRANCHES", source)
        self.assertIn('operator._require_operator_mutation("git_cli")', source)
        self.assertIn("_append_audit", source)
        self.assertNotIn("shell=True", source)

    def test_runtime_wrapper_preserves_live_module_contract(self) -> None:
        source = (ROOT / "src" / "grabowski_runtime.py").read_text(
            encoding="utf-8"
        )
        self.assertLess(
            source.index("import grabowski_operator_core"),
            source.index("import grabowski_runtime_extensions"),
        )
        self.assertIn("grabowski_operator_core.main()", source)
        contract = json.loads(
            (ROOT / "config" / "runtime-entrypoint.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(contract["module"], "grabowski_operator")

    @staticmethod
    def _runtime_browser_contract_resolver_for_test():
        # Exercise the pure helper without importing the live MCP/DB services.
        import ast
        import stat

        path = ROOT / "src" / "grabowski_runtime_extensions.py"
        source = path.read_text(encoding="utf-8")
        functions = [
            node for node in ast.parse(source).body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_effective_browser_operator_contract"
        ]
        assert len(functions) == 1
        # Exercise the actual worker classifier; filename checks alone would
        # misclassify Chrome Canary or Chrome for Testing.
        worker_path = ROOT / "src" / "grabowski_workers.py"
        worker_functions = [
            node for node in ast.parse(worker_path.read_text(encoding="utf-8")).body
            if isinstance(node, ast.FunctionDef)
            and node.name in {
                "_browser_adapter_policy", "_configured_canonical_chrome",
                "_configured_executables", "_executable",
            }
        ]
        assert len(worker_functions) == 4
        policy_ns = {"Path": Path, "Any": object, "os": os, "stat": stat}
        worker_ast = ast.fix_missing_locations(
            ast.Module(body=worker_functions, type_ignores=[])
        )
        exec(compile(worker_ast, str(worker_path), "exec"), policy_ns)
        from types import ModuleType

        namespace = {"os": os, "Path": Path, "stat": stat, "Any": object}
        program = ast.fix_missing_locations(
            ast.Module(body=functions, type_ignores=[])
        )
        exec(compile(program, str(path), "exec"), namespace)
        # Substitute only module loading, not classifier behavior: the exact
        # worker policy function was compiled above from its real source.
        classifier_module = ModuleType("grabowski_workers")
        classifier_module._configured_canonical_chrome = policy_ns["_configured_canonical_chrome"]

        def resolve(contract):
            with mock.patch.dict(sys.modules, {"grabowski_workers": classifier_module}):
                return namespace["_effective_browser_operator_contract"](contract)

        return resolve

    def test_browser_context_resolves_single_live_allowlisted_chrome(self) -> None:
        resolve = self._runtime_browser_contract_resolver_for_test()
        manifest = {"browser_operator_default": {
            "authority": "grabowski",
            "canonical_browser": {
                "family": "chrome-stable",
                "executable": "/opt/google/chrome/google-chrome",
            },
        }}
        with tempfile.TemporaryDirectory() as directory:
            stable_root = Path(directory) / "chrome"
            stable_root.mkdir()
            binary = stable_root / "chrome"
            binary.write_text("#!/bin/sh\n", encoding="utf-8")
            binary.chmod(0o755)
            with mock.patch.dict(os.environ, {
                "GRABOWSKI_BROWSER_EXECUTABLES": str(binary),
            }):
                effective = resolve(manifest)
        self.assertEqual(effective["canonical_browser"]["executable"], str(binary))
        self.assertEqual(
            manifest["browser_operator_default"]["canonical_browser"]["executable"],
            "/opt/google/chrome/google-chrome",
        )
        self.assertIsNot(effective, manifest["browser_operator_default"])
        self.assertEqual(effective["authority"], "grabowski")
        runtime = (
            ROOT / "src" / "grabowski_runtime_extensions.py"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "browser_operator_contract = _effective_browser_operator_contract(contract)",
            runtime,
        )

    def test_browser_context_rejects_ambiguous_missing_or_foreign_defaults(self) -> None:
        resolve = self._runtime_browser_contract_resolver_for_test()
        original = {"canonical_browser": {
            "family": "chrome-stable",
            "executable": "/opt/google/chrome/google-chrome",
        }}
        manifest = {"browser_operator_default": original}
        with tempfile.TemporaryDirectory() as directory:
            stable_root = Path(directory) / "chrome"
            stable_root.mkdir()
            binary = stable_root / "chrome"
            binary.write_text("#!/bin/sh\n", encoding="utf-8")
            binary.chmod(0o755)
            foreign = Path(directory) / "python3"
            foreign.write_text("#!/bin/sh\n", encoding="utf-8")
            foreign.chmod(0o755)
            other_channels = (
                Path(directory) / "google" / "chrome-nightly" / "chrome",
                Path(directory) / "chrome-for-testing" / "chrome-linux64" / "chrome",
                Path(directory) / "chrome-canary" / "chrome",
                Path(directory) / "chromium" / "chrome",
            )
            for candidate in other_channels:
                candidate.parent.mkdir(parents=True, exist_ok=True)
                candidate.write_text("#!/bin/sh\n", encoding="utf-8")
                candidate.chmod(0o755)
            for value in (
                *(str(candidate) for candidate in other_channels),
                "",
                str(binary) + os.pathsep + str(foreign),
                "chrome",
                str(foreign),
                str(Path(directory) / "missing" / "chrome"),
            ):
                with self.subTest(value=value), mock.patch.dict(os.environ, {
                    "GRABOWSKI_BROWSER_EXECUTABLES": value,
                }):
                    self.assertIs(resolve(manifest), original)
            binary.chmod(0o644)
            with mock.patch.dict(os.environ, {
                "GRABOWSKI_BROWSER_EXECUTABLES": str(binary),
            }):
                self.assertIs(resolve(manifest), original)
        self.assertIsNone(resolve({}))


if __name__ == "__main__":
    unittest.main()
