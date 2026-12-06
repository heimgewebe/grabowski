from __future__ import annotations

import ast
from pathlib import Path
import unittest

import grabowski_grips as grips


PROFILE = "forrest-transcription-post-done-v1"
SECRET_SHA = "a" * 64
RESPONSE_SHA = "b" * 64


def verify_parameters() -> dict:
    return {
        "provider_profile": PROFILE,
        "secret_path": "/secret/provider-key",
        "expected_secret_sha256": SECRET_SHA,
        "expected_state": "isolated",
    }


def apply_parameters() -> dict:
    return {
        "provider_profile": PROFILE,
        "secret_path": "/secret/provider-key",
        "expected_secret_sha256": SECRET_SHA,
        "expected_version_id": "version-1",
        "expected_response_sha256": RESPONSE_SHA,
    }


class N8nGripContractTests(unittest.TestCase):
    def test_surface_publishes_read_and_apply_grips(self) -> None:
        contracts = {item["name"]: item for item in grips.grip_list("operator")["grips"]}
        self.assertEqual("read_only", contracts["n8n-workflow-edge-verify"]["effect"])
        self.assertEqual("mutating", contracts["n8n-workflow-edge-apply"]["effect"])
        apply_contract = contracts["n8n-workflow-edge-apply"]
        self.assertEqual("1.1", apply_contract["version"])
        self.assertIn("provider-post-readback", apply_contract["acceptance_ids"])
        self.assertIn("revision-precondition-bound", apply_contract["acceptance_ids"])
        self.assertIn("provider-prewrite-revalidated", apply_contract["acceptance_ids"])
        self.assertIn("provider-concurrency-contract-explicit", apply_contract["acceptance_ids"])
        self.assertNotIn("revision-cas-bound", apply_contract["acceptance_ids"])
        self.assertNotIn("cas-apply", apply_contract["summary"].casefold())
        self.assertTrue(any("not treated as an atomic external-writer cas boundary" in item.casefold() for item in apply_contract["preconditions"]))

    def test_mcp_composition_root_injects_n8n_dispatcher(self) -> None:
        module = ast.parse(
            (Path(__file__).resolve().parents[1] / "src" / "grabowski_mcp.py").read_text(
                encoding="utf-8"
            )
        )
        functions = {
            node.name: node
            for node in module.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }

        grip_core = functions["_grip_run_core"]
        grip_calls = [
            node
            for node in ast.walk(grip_core)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "grabowski_grips"
            and node.func.attr == "grip_run"
        ]
        # Captain's fixed read-only preparation is not a dynamic provider
        # dispatch. Every other grip call must retain the n8n dispatcher.
        preparations = [
            call for call in grip_calls
            if call.args and isinstance(call.args[0], ast.Constant)
            and call.args[0].value == "captain-settlement-prepare"
        ]
        for call in preparations:
            keywords = {item.arg: item.value for item in call.keywords}
            self.assertIsInstance(keywords["allow_mutation"], ast.Constant)
            self.assertIs(keywords["allow_mutation"].value, False)
        dynamic_calls = [call for call in grip_calls if call not in preparations]
        self.assertEqual(1, len(dynamic_calls))
        grip_keywords = {item.arg: item.value for item in dynamic_calls[0].keywords}
        dispatcher = grip_keywords["n8n_provider_dispatcher"]
        self.assertIsInstance(dispatcher, ast.Name)
        self.assertEqual("_n8n_provider_dispatcher", dispatcher.id)

        provider_dispatcher = functions["_n8n_provider_dispatcher"]
        runtime_calls = [
            node
            for node in ast.walk(provider_dispatcher)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "grabowski_n8n_runtime"
            and node.func.attr == "dispatch"
        ]
        self.assertEqual(1, len(runtime_calls))
        runtime_keywords = {item.arg: item.value for item in runtime_calls[0].keywords}
        for keyword, expected in (
            ("secret_loader", "_n8n_secret_loader"),
            ("apply_recorder", "_n8n_apply_recorder"),
        ):
            value = runtime_keywords[keyword]
            self.assertIsInstance(value, ast.Name)
            self.assertEqual(expected, value.id)

    def test_apply_recorder_never_reresolves_secret_after_provider_effect(self) -> None:
        module = ast.parse(
            (Path(__file__).resolve().parents[1] / "src" / "grabowski_mcp.py").read_text(
                encoding="utf-8"
            )
        )
        functions = {
            node.name: node
            for node in module.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }

        def resolver_calls(function_name: str) -> list[ast.Call]:
            return [
                node
                for node in ast.walk(functions[function_name])
                if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "_resolve_secret_use_source"
            ]

        self.assertEqual(1, len(resolver_calls("_n8n_secret_loader")))
        self.assertEqual([], resolver_calls("_n8n_apply_recorder"))

    def test_verify_uses_fixed_runtime_adapter_and_never_falls_back_to_command_runner(self) -> None:
        called = []

        def command_runner(_cwd, _argv):
            called.append(True)
            raise AssertionError("generic command runner must not be used")

        result = grips.grip_run(
            "n8n-workflow-edge-verify",
            verify_parameters(),
            profile="operator",
            command_runner=command_runner,
        )
        self.assertEqual("failed", result["status"])
        self.assertIn("dispatcher is unavailable", result["output"]["error"])
        self.assertEqual([], called)

    def test_verify_accepts_secret_free_semantic_readback(self) -> None:
        def dispatcher(operation: str, parameters: dict) -> dict:
            self.assertEqual("verify", operation)
            self.assertEqual(PROFILE, parameters["provider_profile"])
            return {
                "ok": True,
                "mode": "verify",
                "providerProfile": PROFILE,
                "providerMutationPerformed": False,
                "observed": {
                    "state": "isolated",
                    "versionId": "version-1",
                    "responseSha256": RESPONSE_SHA,
                    "outgoingCount": 0,
                },
            }

        result = grips.grip_run(
            "n8n-workflow-edge-verify",
            verify_parameters(),
            profile="operator",
            n8n_provider_dispatcher=dispatcher,
        )
        self.assertEqual("passed", result["status"])
        checks = {item["id"]: item["status"] for item in result["receipt"]["checks"]}
        self.assertEqual("pass", checks["provider-readback"])
        self.assertEqual("pass", checks["semantic-state-bound"])
        self.assertEqual("pass", checks["no-provider-mutation"])

    def test_verify_rejects_unknown_fields_before_dispatch(self) -> None:
        called = []
        parameters = verify_parameters()
        parameters["url"] = "https://example.invalid"
        result = grips.grip_run(
            "n8n-workflow-edge-verify",
            parameters,
            profile="operator",
            n8n_provider_dispatcher=lambda *_: called.append(True),
        )
        self.assertEqual("blocked", result["status"])
        self.assertIn("unknown n8n provider grip field", result["output"]["error"])
        self.assertEqual([], called)

    def test_apply_requires_explicit_mutation_permission(self) -> None:
        called = []
        result = grips.grip_run(
            "n8n-workflow-edge-apply",
            apply_parameters(),
            profile="operator",
            allow_mutation=False,
            n8n_provider_dispatcher=lambda *_: called.append(True),
        )
        self.assertEqual("blocked", result["status"])
        self.assertIn("allow_mutation=true", result["output"]["error"])
        self.assertEqual([], called)

    def test_apply_accepts_precondition_bound_prewrite_and_post_readback(self) -> None:
        def dispatcher(operation: str, parameters: dict) -> dict:
            self.assertEqual("apply", operation)
            return {
                "ok": True,
                "mode": "apply",
                "providerProfile": PROFILE,
                "providerMutationPerformed": True,
                "concurrencyContract": "exact-preconditions-revalidated-before-put-no-atomic-provider-cas",
                "effect": {
                    "kind": "n8n-workflow-single-edge-add",
                    "sourceNodeName": "Transcribe Audio (Whisper)",
                    "downstreamNodeName": "AI Agent",
                    "payloadSha256": "c" * 64,
                },
                "pre": {
                    "state": "isolated",
                    "versionId": parameters["expected_version_id"],
                    "responseSha256": parameters["expected_response_sha256"],
                    "outgoingCount": 0,
                },
                "preWrite": {
                    "state": "isolated",
                    "versionId": parameters["expected_version_id"],
                    "responseSha256": parameters["expected_response_sha256"],
                    "outgoingCount": 0,
                },
                "post": {
                    "state": "final",
                    "versionId": "version-2",
                    "responseSha256": "d" * 64,
                    "outgoingCount": 1,
                },
            }

        result = grips.grip_run(
            "n8n-workflow-edge-apply",
            apply_parameters(),
            profile="operator",
            allow_mutation=True,
            n8n_provider_dispatcher=dispatcher,
        )
        self.assertEqual("passed", result["status"])
        checks = {item["id"]: item["status"] for item in result["receipt"]["checks"]}
        self.assertEqual("pass", checks["revision-precondition-bound"])
        self.assertEqual("pass", checks["provider-prewrite-revalidated"])
        self.assertEqual("pass", checks["provider-concurrency-contract-explicit"])
        self.assertEqual("pass", checks["single-edge-only"])
        self.assertEqual("pass", checks["provider-post-readback"])
        self.assertEqual("pass", checks["receipt-bound-effect"])

    def test_apply_fails_closed_if_concurrency_contract_is_missing(self) -> None:
        def dispatcher(_operation: str, parameters: dict) -> dict:
            return {
                "ok": True,
                "providerMutationPerformed": True,
                "effect": {"kind": "n8n-workflow-single-edge-add"},
                "pre": {
                    "state": "isolated",
                    "versionId": parameters["expected_version_id"],
                    "responseSha256": parameters["expected_response_sha256"],
                },
                "preWrite": {
                    "state": "isolated",
                    "versionId": parameters["expected_version_id"],
                    "responseSha256": parameters["expected_response_sha256"],
                },
                "post": {
                    "state": "final",
                    "versionId": "version-2",
                    "responseSha256": "d" * 64,
                },
            }

        result = grips.grip_run(
            "n8n-workflow-edge-apply",
            apply_parameters(),
            profile="operator",
            allow_mutation=True,
            n8n_provider_dispatcher=dispatcher,
        )
        self.assertEqual("failed", result["status"])
        checks = {item["id"]: item["status"] for item in result["receipt"]["checks"]}
        self.assertEqual("fail", checks["provider-concurrency-contract-explicit"])

    def test_apply_fails_closed_if_post_readback_is_not_final(self) -> None:
        def dispatcher(_operation: str, parameters: dict) -> dict:
            return {
                "ok": True,
                "providerMutationPerformed": True,
                "concurrencyContract": "exact-preconditions-revalidated-before-put-no-atomic-provider-cas",
                "effect": {"kind": "n8n-workflow-single-edge-add"},
                "pre": {
                    "state": "isolated",
                    "versionId": parameters["expected_version_id"],
                    "responseSha256": parameters["expected_response_sha256"],
                },
                "preWrite": {
                    "state": "isolated",
                    "versionId": parameters["expected_version_id"],
                    "responseSha256": parameters["expected_response_sha256"],
                },
                "post": {
                    "state": "isolated",
                    "versionId": "version-2",
                    "responseSha256": "d" * 64,
                },
            }

        result = grips.grip_run(
            "n8n-workflow-edge-apply",
            apply_parameters(),
            profile="operator",
            allow_mutation=True,
            n8n_provider_dispatcher=dispatcher,
        )
        self.assertEqual("failed", result["status"])
        self.assertIn("violated its published contract", result["output"]["error"])

    def test_apply_rejects_malformed_revision_hash_before_dispatch(self) -> None:
        called = []
        parameters = apply_parameters()
        parameters["expected_response_sha256"] = "not-a-sha"
        result = grips.grip_run(
            "n8n-workflow-edge-apply",
            parameters,
            profile="operator",
            allow_mutation=True,
            n8n_provider_dispatcher=lambda *_: called.append(True),
        )
        self.assertEqual("blocked", result["status"])
        self.assertIn("lowercase SHA-256", result["output"]["error"])
        self.assertEqual([], called)


if __name__ == "__main__":
    unittest.main()
