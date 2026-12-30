from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import grabowski_coding_agent_router as router  # noqa: E402

CATALOG = ROOT / "config" / "coding-agent-catalog.json"


class SubscriptionAwareRoutingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
        cls.routes = {route["id"]: route for route in cls.catalog["routes"]}

    def test_no_enabled_harness_can_turn_quota_into_purchase_authority(self) -> None:
        for name, pool in self.catalog["quota_pools"].items():
            state = {"pools": {name: {
                "verified_at": router._utc_now().isoformat(), "remaining_ratio": 0.9,
            }}}
            for field in ("payg_fallback_allowed", "automatic_overage", "credits_allowed"):
                with self.subTest(pool=name, field=field):
                    catalog = {"quota_pools": {name: {**pool, field: True}}}
                    allowed, reasons, _, execution = router._pool_gate(
                        name, catalog, state, critical=True,
                    )
                    self.assertFalse(allowed)
                    self.assertFalse(execution)
                    self.assertTrue(reasons)

    def test_free_price_does_not_override_billing_mode(self) -> None:
        name = "openai-agentic"
        pool = self.catalog["quota_pools"][name]
        state = {"pools": {name: {"remaining_ratio": 0.9}}}
        for mode in ("metered-api", "signed-in-account", "unknown", None, "new-mode"):
            with self.subTest(mode=mode):
                catalog = {"quota_pools": {name: {**pool, "cost_mode": mode}}}
                allowed, reasons, _, execution = router._pool_gate(
                    name, catalog, state, critical=False,
                )
                self.assertFalse(allowed)
                self.assertFalse(execution)
                self.assertIn("no verified zero-cost billing mode", reasons)

    def test_existing_free_and_included_pools_keep_their_own_checks(self) -> None:
        for name in ("openai-agentic", "grok-com", "claude-pro", "opencode-free"):
            with self.subTest(pool=name):
                state = {"pools": {name: {
                    "verified_at": router._utc_now().isoformat(), "remaining_ratio": 0.9,
                }}}
                if name in ("openai-agentic", "grok-com"):
                    # Quota is independent from the owner's one-time decision.
                    account = {"account_binding_sha256": "a" * 64}
                    provider = ("codex" if name == "openai-agentic" else "grok")
                    login = {"review_model_inventory": account} if provider == "codex" else account
                    state["catalog"] = {"providers": {provider: login}}
                    denied = router._pool_gate(name, self.catalog, state, critical=False)
                    self.assertFalse(denied[0])
                    self.assertIn("provider did not exclude paid overage", denied[1])
                    self.assertFalse(denied[3])
                    proof = {"status": "excluded", "source": "owner-decision",
                             "observed_at": router._utc_now().isoformat(),
                             "account_binding_sha256": "b" * 64}
                    state["provider_paid_overage"] = {name: proof}
                    mismatch = router._pool_gate(name, self.catalog, state, critical=False)
                    self.assertFalse(mismatch[0])
                    self.assertFalse(mismatch[3])
                    proof.update(account)
                allowed, _, _, execution = router._pool_gate(
                    name, self.catalog, state, critical=False,
                )
                self.assertTrue(allowed and execution)

    def test_subscription_baselines_never_authorize_overage_or_api_payg(self) -> None:
        expected_plans = {
            "openai-agentic": "ChatGPT Pro",
            "claude-pro": "Claude Pro",
            "grok-com": "SuperGrok",
            "antigravity-account": "Google AI subscription",
            "jules-account": "Google AI subscription",
        }
        for pool_id, plan in expected_plans.items():
            with self.subTest(pool=pool_id):
                pool = self.catalog["quota_pools"][pool_id]
                self.assertEqual(pool["cost_mode"], "subscription_included")
                self.assertEqual(pool["plan"], plan)
                self.assertEqual(pool["marginal_cost_usd"], 0)
                self.assertFalse(pool["payg_fallback_allowed"])
                self.assertFalse(pool["credits_allowed"])
                self.assertFalse(pool["automatic_overage"])
                self.assertEqual(pool["overage_action"], "block_and_surface")

    def test_openai_agentic_concurrency_is_a_proven_floor_not_provider_ceiling(self) -> None:
        pool = self.catalog["quota_pools"]["openai-agentic"]
        self.assertEqual(pool["max_concurrency"], 3)
        self.assertIn("three-concurrent-luna-low-task-smoke-2026-09-13", pool["plan_evidence"])
        self.assertIn("operating floor of 3 only", pool["note"])
        self.assertIn("does not claim exact provider concurrency or quota", pool["note"])
        self.assertIn("exact-provider-quota", self.catalog["nonclaims"])

    def test_supergrok_pool_requires_exact_oidc_entitlement_claim(self) -> None:
        contract = self.catalog["quota_pools"]["grok-com"]["entitlement_contract"]
        self.assertEqual(
            contract,
            {
                "kind": "grok_oidc_tier_claim_v1",
                "issuer": "https://auth.x.ai",
                "principal_type": "User",
                "tier_code": 1,
                "plan": "SuperGrok",
            },
        )

    def test_provider_specific_paid_surfaces_are_explicitly_excluded(self) -> None:
        expected = {
            "openai-agentic": {"openai-api", "purchased-codex-credits"},
            "claude-pro": {"anthropic-api", "usage-credits"},
            "grok-com": {"xai-api", "extra-usage-credits", "pay-as-you-go-overage"},
            "antigravity-account": {
                "vertex-ai-api",
                "google-ai-studio-api",
                "purchased-ai-credits",
            },
        }
        for pool_id, excluded in expected.items():
            with self.subTest(pool=pool_id):
                self.assertEqual(
                    set(self.catalog["quota_pools"][pool_id]["excluded_cost_surfaces"]),
                    excluded,
                )

    def test_subscription_policy_is_quality_first_without_provider_balancing(self) -> None:
        policy = self.catalog["policy"]["subscription_routing_policy"]
        self.assertTrue(policy["baseline_quota_only"])
        self.assertEqual(policy["automatic_overage"], "forbidden")
        self.assertEqual(policy["quota_exhaustion_action"], "block_and_surface")
        self.assertFalse(policy["traffic_balancing_by_provider"])
        self.assertEqual(
            policy["route_selection"],
            "quality_and_task_fit_within_remaining_subscription_baselines",
        )

    def test_live_verified_and_retired_model_availability_is_explicit(self) -> None:
        # Recent CLI inventory evidence must not post-date the catalog snapshot.
        self.assertGreaterEqual(self.catalog["observed_at"], "2026-10-21")
        models = self.catalog["models"]
        self.assertEqual(models["claude-opus-5"]["availability"], "live-verified-via-claude-pro")
        self.assertEqual(
            models["claude-opus-5.5"]["availability"],
            "live-verified-via-claude-pro",
        )
        self.assertEqual(models["claude-sonnet-5"]["availability"], "live-verified-via-claude-pro")
        self.assertEqual(models["gemini-3.1-pro"]["availability"], "route-stale-disabled")
        self.assertEqual(models["gpt-5.6-sol"]["availability"], "live-verified-via-chatgpt-pro")
        self.assertEqual(models["grok-4.6"]["availability"], "live-verified-via-supergrok")
        self.assertEqual(models["gemini-3.6-flash"]["availability"], "route-stale-disabled")
        self.assertEqual(models["claude-opus-4.8"]["availability"], "compatibility-only-superseded")

    def test_astra_is_attested_frontier_contrast_without_promotion(self) -> None:
        model = self.catalog["models"]["gpt-6-astra"]
        self.assertEqual(model["availability"], "live-verified-via-chatgpt-pro")
        self.assertEqual(model["provider_family"], "openai")
        self.assertEqual(model["quality_prior_class"], "S")
        self.assertIn("gpt-6-astra", self.catalog["policy"]["quality_classes"]["S"]["models"])

        routes = [route for route in self.catalog["routes"] if route.get("model") == "gpt-6-astra"]
        self.assertEqual({route["id"] for route in routes}, {"codex-astra-high", "codex-astra-review-high", "codex-astra-xhigh"})
        self.assertEqual({route["effort"] for route in routes}, {"high", "xhigh"})
        self.assertTrue(self.routes["codex-astra-high"]["contrast_only"])
        self.assertTrue(self.routes["codex-astra-xhigh"]["contrast_only"])
        self.assertTrue(self.routes["codex-astra-review-high"]["review_only"])
        self.assertEqual(self.routes["codex-astra-high"]["quota_pools"], ["openai-agentic"])
        self.assertTrue(self.routes["codex-astra-xhigh"]["escalation_only"])
        self.assertGreater(
            self.routes["codex-astra-high"]["burn_weight"],
            self.routes["codex-sol-high"]["burn_weight"],
        )

        frontier = self.catalog["policy"]["frontier_model_policy"]
        self.assertEqual(frontier["escalation_route"], "codex-sol-xhigh")
        self.assertEqual(frontier["top_contrast_routes"], ["codex-sol-high"])
        self.assertNotIn("codex-astra-high", frontier["upper_review_or_contrast_routes"])

    def test_fable_is_never_treated_as_claude_pro_baseline(self) -> None:
        self.assertEqual(
            self.catalog["models"]["claude-fable-5"]["availability"],
            "usage-credits-required",
        )
        routes = [route for route in self.catalog["routes"] if route.get("model") == "claude-fable-5"]
        self.assertTrue(routes)
        for route in routes:
            with self.subTest(route=route["id"]):
                self.assertTrue(route["paid_only"])
                self.assertNotIn("--max-budget-usd", route["argv_prefix"])
                if route["enabled"]:
                    self.assertIn("usage-credits-required", route["paid_reason"])
                    self.assertNotIn("disabled_reason", route)

    def test_direct_claude_routes_share_one_subscription_lineage(self) -> None:
        groups = {
            route["independence_group"]
            for route in self.catalog["routes"]
            if route.get("harness") == "claude" and "claude-pro" in route.get("quota_pools", [])
        }
        self.assertEqual(groups, {"anthropic-claude-pro"})

    def test_independent_subscription_review_routes_are_executable_and_advisory(self) -> None:
        expected = {
            "claude-opus-5.5-high": ("claude", "anthropic-claude-pro"),
        }
        for route_id, (harness, group) in expected.items():
            with self.subTest(route=route_id):
                route = self.routes[route_id]
                self.assertTrue(route["enabled"])
                self.assertTrue(route["review_only"])
                self.assertEqual(route["harness"], harness)
                self.assertEqual(route["independence_group"], group)
                self.assertIn("independent-review", route["task_classes"])
                self.assertIn("critical-review", route["task_classes"])

        # Live CLI rejects the configured Pro model, so this precise
        # independent review route is unusable until it is re-verified.
        disabled = self.routes["antigravity-gemini-pro-review-high"]
        self.assertFalse(disabled["enabled"])
        self.assertTrue(disabled["review_only"])
        self.assertEqual(disabled["harness"], "antigravity")
        self.assertEqual(disabled["independence_group"], "google-gemini-pro")
        self.assertIn("independent-review", disabled["task_classes"])
        self.assertIn("critical-review", disabled["task_classes"])
        self.assertIn("never silently downgrade", disabled["disabled_reason"])

    def test_retired_gemini_pro_writer_routes_are_disabled_without_downgrade(self) -> None:
        # Missing exact CLI model IDs cannot be replaced by Gemini Flash or
        # an independent provider while keeping old Pro route provenance.
        for route_id, exact_arg in (
            ("antigravity-gemini-pro-low", "gemini-3.1-pro-low"),
            ("antigravity-gemini-pro-high", "gemini-3.1-pro-high"),
        ):
            route = self.routes[route_id]
            with self.subTest(route_id=route_id):
                self.assertFalse(route["enabled"])
                self.assertEqual("antigravity", route["harness"])
                self.assertEqual("gemini-3.1-pro", route["model"])
                self.assertEqual(["agy", "--model", exact_arg], route["argv_prefix"])
                self.assertEqual("google-gemini-pro", route["independence_group"])
                self.assertIn("never silently downgrade", route["disabled_reason"])

    def test_retired_gemini_flash_routes_are_disabled_without_model_alias_substitution(self) -> None:
        for suffix in ("low", "medium", "high"):
            route = self.routes["antigravity-gemini-flash-" + suffix]
            with self.subTest(suffix=suffix):
                self.assertFalse(route["enabled"])
                self.assertEqual(route["harness"], "antigravity")
                self.assertEqual(route["model"], "gemini-3.6-flash")
                self.assertEqual(route["argv_prefix"], ["agy", "--model", "gemini-3.6-flash-" + suffix])
                self.assertEqual(route["independence_group"], "google-gemini-flash")
                self.assertIn("never silently downgrade", route["disabled_reason"])
                self.assertIn("unauthenticated", route["disabled_reason"])

    def test_opus_has_separate_escalation_writer_and_review_route(self) -> None:
        writer = self.routes["claude-opus-5.5-writer-high"]
        reviewer = self.routes["claude-opus-5.5-high"]
        self.assertTrue(writer["enabled"])
        self.assertTrue(writer["escalation_only"])
        self.assertFalse(writer.get("review_only", False))
        self.assertEqual(writer["quota_pools"], ["claude-pro"])
        self.assertEqual(writer["independence_group"], reviewer["independence_group"])
        self.assertEqual(
            writer["task_classes"],
            ["architecture", "complex-patch", "deep-debug", "migration"],
        )
        self.assertEqual(writer["argv_prefix"][-2:], ["--permission-mode", "acceptEdits"])
        self.assertTrue(reviewer["review_only"])
        self.assertEqual(reviewer["argv_prefix"][-2:], ["--permission-mode", "plan"])

    def test_superseded_opus_5_routes_are_disabled_and_exact_model_pinned(self) -> None:
        writer = self.routes["claude-opus-5-writer-high"]
        reviewer = self.routes["claude-opus-5-high"]
        self.assertFalse(writer["enabled"])
        self.assertFalse(reviewer["enabled"])
        self.assertEqual(writer["argv_prefix"][1:3], ["--model", "claude-opus-5"])
        self.assertEqual(reviewer["argv_prefix"][1:3], ["--model", "claude-opus-5"])
        self.assertIn("Superseded", writer["disabled_reason"])
        self.assertIn("Superseded", reviewer["disabled_reason"])
        self.assertIn("claude-opus-5.5", self.catalog["quota_pools"]["claude-pro"]["included_models_live_verified"])

    def test_frontier_policy_keeps_grok_reviewer_roles_with_dynamic_entitlement(self) -> None:
        frontier = self.catalog["policy"]["frontier_model_policy"]
        self.assertEqual(frontier["escalation_route"], "codex-sol-xhigh")
        self.assertEqual(frontier["top_contrast_routes"], ["codex-sol-high"])
        self.assertIn("codex-astra-review-high", frontier["upper_review_or_contrast_routes"])
        self.assertNotIn("claude-opus-5.5-writer-high", frontier["upper_review_or_contrast_routes"])
        self.assertNotIn("antigravity-gemini-pro-review-high", frontier["upper_review_or_contrast_routes"])
        for review_id in frontier["upper_review_or_contrast_routes"]:
            self.assertTrue(self.routes[review_id]["enabled"], review_id)
        for route_id, route in self.routes.items():
            if route.get("harness") == "grok" and route.get("review_only"):
                self.assertIn(route_id, frontier["upper_review_or_contrast_routes"])
        grok = self.catalog["quota_pools"]["grok-com"]
        self.assertNotIn("owner_enabled", grok)
        self.assertNotIn("blocked_reason", grok)

    def test_codex_has_separate_review_route_without_weakening_contrast_routes(self) -> None:
        routes = [route for route in self.catalog["routes"] if route.get("harness") == "codex"]
        self.assertTrue(routes)

        spark = self.routes["codex-spark-low"]
        self.assertFalse(spark.get("contrast_only", False))
        self.assertFalse(spark.get("review_only", False))
        self.assertEqual(["openai-codex-spark"], spark["quota_pools"])
        self.assertEqual(["mechanical", "triage", "docs", "tests"], spark["task_classes"])

        reviewer = self.routes["codex-astra-review-high"]
        self.assertTrue(reviewer["enabled"])
        self.assertTrue(reviewer["review_only"])
        self.assertFalse(reviewer.get("contrast_only", False))
        self.assertTrue(reviewer["critical_eligible"])
        self.assertEqual("gpt-6-astra", reviewer["model"])
        self.assertEqual("openai-gpt-6", reviewer["independence_group"])
        self.assertEqual(
            ["--sandbox", "read-only", "--ask-for-approval", "never"],
            reviewer["argv_prefix"][-4:],
        )
        self.assertEqual(["openai-agentic"], reviewer["quota_pools"])
        self.assertEqual(
            ["independent-review", "critical-review", "security-review"],
            reviewer["task_classes"],
        )

        current = self.routes["codex-sol-v62-review-high"]
        self.assertTrue(current["enabled"])
        self.assertTrue(current["review_only"])
        self.assertFalse(current.get("contrast_only", False))
        self.assertTrue(current["critical_eligible"])
        self.assertTrue(current["requires_live_model_inventory"])
        self.assertEqual("gpt-6.2-sol", current["model"])
        self.assertEqual("openai-gpt-6.2", current["independence_group"])
        self.assertEqual(reviewer["argv_prefix"][-4:], current["argv_prefix"][-4:])
        self.assertEqual(reviewer["quota_pools"], current["quota_pools"])
        self.assertEqual(reviewer["task_classes"], current["task_classes"])

        newest = self.routes["codex-astra-v63-review-high"]
        self.assertTrue(newest["review_only"])
        self.assertTrue(newest["requires_live_model_inventory"])
        self.assertFalse(newest.get("contrast_only", False))
        self.assertEqual(reviewer["argv_prefix"][-4:], newest["argv_prefix"][-4:])
        self.assertEqual(reviewer["quota_pools"], newest["quota_pools"])
        self.assertEqual(reviewer["task_classes"], newest["task_classes"])

        contrast_routes = [
            route
            for route in routes
            if route["id"] not in {
                "codex-spark-low", "codex-sol-review-high", "codex-astra-review-high",
                "codex-sol-v62-review-high", "codex-astra-v63-review-high",
            }
        ]
        self.assertTrue(contrast_routes)
        self.assertTrue(
            all(route.get("contrast_only") is True for route in contrast_routes)
        )

    def test_contrast_only_route_cannot_be_automatic_authoritative_writer(self) -> None:
        contrast = {
            "route_role": "scoped-writer",
            "contrast_only": True,
            "execution_eligible_if_separately_authorized": True,
        }
        writer = {
            "route_role": "scoped-writer",
            "contrast_only": False,
            "execution_eligible_if_separately_authorized": True,
        }
        quota_blocked = {
            "route_role": "scoped-writer",
            "contrast_only": False,
            "execution_eligible_if_separately_authorized": False,
        }

        self.assertIn(
            "contrast-only route is advisory",
            router._automatic_scoped_writer_exclusion_reason(contrast),
        )
        self.assertIsNone(router._automatic_scoped_writer_exclusion_reason(writer))
        self.assertIn(
            "quota state permits advisory use only",
            router._automatic_scoped_writer_exclusion_reason(quota_blocked),
        )

    def test_runtime_command_prefixes_do_not_duplicate_runner_owned_flags(self) -> None:
        self.assertEqual(
            self.routes["claude-opus-5.5-writer-high"]["argv_prefix"],
            [
                "claude",
                "--model",
                "claude-opus-5-5",
                "--effort",
                "high",
                "--permission-mode",
                "acceptEdits",
            ],
        )
        self.assertEqual(
            self.routes["claude-opus-5.5-high"]["argv_prefix"],
            [
                "claude",
                "--model",
                "claude-opus-5-5",
                "--effort",
                "high",
                "--permission-mode",
                "plan",
            ],
        )
        self.assertEqual(
            self.routes["antigravity-gemini-pro-review-high"]["argv_prefix"],
            ["agy", "--model", "gemini-3.1-pro-high"],
        )
        for model in ("grok-4.6", "grok-4.7"):
            with self.subTest(model=model):
                prefix = self.routes[f"{model}-review-high"]["argv_prefix"]
                self.assertEqual(prefix, ["grok", "--model", model, "-p"])
                # One single-turn marker; the role runner must not append a second flag.
                self.assertEqual(prefix.count("-p"), 1)


if __name__ == "__main__":
    unittest.main()
