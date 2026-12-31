from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import grabowski_coding_agent_router as router  # noqa: E402
import grabowski_current_work as current_work  # noqa: E402


class CodingAgentRouterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.catalog_path = self.root / "catalog.json"
        self.state_path = self.root / "state.json"
        self.claude_auth_root = self.root / "claude-auth"
        self.claude_auth_root.mkdir(mode=0o700)
        self.claude_credential = self.claude_auth_root / ".credentials.json"
        self.claude_credential.write_bytes(b'{"fixture":"credential"}\n')
        self.claude_credential.chmod(0o600)
        self.catalog = json.loads(
            (ROOT / "config" / "coding-agent-catalog.json").read_text(encoding="utf-8")
        )
        self.catalog_path.write_text(
            json.dumps(self.catalog, sort_keys=True, indent=2) + "\n", encoding="utf-8"
        )
        self.grok_auth_identity = mock.patch.object(
            router, "_grok_auth_file_identity", return_value="a" * 64
        )
        self.grok_auth_identity_mock = self.grok_auth_identity.start()
        self.state = self._fresh_state()
        self._write_state()
        self.environment = mock.patch.dict(
            os.environ,
            {
                router.CATALOG_ENV: str(self.catalog_path),
                router.CATALOG_OVERRIDE_ENV: "1",
                router.STATE_ENV: str(self.state_path),
                router.CLAUDE_AUTH_ROOT_ENV: str(self.claude_auth_root),
            },
            clear=False,
        )
        self.environment.start()
        self.physical_occupancy = mock.patch.object(
            router,
            "_physical_pool_occupancy",
            return_value={
                "status": "current",
                "tracked_provider_pools": sorted(
                    current_work.PHYSICAL_CODING_AGENT_PROVIDER_POOLS
                ),
                "provider_pool_sessions": {},
                "provider_pool_lifecycle_sessions": {},
                "lifecycle_counts": {
                    "active": 0,
                    "protected": 0,
                    "unbound": 0,
                    "infrastructure": 0,
                },
                "strong_identity_count": 0,
                "identity_partial_count": 0,
            },
        )
        self.physical_occupancy.start()
        self.launch_environment = mock.patch.object(
            router.operator, "_run",
            return_value={"returncode": 0, "stdout": "HOME=/home/fixture\nLANG=C\n"},
        )
        self.launch_environment_mock = self.launch_environment.start()
        self.managed_settings = mock.patch.object(
            router, "CLAUDE_MANAGED_SETTINGS_ROOT", self.root / "managed")
        self.managed_settings.start()
        # By default the login that runs now is the probed one.
        self.current_login = mock.patch(
            "grabowski_coding_agent_router_cli.claude_current_auth",
            side_effect=lambda *, review: self.state["catalog"]["providers"]["claude"]["auth"])
        self.current_login_mock = self.current_login.start()

    def tearDown(self) -> None:
        self.current_login.stop()
        self.managed_settings.stop()
        self.launch_environment.stop()
        self.physical_occupancy.stop()
        self.environment.stop()
        self.grok_auth_identity.stop()
        self.temporary.cleanup()

    CLAUDE_LOGIN = "d" * 64

    def _probe_claude_login(self, binding: str = CLAUDE_LOGIN) -> None:
        self.state["catalog"]["providers"]["claude"]["review_model_inventory"] = {
            "status": "observed", "account_binding_sha256": binding,
            "inventory_observed_at": datetime.now(timezone.utc).isoformat(),
            "inventory_reused": False,
            "models": {
                model: ["low", "medium", "high"]
                for model in ("claude-opus-5-5", "claude-sonnet-5-5")
            },
        }

    def _store_claude_event(self, observation: dict) -> None:
        pool = {key: observation[key] for key in ("status", "remaining_ratio", "reset_at")
                if observation[key] is not None}
        pool["verified_at"] = pool["updated_at"] = observation["observed_at"]
        self.state["pools"][observation["pool"]] = pool
        self.state.setdefault("provider_quota_observations", {})[observation["pool"]] = observation

    def _measure_claude(self) -> None:
        """Seed a proven provider event; a bare ratio no longer admits Claude."""
        now = datetime.now(timezone.utc)
        window = {"utilization": 0.1, "resetsAt": int(now.timestamp()) + 9000}
        self._probe_claude_login()
        self._store_claude_event(router.project_claude_rate_limit(
            {"status": "allowed", "overageStatus": "rejected", "isUsingOverage": False,
             "unifiedWindows": {"five_hour": window, "seven_day": window}},
            surface="claude-code", model="claude-opus-5-5", session_id="s-1",
            observed_at=now, execution_verified=True, account_binding_sha256=self.CLAUDE_LOGIN,
        ))

    def _fresh_state(self) -> dict:
        routes = self.catalog["routes"]
        agy_models: list[str] = []
        agy_model_args: list[str] = []
        grok_models: list[str] = []
        for route in routes:
            argv = route.get("argv_prefix", [])
            for index, item in enumerate(argv[:-1]):
                if item == "--model":
                    model = argv[index + 1]
                    if route["harness"] == "antigravity":
                        agy_models.append(route["model"])
                        agy_model_args.append(model)
                    elif route["harness"] == "grok":
                        grok_models.append(model)
        observed = datetime.now(timezone.utc).replace(microsecond=0)
        timestamp = observed.isoformat().replace("+00:00", "Z")
        return {
            "schema_version": 2,
            "updated_at": timestamp,
            "provider_paid_overage": {
                pool: {"source": "owner-decision", "status": "excluded",
                       "observed_at": timestamp, "account_binding_sha256": binding}
                for pool, binding in (("grok-com", "a" * 64), ("openai-agentic", "b" * 64))
            },
            "catalog_sha256": router._canonical_sha256(self.catalog),
            "catalog": {
                "schema_version": 2,
                "observed_at": timestamp,
                "harnesses": {
                    harness: {"available": True}
                    for harness in self.catalog["harnesses"]
                },
                "providers": {
                    "codex": {
                        "review_model_inventory": {"account_binding_sha256": "b" * 64},
                        "models": [
                            route["model"]
                            for route in routes
                            if route["harness"] == "codex"
                        ]
                    },
                    "claude": {
                        "auth": {
                            "logged_in": True,
                            "auth_method": "claude.ai",
                            "subscription_type": "pro",
                            "usage_credits_off_confirmed": True,
                        },
                        "models": [
                            "claude-fable-5",
                            "claude-opus-5",
                            "claude-sonnet-5",
                        ],
                    },
                    "antigravity": {
                        "authenticated": True,
                        "models": sorted(set(agy_models)),
                        "model_args": sorted(set(agy_model_args)),
                    },
                    "grok": {
                        "account_binding_sha256": "a" * 64,
                        "logged_in": True,
                        "auth_file_identity_sha256": router._grok_auth_file_identity(),
                        "models": sorted(set(grok_models)),
                    },
                    "opencode": {
                        "free_model_verified": True,
                        "models": [
                            "opencode/deepseek-v4-flash-free",
                            "openrouter/stealth/ox-alpha",
                        ],
                    },
                    "openrouter": {
                        "available": True,
                        "model_id": "stealth/ox-alpha",
                        "price_source": "public-models-api",
                        "zero_price_verified": True,
                        "pricing_status": "zero",
                    },
                    "jules": {"authenticated": True},
                    "cline": {"config": {"free_entitlement_verified": False}},
                    "ollama": {
                        "models": [
                            "qwen2.5-coder:14b",
                            "qwen2.5-coder-32k:7b",
                            "qwen2.5-coder:7b",
                            "llama3:8b",
                        ]
                    },
                },
                "verified_quota_pools": [
                    "grok-com",
                    "jules-account",
                    "opencode-free",
                    "openrouter-ox-alpha-preview",
                ],
            },
            "pools": {
                "grok-com": {"verified_at": timestamp},
                "jules-account": {"verified_at": timestamp},
                "opencode-free": {"verified_at": timestamp},
                "openrouter-ox-alpha-preview": {"verified_at": timestamp},
            },
            "routes": {},
            "history": {
                "model_access_probes": {"claude-fable-5": {"runs": 99, "successes": 99}}
            },
        }

    def test_owner_cost_exclusion_is_not_inferred_from_an_empty_pool(self):
        for pool, other in (("grok-com", "openai-agentic"), ("openai-agentic", "grok-com")):
            for changed in (None, {}, {"status": "excluded"}, {"status": "possible"},
                            {"account_binding_sha256": "c" * 64}, {"source": "quota"}):
                state = self._fresh_state()
                records = state["provider_paid_overage"]
                if changed is None:
                    records.pop(pool)
                elif changed in ({}, {"status": "excluded"}):
                    records[pool] = changed
                else:
                    records[pool].update(changed)
                self.assertTrue(router._paid_overage_possible(pool, state))
                self.assertFalse(router._paid_overage_possible(other, state))

    def _write_state(self) -> None:
        self.state_path.write_text(
            json.dumps(self.state, sort_keys=True, indent=2) + "\n", encoding="utf-8"
        )

    def test_codex_successors_are_pinned_to_inventory_and_existing_roles(self) -> None:
        provider = self.state["catalog"]["providers"]["codex"]
        versions = {"gpt-6.3-astra", "gpt-6.1-terra", "gpt-6-luna"}
        routes = [r for r in self.catalog["routes"] if r["model"] in versions]
        self.assertEqual(len(routes), 7)
        inventory = {"account_binding_sha256": "b" * 64, "status": "observed",
                     "inventory_observed_at": self.state["catalog"]["observed_at"], "remote_usage_authenticated": True,
                     "models": {name: ["low", "medium", "high", "xhigh"] for name in versions}}
        for r in routes:
            with self.subTest(route=r["id"]):
                provider.pop("review_model_inventory", None)
                self.assertFalse(router._route_available(r, self.catalog, self.state)[0])
                provider["review_model_inventory"] = inventory
                self.assertTrue(router._route_available(r, self.catalog, self.state)[0])
                self.assertIn(r["model"], r["argv_prefix"])
                self.assertTrue(r.get("contrast_only") or r.get("review_only"))
                self.assertFalse(r.get("paid_only"))
                with mock.patch.dict(inventory["models"], {r["model"]: []}):
                    self.assertFalse(router._route_available(r, self.catalog, self.state)[0])
                with mock.patch.dict(inventory, remote_usage_authenticated=False):
                    self.assertFalse(router._route_available(r, self.catalog, self.state)[0])
        provider["review_model_inventory"] = inventory
        ranked, _ = router._rank_routes(
            "critical-review", self.catalog, self.state, reviewer=True,
            changed_files=4, duration_minutes=120, novelty="high", risk_flags=[],
            previous_group=None, previous_provider="anthropic", latency_priority=False)
        astra = [r["model"] for r in ranked if r["model"].endswith("-astra")]
        self.assertEqual(astra, ["gpt-6.3-astra"])
        inventory["models"]["gpt-6-astra"] = ["high"]
        ranked, _ = router._rank_routes(
            "critical-review", self.catalog, self.state, reviewer=True,
            changed_files=4, duration_minutes=120, novelty="high", risk_flags=[],
            previous_group=None, previous_provider="anthropic", latency_priority=False)
        astra = [r["model"] for r in ranked if r["model"].endswith("-astra")]
        self.assertEqual(astra, ["gpt-6.3-astra", "gpt-6-astra"])
        self.assertGreater(router._model_revision({"model": "gpt-6.10-astra"}),
                           router._model_revision({"model": "gpt-6.3-astra"}))

    def test_current_codex_sol_routes_require_exact_authenticated_inventory(self) -> None:
        routes = [r for r in self.catalog["routes"] if r["model"] == "gpt-6.2-sol"]
        self.assertEqual(len(routes), 4)
        provider = self.state["catalog"]["providers"]["codex"]
        for route in routes:
            with self.subTest(route=route["id"]):
                self.assertFalse(router._route_available(route, self.catalog, self.state)[0])
        provider["review_model_inventory"] = {
            "status": "observed",
            "remote_usage_authenticated": True,
            "models": {"gpt-6.2-sol": ["medium", "high", "xhigh"]},
        }
        for route in routes:
            with self.subTest(route=route["id"]):
                self.assertTrue(router._route_available(route, self.catalog, self.state)[0])
                self.assertIn("gpt-6.2-sol", route["argv_prefix"])
        provider["review_model_inventory"]["models"]["gpt-6.2-sol"] = ["low"]
        for route in routes:
            self.assertFalse(router._route_available(route, self.catalog, self.state)[0])
        provider["review_model_inventory"]["models"]["gpt-6.2-sol"] = ["medium", "high", "xhigh"]
        provider["review_model_inventory"]["remote_usage_authenticated"] = False
        for route in routes:
            self.assertFalse(router._route_available(route, self.catalog, self.state)[0])

    def test_codex_only_juno_does_not_require_unrelated_grok_auth(self) -> None:
        self.grok_auth_identity_mock.return_value = None
        self.assertFalse(router._state_catalog_fresh(self.state))
        self.assertTrue(router._state_catalog_fresh(
            self.state, require_grok_auth_identity=False
        ))
        codex = router.select_contrast_routes(
            "triage", changed_files=0, duration_minutes=3,
            novelty="low", risk_flags=["private-context", "user_data"],
            latency_priority=True, max_candidates=2, allow_paid=False,
            allowed_harnesses={"codex"},
        )
        self.assertEqual(codex["status"], "recommended")
        self.assertTrue(codex["routes"])
        contract = router.advisory_route_execution_contract(
            codex["routes"][0]["route"], paid_execution_authorized=False
        )
        self.assertEqual(contract["harness"], "codex")
        self.assertFalse(contract["paid_only"])
        for allowed in (None, {"grok"}, {"codex", "grok"}):
            broad = router.select_contrast_routes(
                "triage", allowed_harnesses=allowed
            )
            self.assertEqual(broad["status"], "router-state-stale")
        self.state["catalog"]["observed_at"] = (
            datetime.now(timezone.utc) - timedelta(hours=2)
        ).isoformat()
        self._write_state()
        stale = router.select_contrast_routes(
            "triage", allowed_harnesses={"codex"}
        )
        self.assertEqual(stale["status"], "router-state-stale")

    def test_catalog_freshness_invalidates_on_grok_auth_file_change(self) -> None:
        self.assertTrue(router._state_catalog_fresh(self.state))
        self.grok_auth_identity_mock.return_value = "b" * 64
        self.assertFalse(router._state_catalog_fresh(self.state))

    def test_catalog_freshness_fails_closed_on_unsafe_grok_auth_identity(self) -> None:
        self.assertTrue(router._state_catalog_fresh(self.state))
        self.grok_auth_identity_mock.return_value = None
        self.assertFalse(router._state_catalog_fresh(self.state))

    def test_catalog_freshness_keeps_ineligible_grok_from_staling_other_providers(self) -> None:
        grok = self.state["catalog"]["providers"]["grok"]
        grok.update(
            {
                "authenticated": False,
                "entitlement_verified": False,
                "status": "unsafe-file",
                "auth_file_identity_sha256": None,
                "models": [],
            }
        )
        self.state["catalog"]["verified_quota_pools"].remove("grok-com")
        self.grok_auth_identity_mock.return_value = None
        self.assertTrue(router._state_catalog_fresh(self.state))

    def test_catalog_freshness_rejects_missing_identity_for_eligible_grok(self) -> None:
        grok = self.state["catalog"]["providers"]["grok"]
        grok.update(
            {
                "authenticated": True,
                "entitlement_verified": True,
                "status": "verified",
                "auth_file_identity_sha256": None,
            }
        )
        self.grok_auth_identity_mock.return_value = None
        self.assertFalse(router._state_catalog_fresh(self.state))

    def test_grok_subscription_pool_requires_zero_additional_cost_contract(self) -> None:
        pool = self.catalog["quota_pools"]["grok-com"]
        self.assertEqual(pool["marginal_cost_usd"], 0)
        self.assertFalse(pool["payg_fallback_allowed"])
        self.assertFalse(pool["automatic_overage"])
        self.assertFalse(pool["credits_allowed"])

        allowed, reasons, _penalty, execution_eligible = router._pool_gate(
            "grok-com", self.catalog, self._fresh_state(), critical=False
        )
        self.assertTrue(allowed)
        self.assertTrue(execution_eligible)
        self.assertIn("quota is opaque", reasons)

        unsafe_cases = {
            "owner_enabled": False,
            "cost_mode": "local-compute",
            "payg_fallback_allowed": True,
            "automatic_overage": True,
            "credits_allowed": True,
            "marginal_cost_usd": 0.01,
            "marginal_cost_unknown": None,
        }
        for field, value in unsafe_cases.items():
            with self.subTest(field=field):
                state = self._fresh_state()
                catalog = json.loads(json.dumps(self.catalog))
                target_field = (
                    "marginal_cost_usd" if field == "marginal_cost_unknown" else field
                )
                catalog["quota_pools"]["grok-com"][target_field] = value
                allowed, reasons, _penalty, execution_eligible = router._pool_gate(
                    "grok-com", catalog, state, critical=False
                )
                self.assertFalse(allowed)
                self.assertFalse(execution_eligible)
                self.assertTrue(reasons)

    def test_grok_nominal_usage_telemetry_does_not_grant_paid_authority(self) -> None:
        state = self._fresh_state()
        state["routes"]["grok-4.6-review-high"] = {
            "runs": 1,
            "last_reported_cost_usd": 0.01338648,
        }
        state["provider_paid_overage"] = {"grok-com": {"status": "possible"}}
        allowed, reasons, _penalty, execution_eligible = router._pool_gate(
            "grok-com", self.catalog, state, critical=False
        )
        self.assertFalse(allowed)
        self.assertFalse(execution_eligible)
        self.assertIn("provider did not exclude paid overage", reasons)
        self.assertFalse(
            self.catalog["quota_pools"]["grok-com"]["payg_fallback_allowed"]
        )

    def _route(self, task_class: str, **kwargs: object) -> dict:
        defaults = {
            "changed_files": 20,
            "duration_minutes": 180,
            "novelty": "high",
            "risk_flags": [],
            "latency_priority": False,
            "need_review": True,
        }
        defaults.update(kwargs)
        return router.grabowski_coding_agent_route(task_class, **defaults)

    def test_implicit_user_catalog_does_not_override_deployment_catalog(self) -> None:
        home = self.root / "home"
        stale = home / ".config" / "grabowski" / "coding-agent-catalog.json"
        stale.parent.mkdir(parents=True)
        stale_catalog = json.loads(json.dumps(self.catalog))
        route = next(
            item for item in stale_catalog["routes"] if item["id"] == "claude-fable-5-high"
        )
        route.pop("review_only", None)
        stale.write_text(json.dumps(stale_catalog), encoding="utf-8")
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(Path, "home", return_value=home),
        ):
            self.assertEqual(
                router._catalog_path(),
                ROOT / "config" / "coding-agent-catalog.json",
            )
            health = router.coding_agent_catalog_health()
        self.assertTrue(health["ready"])
        self.assertEqual(health["source"], "deployment_catalog")

    def test_installed_module_resolves_release_scoped_catalog_from_named_venv(self) -> None:
        release = self.root / "release"
        environment = release / "runtime-env"
        catalog = release / "config" / "coding-agent-catalog.json"
        catalog.parent.mkdir(parents=True)
        catalog.write_text(json.dumps(self.catalog), encoding="utf-8")
        module = environment / "lib/python3.10/site-packages/grabowski_coding_agent_router.py"
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(router, "__file__", str(module)),
            mock.patch.object(router.sys, "prefix", str(environment)),
            mock.patch.object(router.sys, "base_prefix", "/usr"),
        ):
            health = router.coding_agent_catalog_health()
        self.assertTrue(health["ready"])
        self.assertEqual(health["source"], "deployment_catalog")
        self.assertEqual(health["path"], str(catalog))

    def test_virtualenv_prefix_does_not_capture_module_outside_prefix(self) -> None:
        environment = self.root / "runtime-env"
        module = self.root / "source" / "src" / "grabowski_coding_agent_router.py"
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(router, "__file__", str(module)),
            mock.patch.object(router.sys, "prefix", str(environment)),
            mock.patch.object(router.sys, "base_prefix", "/usr"),
        ):
            self.assertEqual(
                router._catalog_path(),
                self.root / "source" / "config" / "coding-agent-catalog.json",
            )

    def test_global_prefix_does_not_masquerade_as_release(self) -> None:
        module = Path("/usr/local/lib/python3.10/site-packages/grabowski_coding_agent_router.py")
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(router, "__file__", str(module)),
            mock.patch.object(router.sys, "prefix", "/usr"),
            mock.patch.object(router.sys, "base_prefix", "/usr"),
        ):
            self.assertEqual(
                router._catalog_path(),
                Path("/usr/local/lib/python3.10/config/coding-agent-catalog.json"),
            )

    def test_explicit_invalid_catalog_is_reported_by_health(self) -> None:
        invalid = json.loads(json.dumps(self.catalog))
        route = next(
            item for item in invalid["routes"] if item["id"] == "claude-fable-5-high"
        )
        route.pop("review_only", None)
        self.catalog_path.write_text(json.dumps(invalid), encoding="utf-8")
        health = router.coding_agent_catalog_health()
        self.assertFalse(health["ready"])
        self.assertEqual(health["source"], "environment-override")
        self.assertIn("plan-mode route must be review_only", health["error"])

    def test_remaining_expires_without_changing_catalog_identity(self) -> None:
        before = router.grabowski_coding_agent_catalog()
        now = datetime.now(timezone.utc)
        record = {"status": "available", "remaining_ratio": 0.63,
                  "verified_at": now.isoformat(),
                  "reset_at": (now + timedelta(hours=2)).isoformat()}
        self.state["pools"]["openai-agentic"] = record
        self._write_state()
        fresh = router.grabowski_coding_agent_catalog()
        self.assertEqual(before["validation"]["catalog_sha256"], fresh["validation"]["catalog_sha256"])
        self.assertEqual(fresh["quota_pool_runtime"]["openai-agentic"]["remaining_ratio"], 0.63)
        for key, delta in (("reset_at", -1), ("verified_at", -7200), ("verified_at", 300)):
            self.state["pools"]["openai-agentic"] = {
                **record, key: (now + timedelta(seconds=delta)).isoformat()
            }
            self._write_state()
            pool = router.grabowski_coding_agent_catalog()["quota_pool_runtime"]["openai-agentic"]
            self.assertIsNone(pool["remaining_ratio"])
            self.assertEqual(pool["quota_status"], "unknown")
            self.assertNotIn("remaining_ratio", router._effective_pool("openai-agentic", self.catalog, self.state))

    def test_stale_measurement_retains_active_restrictions_until_their_boundary(self) -> None:
        now = datetime.now(timezone.utc)
        for status, boundary in (("cooldown", "cooldown_until"), ("exhausted", "reset_at")):
            with self.subTest(status=status):
                future = (now + timedelta(hours=1)).isoformat()
                record = {"status": status, "remaining_ratio": 0.9, boundary: future,
                          "verified_at": (now - timedelta(hours=3)).isoformat()}
                self.state["pools"]["openai-agentic"] = record
                self._write_state()
                pool = router.grabowski_coding_agent_catalog()["quota_pool_runtime"]["openai-agentic"]
                self.assertIsNone(pool["remaining_ratio"])
                self.assertEqual(pool["status"], status)
                self.assertEqual(pool[boundary], future)
                self.assertFalse(router._pool_gate("openai-agentic", self.catalog, self.state, critical=False)[0])
                record[boundary] = (now - timedelta(minutes=1)).isoformat()
                self._write_state()
                expired = router.grabowski_coding_agent_catalog()["quota_pool_runtime"]["openai-agentic"]
                self.assertEqual(expired["status"], "unknown")
                self.assertIsNone(expired["remaining_ratio"])

    def test_shared_direct_and_parent_pools_are_not_independent_reserve(self) -> None:
        def route(pool):
            return {"route": pool, "quota_pools": [pool],
                    "execution_eligible_if_separately_authorized": True}
        for a, b in (("claude-pro", "claude-pro"), ("antigravity-claude", "antigravity-gemini")):
            view = router._review_capacity(self.catalog, route(a), [route(b)])
            self.assertFalse(view["has_separate_capacity"])
            self.assertTrue(view["fallbacks"][0]["shared_pools"])
            self.assertIsNone(view["review_received"])
        self.assertTrue(router._review_capacity(
            self.catalog, route("claude-pro"), [route("openai-agentic")]
        )["has_separate_capacity"])

    def test_catalog_route_health_projects_current_native_admission(self) -> None:
        providers = self.state["catalog"]["providers"]
        providers["codex"]["review_model_inventory"] = {
            "account_binding_sha256": "b" * 64,
            "inventory_observed_at": self.state["catalog"]["observed_at"],
            "status": "observed",
            "remote_usage_authenticated": True,
            "models": {"gpt-6.2-sol": ["medium", "high", "xhigh"]},
        }
        providers["claude"]["review_model_inventory"] = {
            "status": "observed",
            "models": {"claude-sonnet-5-5": ["high"]},
            "aliases": {"sonnet": "claude-sonnet-5-5"},
            "qualification_required": [],
            "subscription_entitlement_verified": False,
        }
        self.state["pools"]["openai-agentic"] = {"remaining_ratio": 0.75}
        self._write_state()

        def catalog_routes():
            result = router.grabowski_coding_agent_catalog(include_disabled=True)
            self.assertTrue(result["route_availability_semantics"]["execution_preflight_required"])
            return {r["route"]: r for model in result["models"] for r in model["routes"]}

        selected = catalog_routes()
        for route in ("grok-4.7-review-high", "claude-fable-5-review-high",
                      "antigravity-gemini-pro-review-high"):
            self.assertEqual("unavailable", selected[route]["runtime_admission"]["status"])
        self.assertTrue(selected["codex-sol-v62-review-high"]["enabled"])
        self.assertEqual("available", selected["codex-sol-v62-review-high"]["runtime_admission"]["status"])
        self.assertEqual("available", selected["claude-sonnet-5.5-review-high"]["runtime_admission"]["status"])
        self.assertIn("model access and quota unverified",
                      selected["claude-sonnet-5.5-review-high"]["runtime_admission"]["reason"])

        providers["codex"]["review_model_inventory"] = {
            "account_binding_sha256": "b" * 64,
            "inventory_observed_at": self.state["catalog"]["observed_at"],
            "status": "unavailable", "reason": "remote_quota_exhausted",
        }
        self._write_state()
        selected = catalog_routes()
        self.assertEqual("unavailable", selected["codex-sol-v62-review-high"]["runtime_admission"]["status"])
        self.assertEqual("unavailable", selected["codex-sol-review-high"]["runtime_admission"]["status"])
        self.assertTrue(selected["codex-sol-v62-review-high"]["enabled"])

        self.state["catalog_sha256"] = "0" * 64
        self._write_state()
        selected = catalog_routes()
        self.assertEqual("degraded", selected["codex-sol-v62-review-high"]["runtime_admission"]["status"])
        self.assertEqual("degraded", selected["claude-sonnet-5.5-review-high"]["runtime_admission"]["status"])
        self.state_path.write_text("{invalid", encoding="utf-8")
        selected = catalog_routes()
        self.assertEqual("degraded", selected["claude-sonnet-5.5-review-high"]["runtime_admission"]["status"])

    def test_catalog_credential_commitment_is_nonce_bound_and_opaque(self) -> None:
        first_nonce = bytes.fromhex("11" * 16)
        second_nonce = bytes.fromhex("22" * 16)
        fixed_time = datetime(2026, 9, 6, 4, 0, tzinfo=timezone.utc)
        with (
            mock.patch.object(router.os, "urandom", side_effect=[first_nonce, second_nonce]),
            mock.patch.object(router, "_utc_now", return_value=fixed_time),
        ):
            first = router.grabowski_coding_agent_catalog(include_disabled=True)
            second = router.grabowski_coding_agent_catalog(include_disabled=True)
        first_commitment = first["claude_credential_commitment"]
        second_commitment = second["claude_credential_commitment"]
        raw_digest = hashlib.sha256(self.claude_credential.read_bytes()).hexdigest()
        self.assertEqual(first_commitment["status"], "ready")
        self.assertEqual(first_commitment["nonce"], "11" * 16)
        self.assertEqual(first_commitment["generated_at"], "2026-09-06T04:00:00Z")
        self.assertFalse(first_commitment["credential_digest_public"])
        self.assertNotIn(raw_digest, json.dumps(first_commitment, sort_keys=True))
        self.assertNotEqual(
            first_commitment["commitment_sha256"],
            second_commitment["commitment_sha256"],
        )
        self.assertEqual(first["inventory_sha256"], second["inventory_sha256"])


    def test_catalog_credential_commitment_rejects_symlink(self) -> None:
        target = self.claude_auth_root / "target.json"
        target.write_bytes(self.claude_credential.read_bytes())
        target.chmod(0o600)
        self.claude_credential.unlink()
        self.claude_credential.symlink_to(target)
        commitment = router.grabowski_coding_agent_catalog(include_disabled=True)[
            "claude_credential_commitment"
        ]
        self.assertEqual(commitment["status"], "unavailable")

    def test_catalog_credential_commitment_rejects_foreign_owner_identity(self) -> None:
        with mock.patch.object(router.os, "getuid", return_value=os.getuid() + 1):
            commitment = router.grabowski_coding_agent_catalog(include_disabled=True)[
                "claude_credential_commitment"
            ]
        self.assertEqual(commitment["status"], "unavailable")

    def test_catalog_credential_commitment_rejects_read_identity_race(self) -> None:
        stable = self.claude_credential.stat()
        changed = mock.Mock(
            st_dev=stable.st_dev,
            st_ino=stable.st_ino,
            st_mode=stable.st_mode,
            st_uid=stable.st_uid,
            st_gid=stable.st_gid,
            st_nlink=stable.st_nlink,
            st_size=stable.st_size,
            st_mtime_ns=stable.st_mtime_ns + 1,
        )
        with mock.patch.object(router.os, "fstat", side_effect=[stable, changed]):
            commitment = router._claude_credential_commitment()
        self.assertEqual(commitment["status"], "unavailable")

    def test_catalog_credential_commitment_fails_closed_for_open_mode(self) -> None:
        self.claude_credential.chmod(0o644)
        result = router.grabowski_coding_agent_catalog(include_disabled=True)
        commitment = result["claude_credential_commitment"]
        self.assertEqual(commitment["status"], "unavailable")
        self.assertEqual(
            commitment["reason_code"], "canonical_credential_unavailable_or_invalid"
        )
        self.assertFalse(commitment["credential_digest_public"])

    def test_catalog_declares_correct_quality_and_effort_hierarchy(self) -> None:
        result = router.grabowski_coding_agent_catalog(include_disabled=True)
        self.assertTrue(result["validation"]["valid"])
        policy = result["frontier_model_policy"]
        self.assertEqual(policy["top_contrast_routes"], ["codex-sol-high"])
        self.assertEqual(
            policy["paid_contrast_routes"], ["claude-fable-5-contrast-high"]
        )
        self.assertTrue(
            self.catalog["policy"]["paid_routes_require_explicit_authorization"]
        )
        self.assertTrue(self.catalog["policy"]["zero_marginal_cost_only"])
        self.assertEqual(
            self.catalog["policy"]["zero_marginal_cost_only_scope"],
            "automatic-and-legacy-provider-only-routes",
        )
        self.assertEqual(
            self.catalog["policy"]["explicit_paid_route_exceptions"],
            ["claude-fable-5-contrast-high"],
        )
        direct = result["direct_work_policy"]
        self.assertEqual(direct["canonical_primary"], "grabowski-primary")
        self.assertFalse(direct["direct_implementation_required"])
        self.assertTrue(direct["applies_to_all_implementation_sizes"])
        self.assertFalse(direct["external_primary_writer_forbidden"])
        self.assertTrue(direct["external_primary_reviewer_forbidden"])
        self.assertTrue(direct["capacity_fallback_to_external_writer"])
        self.assertTrue(direct["delegated_scoped_writers_allowed"])
        self.assertEqual(
            direct["external_agent_roles"],
            ["scoped_writer", "reviewer", "observer"],
        )
        self.assertEqual(
            direct["single_mutating_writer_scope"],
            "overlapping-resource-lane",
        )
        self.assertIn("review", direct["operator_owns"])
        self.assertIn("upper_review_or_contrast_routes", policy)
        self.assertNotIn("upper_work_routes", policy)
        self.assertFalse(result["provider_peer_balance"]["enabled"])
        self.assertEqual(result["provider_peer_balance"]["selection_effect"], 0)
        self.assertTrue(result["automatic_execution_authorized"])
        self.assertEqual(
            result["automatic_execution_authorization_scope"],
            "trusted-owner-or-explicit-mandate",
        )
        self.assertTrue(
            self.catalog["policy"]["critical_external_review_target_independent_family"]
        )
        self.assertTrue(
            self.catalog["policy"]["critical_external_review_target_independent_provider"]
        )
        self.assertNotIn(
            "critical_review_requires_independent_family", self.catalog["policy"]
        )
        self.assertNotIn(
            "critical_review_requires_independent_provider", self.catalog["policy"]
        )

        fable_routes = {
            route["route"]: route
            for model in result["models"]
            if model["id"] == "claude-fable-5"
            for route in model["routes"]
        }
        legacy = fable_routes["claude-fable-5-high"]
        self.assertFalse(legacy["enabled"])
        self.assertEqual(legacy["route_role"], "reviewer")
        self.assertFalse(legacy["writer_capable"])
        self.assertTrue(legacy["review_only"])

        retired = fable_routes["claude-fable-5-writer-high"]
        self.assertFalse(retired["enabled"])
        self.assertEqual(retired["route_role"], "scoped-writer")
        self.assertEqual(retired["authority_role"], "scoped_writer")
        self.assertTrue(retired["writer_capable"])
        self.assertTrue(retired["contrast_capable"])

        contrast = fable_routes["claude-fable-5-contrast-high"]
        self.assertTrue(contrast["enabled"])
        self.assertEqual(contrast["route_role"], "scoped-writer")
        self.assertEqual(contrast["authority_role"], "scoped_writer")
        self.assertTrue(contrast["contrast_only"])
        self.assertTrue(contrast["contrast_capable"])
        self.assertTrue(contrast["writer_capable"])
        self.assertFalse(contrast["review_capable"])

        reviewer = fable_routes["claude-fable-5-review-high"]
        self.assertEqual(reviewer["route_role"], "reviewer")
        self.assertFalse(reviewer["writer_capable"])
        self.assertFalse(reviewer["contrast_capable"])
        self.assertTrue(reviewer["review_capable"])
        for model in result["models"]:
            for public_route in model["routes"]:
                if public_route["review_only"]:
                    self.assertFalse(public_route["writer_capable"])
                    self.assertEqual(public_route["authority_role"], "reviewer")
                elif public_route["route"] == "grabowski-primary":
                    self.assertEqual(public_route["authority_role"], "controller")
                    self.assertTrue(public_route["writer_capable"])
                elif public_route["authority_role"] == "observer":
                    self.assertFalse(public_route["writer_capable"])
                else:
                    self.assertEqual(public_route["authority_role"], "scoped_writer")
                    self.assertTrue(public_route["writer_capable"])
                self.assertNotIn("role", public_route)

    def test_direct_first_policy_contract_fails_closed_on_drift(self) -> None:
        cases = [
            (
                lambda catalog: catalog["policy"].pop("direct_work_policy"),
                "direct_work_policy is missing",
            ),
            (
                lambda catalog: catalog["policy"]["direct_work_policy"].__setitem__(
                    "capacity_fallback_to_external_writer", False
                ),
                "capacity_fallback_to_external_writer must be true",
            ),
            (
                lambda catalog: catalog["policy"]["direct_work_policy"].__setitem__(
                    "external_agent_roles", ["writer", "review"]
                ),
                "external_agent_roles",
            ),
            (
                lambda catalog: catalog["policy"]["direct_work_policy"].__setitem__(
                    "external_primary_reviewer_forbidden", False
                ),
                "external_primary_reviewer_forbidden must be true",
            ),
            (
                lambda catalog: catalog["policy"]["direct_work_policy"][
                    "operator_owns"
                ].remove("review"),
                "operator_owns is incomplete",
            ),
            (
                lambda catalog: next(
                    route
                    for route in catalog["routes"]
                    if route["id"] == "grabowski-primary"
                )["task_classes"].remove("migration"),
                "controller route must own every authoritative task class",
            ),
            (
                lambda catalog: catalog["policy"]["frontier_model_policy"].__setitem__(
                    "top_contrast_routes", ["claude-fable-5-review-high"]
                ),
                "top contrast route",
            ),
        ]
        for mutate, message in cases:
            with self.subTest(message=message):
                catalog = json.loads(json.dumps(self.catalog))
                mutate(catalog)
                with self.assertRaisesRegex(router.CodingAgentRouterError, message):
                    router._validate_catalog(catalog)

    def test_fable_writer_and_reviewer_have_separate_permission_modes(self) -> None:
        routes = {route["id"]: route for route in self.catalog["routes"]}
        public = {
            route["route"]: route
            for model in router.grabowski_coding_agent_catalog(include_disabled=True)["models"]
            for route in model["routes"]
        }
        legacy = routes["claude-fable-5-high"]
        retired = routes["claude-fable-5-writer-high"]
        contrast = routes["claude-fable-5-contrast-high"]
        reviewer = routes["claude-fable-5-review-high"]
        self.assertFalse(legacy["enabled"])
        self.assertEqual(public[legacy["id"]]["permission_mode"], "plan")
        self.assertTrue(legacy["review_only"])
        self.assertIn("Compatibility alias", legacy["disabled_reason"])
        self.assertFalse(retired["enabled"])
        self.assertTrue(retired["contrast_only"])
        self.assertEqual(public[retired["id"]]["permission_mode"], "acceptEdits")
        self.assertTrue(contrast["enabled"])
        self.assertIn("--safe-mode", contrast["argv_prefix"])
        self.assertIn("claude-fable-5", contrast["argv_prefix"])
        self.assertEqual(public[contrast["id"]]["permission_mode"], "acceptEdits")
        self.assertTrue(contrast["contrast_only"])
        self.assertEqual(public[reviewer["id"]]["permission_mode"], "plan")
        self.assertTrue(reviewer["review_only"])
        self.assertEqual(
            reviewer["task_classes"],
            ["independent-review", "critical-review", "security-review"],
        )

    def test_permission_mode_projection_accepts_reordered_and_equals_forms(self) -> None:
        catalog = json.loads(json.dumps(self.catalog))
        routes = {route["id"]: route for route in catalog["routes"]}
        routes["claude-fable-5-review-high"]["argv_prefix"] = [
            "claude",
            "--model",
            "claude-fable-5",
            "--permission-mode=plan",
            "-p",
            "--safe-mode",
            "--effort",
            "high",
        ]
        routes["claude-fable-5-writer-high"]["argv_prefix"] = [
            "claude",
            "--model",
            "claude-fable-5",
            "--effort",
            "high",
            "--permission-mode=acceptEdits",
            "-p",
            "--safe-mode",
        ]
        self.catalog_path.write_text(json.dumps(catalog))
        public = {
            route["route"]: route
            for model in router.grabowski_coding_agent_catalog(include_disabled=True)[
                "models"
            ]
            for route in model["routes"]
        }
        self.assertEqual(
            public["claude-fable-5-review-high"]["permission_mode"], "plan"
        )
        self.assertEqual(
            public["claude-fable-5-writer-high"]["permission_mode"], "acceptEdits"
        )

    def test_route_derivations_are_built_once_for_primary_and_review_ranking(
        self,
    ) -> None:
        original = router._route_capabilities
        calls: list[str] = []

        def counted(
            route: dict[str, object],
            catalog: dict[str, object],
            review_task_classes: frozenset[str] | None = None,
        ) -> dict[str, object]:
            calls.append(str(route["id"]))
            return original(route, catalog, review_task_classes)

        with mock.patch.object(router, "_route_capabilities", side_effect=counted):
            result = self._route("complex-patch", need_review=True)

        self.assertEqual(result["decision"], "controller")
        self.assertEqual(result["primary_role"], "controller-integrator")
        self.assertEqual(len(calls), len(self.catalog["routes"]))
        self.assertEqual(set(calls), {route["id"] for route in self.catalog["routes"]})

    def test_permission_mode_validation_fails_closed_for_malformed_argv(self) -> None:
        cases = [
            (None, "invalid argv_prefix"),
            (["claude", ""], "invalid argv_prefix"),
            (["claude", "--permission-mode"], "missing a value"),
            (["claude", "--permission-mode", "-p"], "missing a value"),
            (["claude", "--permission-mode="], "empty value"),
            (
                [
                    "claude",
                    "--permission-mode",
                    "plan",
                    "--approval-mode=acceptEdits",
                ],
                "conflicting permission modes",
            ),
        ]
        for argv_prefix, message in cases:
            with self.subTest(argv_prefix=argv_prefix):
                catalog = json.loads(json.dumps(self.catalog))
                route = next(
                    route
                    for route in catalog["routes"]
                    if route["id"] == "claude-fable-5-review-high"
                )
                route["argv_prefix"] = argv_prefix
                self.catalog_path.write_text(json.dumps(catalog))
                with self.assertRaisesRegex(router.CodingAgentRouterError, message):
                    router.grabowski_coding_agent_catalog(include_disabled=True)

    def test_every_public_plan_route_is_review_only_and_non_writer(self) -> None:
        result = router.grabowski_coding_agent_catalog(include_disabled=True)
        public_routes = {
            route["route"]: route
            for model in result["models"]
            for route in model["routes"]
        }
        plan_routes = [
            route
            for route in public_routes.values()
            if route["permission_mode"] == "plan"
        ]
        self.assertTrue(plan_routes)
        for public in plan_routes:
            with self.subTest(route=public["route"]):
                self.assertTrue(public["review_only"])
                self.assertFalse(public["writer_capable"])
                self.assertTrue(public["review_capable"])

    def test_route_role_contract_rejects_ambiguous_or_mutating_plan_routes(self) -> None:
        invalid_boolean = json.loads(json.dumps(self.catalog))
        invalid_boolean["routes"][1]["contrast_only"] = "true"
        with self.assertRaisesRegex(router.CodingAgentRouterError, "boolean"):
            router._validate_catalog(invalid_boolean)

        retired_writer_flag = json.loads(json.dumps(self.catalog))
        retired_writer_flag["routes"][0]["writer_only"] = True
        with self.assertRaisesRegex(router.CodingAgentRouterError, "writer_only is retired"):
            router._validate_catalog(retired_writer_flag)

        ambiguous = json.loads(json.dumps(self.catalog))
        route = next(
            item for item in ambiguous["routes"]
            if item["id"] == "claude-fable-5-contrast-high"
        )
        route["review_only"] = True
        with self.assertRaisesRegex(router.CodingAgentRouterError, "mutually exclusive"):
            router._validate_catalog(ambiguous)

        contrast_in_plan_mode = json.loads(json.dumps(self.catalog))
        contrast = next(
            item for item in contrast_in_plan_mode["routes"]
            if item["id"] == "claude-fable-5-contrast-high"
        )
        mode_index = contrast["argv_prefix"].index("--permission-mode")
        contrast["argv_prefix"][mode_index + 1] = "plan"
        with self.assertRaisesRegex(router.CodingAgentRouterError, "cannot use plan"):
            router._validate_catalog(contrast_in_plan_mode)

        unmarked_plan_route = json.loads(json.dumps(self.catalog))
        review_route = next(
            item for item in unmarked_plan_route["routes"]
            if item["id"] == "claude-fable-5-review-high"
        )
        del review_route["review_only"]
        with self.assertRaisesRegex(router.CodingAgentRouterError, "must be review_only"):
            router._validate_catalog(unmarked_plan_route)

        contrast_with_review_task = json.loads(json.dumps(self.catalog))
        contrast = next(
            item for item in contrast_with_review_task["routes"]
            if item["id"] == "claude-fable-5-contrast-high"
        )
        contrast["task_classes"].append("independent-review")
        with self.assertRaisesRegex(router.CodingAgentRouterError, "no review tasks"):
            router._validate_catalog(contrast_with_review_task)

        contrast_without_task = json.loads(json.dumps(self.catalog))
        contrast = next(
            item for item in contrast_without_task["routes"]
            if item["id"] == "claude-fable-5-contrast-high"
        )
        contrast["task_classes"] = []
        with self.assertRaisesRegex(router.CodingAgentRouterError, "must have contrast"):
            router._validate_catalog(contrast_without_task)

        reviewer_with_contrast_task = json.loads(json.dumps(self.catalog))
        reviewer = next(
            item for item in reviewer_with_contrast_task["routes"]
            if item["id"] == "claude-fable-5-review-high"
        )
        reviewer["task_classes"].append("complex-patch")
        with self.assertRaisesRegex(router.CodingAgentRouterError, "no contrast tasks"):
            router._validate_catalog(reviewer_with_contrast_task)

        reviewer_without_review_task = json.loads(json.dumps(self.catalog))
        reviewer = next(
            item for item in reviewer_without_review_task["routes"]
            if item["id"] == "claude-fable-5-review-high"
        )
        reviewer["task_classes"] = []
        with self.assertRaisesRegex(router.CodingAgentRouterError, "must have review"):
            router._validate_catalog(reviewer_without_review_task)

        enabled_without_capability = json.loads(json.dumps(self.catalog))
        route = next(
            item for item in enabled_without_capability["routes"]
            if item["id"] == "aider-local-14b"
        )
        route["enabled"] = True
        route["task_classes"] = []
        route.pop("contrast_only", None)
        with self.assertRaisesRegex(router.CodingAgentRouterError, "no scoped-writer, review or contrast capability"):
            router._validate_catalog(enabled_without_capability)

    def test_enabled_codex_reviewer_requires_exact_read_only_sandbox(self) -> None:
        def codex_reviewer(catalog):
            return next(
                item for item in catalog["routes"]
                if item["id"] == "codex-sol-review-high"
            )

        missing = json.loads(json.dumps(self.catalog))
        route = codex_reviewer(missing)
        sandbox_index = route["argv_prefix"].index("--sandbox")
        del route["argv_prefix"][sandbox_index : sandbox_index + 2]
        with self.assertRaisesRegex(
            router.CodingAgentRouterError, "exactly one --sandbox read-only"
        ):
            router._validate_catalog(missing)

        writable = json.loads(json.dumps(self.catalog))
        route = codex_reviewer(writable)
        sandbox_index = route["argv_prefix"].index("--sandbox")
        route["argv_prefix"][sandbox_index + 1] = "workspace-write"
        with self.assertRaisesRegex(
            router.CodingAgentRouterError, "exactly one --sandbox read-only"
        ):
            router._validate_catalog(writable)

        duplicate = json.loads(json.dumps(self.catalog))
        route = codex_reviewer(duplicate)
        route["argv_prefix"].extend(["--sandbox", "read-only"])
        with self.assertRaisesRegex(
            router.CodingAgentRouterError, "exactly one --sandbox read-only"
        ):
            router._validate_catalog(duplicate)

    def test_sonnet_alias_is_resolved_without_claiming_an_unknown_current_model(
        self,
    ) -> None:
        self.assertIn("claude-sonnet-5", self.catalog["models"])
        self.assertNotIn("claude-sonnet-current", self.catalog["models"])
        model = self.catalog["models"]["claude-sonnet-5"]
        self.assertEqual(model["resolved_alias"], "sonnet")
        self.assertIn("smoke-2026-07-29", model["evidence"])
        self.assertEqual(model["availability"], "live-verified-via-claude-pro")
        routes = {route["id"]: route for route in self.catalog["routes"]}
        self.assertEqual(routes["claude-sonnet-5-high"]["argv_prefix"][2], "sonnet")

    def test_sonnet_55_exact_review_route_is_subscription_only_and_noncritical(self) -> None:
        route_id = "claude-sonnet-5.5-review-high"
        route = next(r for r in self.catalog["routes"] if r["id"] == route_id)
        self.assertEqual(["independent-review"], route["task_classes"])
        self.assertEqual(["claude-pro"], route["quota_pools"])
        self.assertTrue(route["review_only"])
        self.assertNotEqual("critical", route["tier"])
        contract = router.review_route_execution_contract(route_id)
        self.assertEqual("claude-sonnet-5.5", contract["model"])
        self.assertEqual(["claude", "--model", "claude-sonnet-5-5", "--effort",
                          "high", "--permission-mode", "plan"], contract["argv_prefix"])
        self.assertFalse(contract["paid_only"])
        self.assertEqual("plan", contract["permission_mode"])
        with self.assertRaisesRegex(router.CodingAgentRouterError, "enabled contrast route"):
            router.contrast_route_execution_contract(route_id)

    def test_sol_and_fable_are_top_contrast_peers_without_becoming_controllers(
        self,
    ) -> None:
        result = self._route("complex-patch")
        self.assertEqual(result["decision"], "controller")
        self.assertEqual(result["controller"], "grabowski-primary")
        self.assertEqual(result["primary_role"], "controller-integrator")
        self.assertNotIn("primary", result)
        self.assertNotIn("co_primaries", result)
        policy = router.grabowski_coding_agent_catalog(include_disabled=True)[
            "frontier_model_policy"
        ]
        self.assertEqual(policy["top_contrast_routes"], ["codex-sol-high"])
        self.assertEqual(
            policy["paid_contrast_routes"], ["claude-fable-5-contrast-high"]
        )
        public = {
            route["route"]: route
            for model in router.grabowski_coding_agent_catalog(include_disabled=True)["models"]
            for route in model["routes"]
        }
        for route_id in [
            *policy["top_contrast_routes"],
            *policy["paid_contrast_routes"],
        ]:
            self.assertTrue(public[route_id]["contrast_capable"])
            self.assertTrue(public[route_id]["writer_capable"])
            self.assertEqual(public[route_id]["authority_role"], "scoped_writer")
        fable_route = next(
            route
            for route in self.catalog["routes"]
            if route["id"] == "claude-fable-5-contrast-high"
        )
        self.assertTrue(fable_route["paid_only"])


    def test_fable_routes_are_paid_only_and_never_default_ranked(self) -> None:
        fable_routes = [
            route for route in self.catalog["routes"] if route["model"] == "claude-fable-5"
        ]
        self.assertTrue(fable_routes)
        self.assertTrue(all(route.get("paid_only") is True for route in fable_routes))
        review = self._route("independent-review")
        ranked = [*review["reviewers"], *review["review_fallbacks"]]
        self.assertFalse(any(item["model"] == "claude-fable-5" for item in ranked))

    def test_catalog_rejects_unmarked_fable_and_paid_route_in_free_frontier(self) -> None:
        missing_paid = json.loads(json.dumps(self.catalog))
        route = next(
            item for item in missing_paid["routes"]
            if item["id"] == "claude-fable-5-review-high"
        )
        route.pop("paid_only")
        with self.assertRaisesRegex(router.CodingAgentRouterError, "paid-only model route"):
            router._validate_catalog(missing_paid)

        missing_model_binding = json.loads(json.dumps(self.catalog))
        route = next(
            item for item in missing_model_binding["routes"]
            if item["id"] == "claude-fable-5-contrast-high"
        )
        route["argv_prefix"] = [item for item in route["argv_prefix"] if item not in {"--model", "claude-fable-5"}]
        with self.assertRaisesRegex(router.CodingAgentRouterError, "must bind --model explicitly"):
            router._validate_catalog(missing_model_binding)

        paid_in_free = json.loads(json.dumps(self.catalog))
        paid_in_free["policy"]["frontier_model_policy"]["top_contrast_routes"] = [
            "claude-fable-5-contrast-high"
        ]
        with self.assertRaisesRegex(router.CodingAgentRouterError, "invalid or paid-only"):
            router._validate_catalog(paid_in_free)

    def test_contrast_selector_defaults_to_codex_and_paid_authorization_adds_fable(self) -> None:
        free = router.select_contrast_routes(
            "complex-patch",
            changed_files=20,
            duration_minutes=180,
            novelty="high",
            max_candidates=2,
            allow_paid=False,
            allowed_harnesses={"codex", "claude"},
        )
        self.assertEqual(free["status"], "recommended")
        self.assertEqual(free["routes"][0]["route"], "codex-sol-high")
        self.assertTrue(all(not item["paid_only"] for item in free["routes"]))
        free_seen = {item["route"] for item in free["routes"]} | set(free["excluded"])
        self.assertNotIn("claude-fable-5-contrast-high", free_seen)

        paid = router.select_contrast_routes(
            "complex-patch",
            changed_files=20,
            duration_minutes=180,
            novelty="high",
            max_candidates=2,
            allow_paid=True,
            allowed_harnesses={"codex", "claude"},
        )
        paid_seen = {item["route"] for item in paid["routes"]} | set(paid["excluded"])
        self.assertIn("claude-fable-5-contrast-high", paid_seen)
        self.assertLessEqual(len(paid["routes"]), 2)
        self.assertEqual(
            len({item["harness"] for item in paid["routes"]}), len(paid["routes"])
        )

        antigravity = router.select_contrast_routes(
            "docs",
            changed_files=2,
            duration_minutes=30,
            novelty="medium",
            max_candidates=1,
            allow_paid=False,
            allowed_harnesses={"antigravity"},
        )
        self.assertEqual(antigravity["status"], "recommended")
        self.assertEqual(len(antigravity["routes"]), 1)
        self.assertEqual(antigravity["routes"][0]["harness"], "antigravity")
        self.assertTrue(antigravity["routes"][0]["route"].startswith("antigravity-"))
        self.assertFalse(antigravity["routes"][0]["paid_only"])

    def test_gpt56_codex_routes_bind_native_cli_model_and_effort(self) -> None:
        routes = [
            route
            for route in self.catalog["routes"]
            if route.get("harness") == "codex"
            and str(route.get("model", "")).startswith("gpt-5.6-")
        ]
        self.assertGreaterEqual(len(routes), 7)
        for route in routes:
            with self.subTest(route=route["id"]):
                prefix = route["argv_prefix"]
                self.assertEqual(prefix[0], "codex")
                self.assertIn("--model", prefix)
                self.assertEqual(prefix[prefix.index("--model") + 1], route["model"])
                self.assertIn(
                    f'model_reasoning_effort="{route["effort"]}"',
                    prefix,
                )

    def test_contrast_execution_contract_enforces_fable_paid_boundary(self) -> None:
        codex = router.contrast_route_execution_contract("codex-sol-high")
        self.assertEqual(codex["schema_version"], 2)
        self.assertEqual(codex["harness"], "codex")
        self.assertEqual(codex["argv_prefix"], ["codex", "--model", "gpt-5.6-sol", "-c", 'model_reasoning_effort="high"'])
        self.assertFalse(codex["paid_only"])
        antigravity = router.contrast_route_execution_contract("antigravity-claude-sonnet-thinking")
        self.assertEqual(antigravity["harness"], "antigravity")
        self.assertEqual(antigravity["argv_prefix"][:2], ["agy", "--model"])
        self.assertFalse(antigravity["paid_only"])
        # A formerly configured Gemini 3.6 Flash route is not executable just
        # because Antigravity lists a newer, unauthenticated 3.8 identity.
        with self.assertRaisesRegex(router.CodingAgentRouterError, "enabled contrast route"):
            router.contrast_route_execution_contract("antigravity-gemini-flash-medium")
        self.assertEqual(
            codex["route_contract_sha256"],
            router._canonical_sha256(
                {key: value for key, value in codex.items() if key != "route_contract_sha256"}
            ),
        )
        with self.assertRaisesRegex(router.CodingAgentRouterError, "paid-only route"):
            router.contrast_route_execution_contract("claude-fable-5-contrast-high")
        sonnet = router.contrast_route_execution_contract("claude-sonnet-5-high")
        self.assertEqual(sonnet["harness"], "claude")
        self.assertEqual(
            sonnet["argv_prefix"],
            ["claude", "--model", "sonnet", "--effort", "high"],
        )
        self.assertEqual(sonnet["permission_mode"], "acceptEdits")
        self.assertFalse(sonnet["paid_only"])
        fable = router.contrast_route_execution_contract(
            "claude-fable-5-contrast-high", paid_execution_authorized=True
        )
        self.assertTrue(fable["paid_only"])
        self.assertEqual(fable["model"], "claude-fable-5")

    def test_review_execution_contract_rejects_unsubscribed_grok_route(self) -> None:
        # Keep route identities to verify old signed Grok review receipts.
        self.assertTrue(next(
            r for r in self.catalog["routes"] if r["id"] == "grok-4.6-review-high"
        )["enabled"])
        with self.assertRaisesRegex(
            router.CodingAgentRouterError, "enabled contrast route"
        ):
            router.contrast_route_execution_contract("grok-4.6-review-high")
        for adapter in (
            router.review_route_execution_contract,
            router.advisory_route_execution_contract,
        ):
            with self.assertRaisesRegex(
                router.CodingAgentRouterError, "Grok SuperGrok entitlement is unverified"
            ):
                adapter("grok-4.6-review-high")

    def test_review_execution_contract_accepts_review_only_codex_route(self) -> None:
        with self.assertRaisesRegex(
            router.CodingAgentRouterError, "enabled contrast route"
        ):
            router.contrast_route_execution_contract("codex-sol-review-high")
        review = router.review_route_execution_contract("codex-sol-review-high")
        advisory = router.advisory_route_execution_contract(
            "codex-sol-review-high"
        )
        self.assertEqual(review, advisory)
        self.assertEqual(review["harness"], "codex")
        self.assertEqual(review["model"], "gpt-5.6-sol")
        self.assertEqual(review["quota_pools"], ["openai-agentic"])
        self.assertFalse(review["paid_only"])
        self.assertIsNone(review["permission_mode"])
        self.assertEqual(
            ["--sandbox", "read-only", "--ask-for-approval", "never"],
            review["argv_prefix"][-4:],
        )
        self.assertEqual(1, review["argv_prefix"].count("--sandbox"))

    def test_task_specific_defaults_keep_controller_integration_authoritative(self) -> None:
        for task_class, kwargs in (
            ("complex-patch", {}),
            ("migration", {"duration_minutes": 300}),
            ("architecture", {}),
            ("bounded-patch", {"changed_files": 4, "duration_minutes": 45}),
            ("mechanical", {"changed_files": 1, "duration_minutes": 8, "novelty": "low"}),
        ):
            with self.subTest(task_class=task_class):
                result = self._route(task_class, **kwargs)
                self.assertEqual(result["decision"], "controller")
                self.assertEqual(result["controller"], "grabowski-primary")
                self.assertEqual(result["primary_role"], "controller-integrator")
                self.assertEqual(result["routing_contract_version"], "agent-execution-fabric-routing-v1")
                self.assertIn(result["executor"], {"controller", "scoped_writer"})
                self.assertEqual(result["effect_profile"], "candidate")
                self.assertEqual(result["verification_policy"], "independent_review")
                self.assertEqual(result["integration_owner"], "controller")
                self.assertEqual(result["decision_semantics"], "integration_owner_compatibility")
                self.assertIn("flags", result["risk"])
                self.assertFalse(result["direct_implementation_required"])
                self.assertFalse(result["external_primary_writer_forbidden"])
                self.assertTrue(result["controller_integration_required"])
                self.assertTrue(result["scoped_writer_allowed"])
                self.assertIn(
                    result["scoped_writer_status"],
                    {"recommended", "no-eligible-scoped-writer"},
                )

        security = self._route(
            "security-review",
            duration_minutes=120,
            risk_flags=["security-sensitive", "public-context"],
        )
        self.assertEqual(security["decision"], "controller")
        self.assertEqual(security["primary_role"], "controller-reviewer")
        self.assertTrue(security["direct_review_required"])
        self.assertEqual(security["executor"], "controller")
        self.assertEqual(security["verification_policy"], "independent_review")
        self.assertTrue(security["external_primary_reviewer_forbidden"])
        self.assertEqual(security["review_authority"], "controller-primary")
        self.assertEqual(security["primary_reviewer_route"], "grabowski-primary")
        self.assertTrue(security["reviewers"][0]["review_capable"])
        self.assertFalse(security["reviewers"][0]["primary_review_authority"])
        self.assertFalse(security["authoritative_implementation_remains_direct"])
        self.assertFalse(security["scoped_writer_allowed"])

    def test_opus_plan_route_is_reserved_for_review_and_never_becomes_writer(
        self,
    ) -> None:
        for task_class in ("deep-debug", "complex-patch", "architecture"):
            result = self._route(task_class)
            self.assertEqual(result["decision"], "controller")
            self.assertEqual(result["primary_role"], "controller-integrator")
        public = {
            route["route"]: route
            for model in router.grabowski_coding_agent_catalog(include_disabled=True)["models"]
            for route in model["routes"]
        }
        opus = public["claude-opus-5.5-high"]
        self.assertEqual(opus["permission_mode"], "plan")
        self.assertTrue(opus["review_only"])
        self.assertTrue(opus["review_capable"])
        self.assertFalse(opus["contrast_capable"])
        self.assertFalse(opus["writer_capable"])

    def test_learning_applies_to_review_routes_not_authoritative_writing(
        self,
    ) -> None:
        route_id = "claude-opus-5.5-high"
        self.state["routes"] = {
            route_id: {
                "by_task_class": {
                    "independent-review": {
                        "runs": 4,
                        "first_pass_successes": 0,
                        "failures": 4,
                    }
                }
            }
        }
        self._write_state()
        pending = self._route("independent-review")
        candidates = [*pending["reviewers"], *pending["review_fallbacks"]]
        fable = next(item for item in candidates if item["route"] == route_id)
        self.assertTrue(any("learning pending 4/5" in reason for reason in fable["reasons"]))
        pending_score = fable["adaptive_score"]

        self.state["routes"][route_id]["by_task_class"]["independent-review"] = {
            "runs": 5,
            "first_pass_successes": 0,
            "failures": 5,
            "false_claims": 2,
            "scope_violations": 1,
            "rollbacks": 1,
            "average_rework_minutes": 30,
        }
        self._write_state()
        learned = self._route("independent-review")
        candidates = [*learned["reviewers"], *learned["review_fallbacks"]]
        fable_learned = next(item for item in candidates if item["route"] == route_id)
        self.assertLess(fable_learned["adaptive_score"], pending_score)
        self.assertTrue(
            any("evidenced outcome posterior" in reason for reason in fable_learned["reasons"])
        )
        coding = self._route("complex-patch", need_review=False)
        self.assertEqual(coding["decision"], "controller")

    def test_quota_exhaustion_affects_delegation_not_controller_authority(
        self,
    ) -> None:
        self.state["pools"]["openai-agentic"] = {
            "status": "exhausted",
            "reset_at": "2099-01-01T00:00:00Z",
        }
        self._write_state()
        coding = self._route("complex-patch", need_review=False)
        self.assertEqual(coding["decision"], "controller")
        self.assertEqual(coding["controller"], "grabowski-primary")

        self.state = self._fresh_state()
        self.state["pools"]["claude-pro"] = {
            "status": "exhausted",
            "reset_at": "2099-01-01T00:00:00Z",
        }
        self._write_state()
        fallback_review = self._route(
            "independent-review", risk_flags=["public-context"]
        )
        self.assertEqual(fallback_review["decision"], "controller")
        self.assertEqual(fallback_review["primary_role"], "controller-reviewer")
        # Grok is no longer subscribed; Claude quota exhaustion must not
        # route to a paid xAI API or manufacture an independent PASS.
        self.assertEqual(fallback_review["reviewers"], [])
        self.assertTrue(fallback_review["external_primary_reviewer_forbidden"])
        self.assertEqual(fallback_review["review_authority"], "controller-primary")
        self.assertEqual(fallback_review["review_gap"], 1)

        for pool_id in (
            "grok-com",
            "antigravity-account",
            "openrouter-ox-alpha-preview",
        ):
            self.state["pools"][pool_id] = {
                "status": "exhausted",
                "reset_at": "2099-01-01T00:00:00Z",
            }
        self._write_state()
        exhausted_review = self._route("independent-review")
        self.assertEqual(exhausted_review["decision"], "controller")
        self.assertEqual(exhausted_review["primary_role"], "controller-reviewer")
        self.assertEqual(exhausted_review["reviewers"], [])
        self.assertEqual(
            exhausted_review["review_status"], "no-independent-review-route"
        )
        self.assertEqual(exhausted_review["review_gap"], 1)

        cline = router._pool_gate("cline-account", self.catalog, self.state, critical=False)
        openrouter = router._pool_gate("openrouter-paid", self.catalog, self.state, critical=True)
        self.assertFalse(cline[0])
        self.assertFalse(openrouter[0])

    def test_physical_pool_occupancy_uses_live_process_inventory_parser(self) -> None:
        self.physical_occupancy.stop()
        try:
            with mock.patch.object(
                router.operator,
                "_current_user_process_payload",
                return_value={
                    "returncode": 0,
                    "observed_at_unix": 123,
                    "lines": [
                        "100 1 S 1000 tmux: server /usr/bin/tmux new-session -d -s cockpit-work-1",
                        "150 100 S 900 bash /bin/bash",
                        "200 150 S 800 codex codex --model gpt-5.6-sol",
                    ],
                    "identities": [],
                    "argv_by_pid": {200: ["codex", "--model", "gpt-5.6-sol"]},
                },
            ):
                occupancy = router._physical_pool_occupancy()
        finally:
            self.physical_occupancy.start()
        self.assertEqual(occupancy["status"], "current")
        self.assertEqual(occupancy["observed_at_unix"], 123)
        self.assertEqual(occupancy["lifecycle_counts"]["protected"], 1)
        self.assertEqual(occupancy["provider_pool_sessions"]["openai-agentic"], 1)


    def test_physical_pool_occupancy_rejects_truncated_or_malformed_inventory(self) -> None:
        self.physical_occupancy.stop()
        try:
            for payload in (
                {
                    "returncode": 0,
                    "observed_at_unix": 123,
                    "lines": ["1 0 S 1 init init"] * (current_work.MAX_PROCESSES + 1),
                    "identities": [],
                    "argv_by_pid": {},
                },
                {
                    "returncode": 0,
                    "observed_at_unix": 123,
                    "lines": ["malformed"],
                    "identities": [],
                    "argv_by_pid": {},
                },
                {
                    "returncode": 0,
                    "observed_at_unix": 123,
                    "lines": ["200 1 S 10 codex codex --model gpt-5.6-sol"],
                    "identities": [],
                    "argv_by_pid": {},
                },
            ):
                with self.subTest(payload_shape=len(payload["lines"])):
                    with mock.patch.object(
                        router.operator, "_current_user_process_payload", return_value=payload
                    ):
                        occupancy = router._physical_pool_occupancy()
                    self.assertEqual(occupancy["status"], "unavailable")
                    self.assertEqual(occupancy["error_type"], "CodingAgentRouterError")
        finally:
            self.physical_occupancy.start()


    def test_pre_dispatch_admission_accepts_live_concrete_route_without_reserving(self) -> None:
        route = next(
            item for item in self.catalog["routes"] if item["id"] == "codex-sol-high"
        )
        argv = [*route["argv_prefix"], "exec", "--sandbox", "read-only", "prompt"]
        with mock.patch.object(
            router, "_pool_gate", return_value=(True, ["remaining=0.80"], 0.20, True)
        ):
            admission = router.coding_agent_pre_dispatch_admission(argv, cwd=str(self.root))

        self.assertTrue(admission["applicable"])
        self.assertTrue(admission["admitted"])
        self.assertEqual(admission["reason_code"], "admitted")
        self.assertEqual(admission["policy_scope"], "hard_execution_gates_only")
        self.assertEqual(admission["matched_route_ids"], ["codex-sol-high"])
        self.assertEqual(
            admission["capacity_contract"]["quota_pools"], ["openai-agentic"]
        )
        self.assertEqual(admission["reservation"]["status"], "not_reserved")
        self.assertFalse(admission["reservation"]["atomic"])
        self.assertIn("atomic_capacity_reservation", admission["does_not_establish"])
        self.assertIn(
            "reserve_floor_policy_revalidation", admission["does_not_establish"]
        )
        self.assertRegex(admission["admission_sha256"], r"^[0-9a-f]{64}$")
        self.assertNotIn("prompt", json.dumps(admission, sort_keys=True))

    def test_opaque_claude_pro_review_admitted_but_alias_writer_and_exhaustion_blocked(
        self,
    ) -> None:
        opus = next(
            route for route in self.catalog["routes"]
            if route["id"] == "claude-opus-5.5-high"
        )
        review_argv = [*opus["argv_prefix"], "-p", "Review frozen diff"]
        admission = router.coding_agent_pre_dispatch_admission(review_argv, cwd=str(self.root))
        self.assertTrue(admission["applicable"])
        self.assertTrue(admission["admitted"])
        self.assertEqual(admission["reason_code"], "admitted")
        self.assertEqual(admission["quota_pools"][0]["pool_id"], "claude-pro")
        self.assertTrue(admission["quota_pools"][0]["execution_eligible"])
        self.assertEqual(["quota is opaque"], admission["quota_pools"][0]["reasons"])

        sonnet = next(
            route for route in self.catalog["routes"]
            if route["id"] == "claude-sonnet-5-high"
        )
        writer = router.coding_agent_pre_dispatch_admission(
            [*sonnet["argv_prefix"], "-p", "Edit files"],
            cwd=str(self.root),
        )
        self.assertFalse(writer["admitted"])
        self.assertEqual(writer["reason_code"], "quota_pool_blocked")
        self.assertFalse(writer["quota_pools"][0]["execution_eligible"])
        self.assertIn("route names a model alias instead of an exact model",
                      writer["quota_pools"][0]["reasons"])

        self.state["pools"]["claude-pro"] = {"status": "exhausted"}
        self._write_state()
        exhausted = router.coding_agent_pre_dispatch_admission(review_argv, cwd=str(self.root))
        self.assertFalse(exhausted["admitted"])
        self.assertEqual(exhausted["reason_code"], "quota_pool_blocked")

        nonzero_cost = json.loads(json.dumps(self.catalog))
        nonzero_cost["quota_pools"]["claude-pro"]["marginal_cost_usd"] = 1
        allowed, reasons, _, execution = router._pool_gate(
            "claude-pro", nonzero_cost, self.state, critical=True,
        )
        self.assertFalse(allowed)
        self.assertFalse(execution)
        self.assertIn("cost is unknown or non-zero", reasons)

    def test_pre_dispatch_admission_rejects_advisory_only_execution_pool(self) -> None:
        route = next(
            item for item in self.catalog["routes"] if item["id"] == "codex-sol-high"
        )
        argv = [*route["argv_prefix"], "exec", "--sandbox", "read-only", "prompt"]
        with mock.patch.object(
            router,
            "_pool_gate",
            return_value=(True, ["quota is opaque"], 0.55, False),
        ):
            admission = router.coding_agent_pre_dispatch_admission(argv, cwd=str(self.root))

        self.assertTrue(admission["applicable"])
        self.assertFalse(admission["admitted"])
        self.assertEqual(admission["reason_code"], "quota_pool_blocked")
        pool = admission["quota_pools"][0]
        self.assertTrue(pool["allowed"])
        self.assertFalse(pool["execution_eligible"])
        self.assertEqual(pool["reasons"], ["quota is opaque"])
        self.assertEqual(admission["reservation"]["status"], "not_reserved")

    def test_pre_dispatch_admission_rechecks_capacity_after_route_was_ready(self) -> None:
        route = next(
            item for item in self.catalog["routes"] if item["id"] == "codex-sol-high"
        )
        argv = [*route["argv_prefix"], "exec", "--sandbox", "read-only", "prompt"]
        with mock.patch.object(
            router, "_pool_gate", return_value=(True, ["remaining=0.80"], 0.20, True)
        ):
            self.assertTrue(router.coding_agent_pre_dispatch_admission(argv, cwd=str(self.root))["admitted"])
        saturated = {
            "status": "current",
            "observed_at_unix": 456,
            "tracked_provider_pools": sorted(
                current_work.PHYSICAL_CODING_AGENT_PROVIDER_POOLS
            ),
            "provider_pool_sessions": {"openai-agentic": 3},
            "provider_pool_lifecycle_sessions": {
                "openai-agentic": {"active": 3, "protected": 0, "unbound": 0}
            },
            "lifecycle_counts": {
                "active": 3,
                "protected": 0,
                "unbound": 0,
                "infrastructure": 0,
            },
            "strong_identity_count": 3,
            "identity_partial_count": 0,
        }
        with mock.patch.object(
            router, "_physical_pool_occupancy", return_value=saturated
        ):
            admission = router.coding_agent_pre_dispatch_admission(argv, cwd=str(self.root))
        self.assertTrue(admission["applicable"])
        self.assertFalse(admission["admitted"])
        self.assertEqual(admission["reason_code"], "quota_pool_blocked")
        pool = admission["quota_pools"][0]
        self.assertEqual(pool["pool_id"], "openai-agentic")
        self.assertEqual(pool["active_sessions"], 3)
        self.assertIn("pool concurrency is saturated", pool["reasons"])
        self.assertEqual(admission["physical_observed_at_unix"], 456)

    def test_pre_dispatch_admission_fails_tracked_pool_closed_when_occupancy_unknown(self) -> None:
        route = next(
            item for item in self.catalog["routes"] if item["id"] == "codex-sol-high"
        )
        argv = [*route["argv_prefix"], "exec", "--sandbox", "read-only", "prompt"]
        degraded = {
            "status": "unavailable",
            "tracked_provider_pools": sorted(
                current_work.PHYSICAL_CODING_AGENT_PROVIDER_POOLS
            ),
            "provider_pool_sessions": {},
            "provider_pool_lifecycle_sessions": {},
            "error_type": "RuntimeError",
        }
        with mock.patch.object(
            router, "_physical_pool_occupancy", return_value=degraded
        ):
            admission = router.coding_agent_pre_dispatch_admission(argv, cwd=str(self.root))
        self.assertFalse(admission["admitted"])
        self.assertEqual(admission["reason_code"], "quota_pool_blocked")
        self.assertIn(
            "physical coding-agent occupancy is unavailable",
            admission["quota_pools"][0]["reasons"][0],
        )

    def test_pre_dispatch_admission_leaves_non_catalog_agent_command_ungated(self) -> None:
        admission = router.coding_agent_pre_dispatch_admission(
            ["/opt/codex", "exec", "--sandbox", "workspace-write", "prompt"],
            cwd=str(self.root),
        )
        self.assertFalse(admission["applicable"])
        self.assertTrue(admission["admitted"])
        self.assertEqual(admission["reason_code"], "no_catalog_route_match")
        self.assertEqual(admission["physical_occupancy_status"], "not_observed")

    def test_protected_physical_agent_consumes_provider_concurrency_by_default(self) -> None:
        state = self._fresh_state()
        state["pools"]["claude-pro"] = {"active_sessions": 0}
        state["_physical_pool_occupancy"] = {
            "status": "current",
            "tracked_provider_pools": sorted(
                current_work.PHYSICAL_CODING_AGENT_PROVIDER_POOLS
            ),
            "provider_pool_sessions": {"claude-pro": 1},
            "provider_pool_lifecycle_sessions": {
                "claude-pro": {"active": 0, "protected": 1, "unbound": 0}
            },
        }
        effective = router._effective_pool("claude-pro", self.catalog, state)
        self.assertEqual(effective["state_active_sessions"], 0)
        self.assertEqual(effective["observed_physical_sessions"], 1)
        self.assertEqual(effective["active_sessions"], 1)
        self.assertEqual(
            effective["active_sessions_source"],
            "advisory-active-max-plus-protected-and-unbound",
        )
        allowed, reasons, _, execution = router._pool_gate(
            "claude-pro", self.catalog, state, critical=False
        )
        self.assertFalse(allowed)
        self.assertFalse(execution)
        self.assertIn("pool concurrency is saturated", reasons)

    def test_openai_protected_agents_cannot_starve_the_last_managed_slot(self) -> None:
        state = self._fresh_state()
        state["pools"]["openai-agentic"] = {
            "active_sessions": 0,
            "remaining_ratio": 1.0,
        }
        state["_physical_pool_occupancy"] = {
            "status": "current",
            "tracked_provider_pools": sorted(
                current_work.PHYSICAL_CODING_AGENT_PROVIDER_POOLS
            ),
            "provider_pool_sessions": {"openai-agentic": 3},
            "provider_pool_lifecycle_sessions": {
                "openai-agentic": {"active": 0, "protected": 3, "unbound": 0}
            },
        }
        effective = router._effective_pool("openai-agentic", self.catalog, state)
        self.assertEqual(effective["observed_physical_sessions"], 3)
        self.assertEqual(effective["physical_lifecycle_sessions"]["protected"], 3)
        self.assertEqual(effective["active_sessions"], 2)
        self.assertEqual(
            effective["active_sessions_source"],
            "advisory-active-max-plus-one-protected-discount-and-unbound",
        )
        allowed, reasons, _, execution = router._pool_gate(
            "openai-agentic", self.catalog, state, critical=False
        )
        self.assertTrue(allowed)
        self.assertTrue(execution)
        self.assertNotIn("pool concurrency is saturated", reasons)

    def test_openai_protected_count_above_cap_remains_fail_closed(self) -> None:
        state = self._fresh_state()
        state["pools"]["openai-agentic"] = {
            "active_sessions": 0,
            "remaining_ratio": 1.0,
        }
        state["_physical_pool_occupancy"] = {
            "status": "current",
            "tracked_provider_pools": sorted(
                current_work.PHYSICAL_CODING_AGENT_PROVIDER_POOLS
            ),
            "provider_pool_sessions": {"openai-agentic": 4},
            "provider_pool_lifecycle_sessions": {
                "openai-agentic": {"active": 0, "protected": 4, "unbound": 0}
            },
        }
        effective = router._effective_pool("openai-agentic", self.catalog, state)
        self.assertEqual(effective["active_sessions"], 4)
        self.assertEqual(
            effective["active_sessions_source"],
            "advisory-active-max-plus-protected-and-unbound",
        )
        allowed, reasons, _, execution = router._pool_gate(
            "openai-agentic", self.catalog, state, critical=False
        )
        self.assertFalse(allowed)
        self.assertFalse(execution)
        self.assertIn("pool concurrency is saturated", reasons)

    def test_openai_reserved_slot_saturates_after_one_managed_agent_starts(self) -> None:
        state = self._fresh_state()
        state["pools"]["openai-agentic"] = {
            "active_sessions": 1,
            "remaining_ratio": 1.0,
        }
        state["_physical_pool_occupancy"] = {
            "status": "current",
            "tracked_provider_pools": sorted(
                current_work.PHYSICAL_CODING_AGENT_PROVIDER_POOLS
            ),
            "provider_pool_sessions": {"openai-agentic": 4},
            "provider_pool_lifecycle_sessions": {
                "openai-agentic": {"active": 1, "protected": 3, "unbound": 0}
            },
        }
        effective = router._effective_pool("openai-agentic", self.catalog, state)
        self.assertEqual(effective["active_sessions"], 3)
        allowed, reasons, _, execution = router._pool_gate(
            "openai-agentic", self.catalog, state, critical=False
        )
        self.assertFalse(allowed)
        self.assertFalse(execution)
        self.assertIn("pool concurrency is saturated", reasons)

    def test_openai_unbound_agent_still_consumes_reserved_managed_slot(self) -> None:
        state = self._fresh_state()
        state["pools"]["openai-agentic"] = {
            "active_sessions": 0,
            "remaining_ratio": 1.0,
        }
        state["_physical_pool_occupancy"] = {
            "status": "current",
            "tracked_provider_pools": sorted(
                current_work.PHYSICAL_CODING_AGENT_PROVIDER_POOLS
            ),
            "provider_pool_sessions": {"openai-agentic": 4},
            "provider_pool_lifecycle_sessions": {
                "openai-agentic": {"active": 0, "protected": 3, "unbound": 1}
            },
        }
        effective = router._effective_pool("openai-agentic", self.catalog, state)
        self.assertEqual(effective["active_sessions"], 3)
        allowed, reasons, _, execution = router._pool_gate(
            "openai-agentic", self.catalog, state, critical=False
        )
        self.assertFalse(allowed)
        self.assertFalse(execution)
        self.assertIn("pool concurrency is saturated", reasons)

    def test_physical_occupancy_failure_fails_external_pool_closed(self) -> None:
        state = self._fresh_state()
        state["_physical_pool_occupancy"] = {
            "status": "unavailable",
            "tracked_provider_pools": sorted(
                current_work.PHYSICAL_CODING_AGENT_PROVIDER_POOLS
            ),
            "error_type": "RuntimeError",
        }
        allowed, reasons, _, execution = router._pool_gate(
            "claude-pro", self.catalog, state, critical=False
        )
        self.assertFalse(allowed)
        self.assertFalse(execution)
        self.assertIn("physical coding-agent occupancy is unavailable", reasons[0])

    def test_physical_occupancy_failure_does_not_block_untracked_remote_pool(self) -> None:
        state = self._fresh_state()
        state["pools"]["jules-account"] = {"active_sessions": 1}
        state["_physical_pool_occupancy"] = {
            "status": "unavailable",
            "tracked_provider_pools": sorted(
                current_work.PHYSICAL_CODING_AGENT_PROVIDER_POOLS
            ),
            "error_type": "RuntimeError",
        }
        effective = router._effective_pool("jules-account", self.catalog, state)
        self.assertNotIn("_state_error", effective)
        self.assertEqual(effective["active_sessions"], 1)
        self.assertEqual(effective["active_sessions_source"], "advisory-state-only")

    def test_parent_quota_pool_is_enforced_even_when_route_omits_it(self) -> None:
        catalog = json.loads(json.dumps(self.catalog))
        # Keep exercising parent enforcement with a currently enabled route;
        # retired Gemini Pro routes may not serve as quota-gate fixtures.
        route = next(
            item for item in catalog["routes"] if item["id"] == "antigravity-claude-sonnet-thinking"
        )
        route["quota_pools"] = ["antigravity-claude"]
        self.assertEqual(
            router._route_quota_pools(route, catalog),
            ["antigravity-claude", "antigravity-account"],
        )

        blocked_parent_states = (
            {
                "status": "exhausted",
                "reset_at": "2099-01-01T00:00:00Z",
            },
            {"active_sessions": 2},
            {"remaining_ratio": 0.10},
        )
        expected_reasons = (
            "antigravity-account: pool status exhausted",
            "antigravity-account: pool concurrency is saturated",
            "antigravity-account: reserve floor reached (0.15)",
        )
        for parent_state, expected_reason in zip(
            blocked_parent_states, expected_reasons, strict=True
        ):
            with self.subTest(parent_state=parent_state):
                state = self._fresh_state()
                state["pools"]["antigravity-account"] = parent_state
                score, _, _, reasons, exclusion, execution = router._score_route(
                    route,
                    "complex-patch",
                    catalog,
                    state,
                    changed_files=20,
                    duration_minutes=180,
                    novelty="high",
                    risk_flags=[],
                    latency_priority=False,
                    reviewer=False,
                    previous_group=None,
                    previous_provider=None,
                )
                self.assertIsNone(score)
                self.assertFalse(execution)
                self.assertIn(expected_reason, exclusion)
                self.assertIn(expected_reason, reasons)

    def test_runtime_pool_state_cannot_override_static_cost_or_payg_policy(
        self,
    ) -> None:
        self.state["pools"]["openrouter-paid"] = {
            "marginal_cost_usd": 0,
            "cost_mode": "subscription_included",
            "payg_fallback_allowed": False,
            "blocked_reason": None,
        }
        allowed, reasons, _, execution = router._pool_gate(
            "openrouter-paid", self.catalog, self.state, critical=True
        )
        self.assertFalse(allowed)
        self.assertFalse(execution)
        self.assertIn("forbidden fields", reasons[0])

        self.state["pools"]["cline-account"] = {"blocked_reason": ""}
        allowed, reasons, _, execution = router._pool_gate(
            "cline-account", self.catalog, self.state, critical=False
        )
        self.assertFalse(allowed)
        self.assertFalse(execution)
        self.assertIn("invalid pool state", reasons[0])

    def test_malformed_or_future_dated_pool_state_fails_closed(self) -> None:
        for malformed in (
            {"active_sessions": -1},
            {"remaining_ratio": 1.1},
            {"status": "invented"},
        ):
            state = self._fresh_state()
            state["pools"]["openai-agentic"] = malformed
            allowed, reasons, _, execution = router._pool_gate(
                "openai-agentic", self.catalog, state, critical=False
            )
            self.assertFalse(allowed)
            self.assertFalse(execution)
            self.assertIn("invalid pool state", reasons[0])

        future = (
            (datetime.now(timezone.utc) + timedelta(hours=1))
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        state = self._fresh_state()
        state["pools"]["opencode-free"] = {"verified_at": future}
        allowed, reasons, _, execution = router._pool_gate(
            "opencode-free", self.catalog, state, critical=False
        )
        self.assertFalse(allowed)
        self.assertFalse(execution)
        self.assertIn("future-dated", reasons[0])

    def test_task_class_learning_does_not_fallback_to_route_aggregate(self) -> None:
        state = self._fresh_state()
        state["routes"]["codex-sol-high"] = {
            "runs": 10,
            "first_pass_successes": 0,
            "failures": 10,
        }
        adjustment, reasons = router._outcome_adjustment(
            "codex-sol-high",
            "complex-patch",
            state,
            self.catalog["policy"]["adaptive_learning"],
        )
        self.assertEqual(adjustment, 0.0)
        self.assertEqual(reasons, [])

    def test_catalog_state_history_and_authentication_validation_fail_closed(
        self,
    ) -> None:
        broken_catalog = json.loads(json.dumps(self.catalog))
        broken_catalog["routes"][0]["task_classes"].append("invented-task")
        with self.assertRaisesRegex(router.CodingAgentRouterError, "task classes"):
            router._validate_catalog(broken_catalog)

        invalid_history = {
            "routes": {
                "codex-sol-high": {
                    "by_task_class": {
                        "complex-patch": {
                            "runs": 5,
                            "first_pass_successes": 6,
                            "failures": 0,
                        }
                    }
                }
            }
        }
        adjustment, reasons = router._outcome_adjustment(
            "codex-sol-high",
            "complex-patch",
            invalid_history,
            self.catalog["policy"]["adaptive_learning"],
        )
        self.assertEqual(adjustment, 0.0)
        self.assertIn("inconsistent counters", reasons[0])

        grok_route = next(
            route for route in self.catalog["routes"] if route["id"] == "grok-4.6-high"
        )
        logged_out_state = self._fresh_state()
        logged_out_state["catalog"]["providers"]["grok"]["logged_in"] = False
        available, reason = router._route_available(
            grok_route, self.catalog, logged_out_state
        )
        self.assertFalse(available)
        self.assertIn("authentication", reason)

    def test_claude_long_lived_oauth_token_route_is_available_without_plan_label(
        self,
    ) -> None:
        route = next(
            route
            for route in self.catalog["routes"]
            if route["id"] == "claude-sonnet-5-high"
        )
        state = self._fresh_state()
        auth = state["catalog"]["providers"]["claude"]["auth"]

        auth.update(
            {
                "logged_in": True,
                "auth_method": "oauth_token",
                "subscription_type": None,
            }
        )
        available, reason = router._route_available(route, self.catalog, state)
        self.assertTrue(available, reason)

        auth["subscription_type"] = "unknown-plan"
        available, reason = router._route_available(route, self.catalog, state)
        self.assertFalse(available)
        self.assertEqual(reason, "Claude plan authentication is unavailable")

        auth.update(
            {
                "auth_method": "unknown",
                "subscription_type": None,
            }
        )
        available, reason = router._route_available(route, self.catalog, state)
        self.assertFalse(available)
        self.assertEqual(reason, "Claude plan authentication is unavailable")

    def test_stale_opencode_deepseek_free_route_remains_fail_closed(self) -> None:
        route = next(
            route
            for route in self.catalog["routes"]
            if route["id"] == "opencode-deepseek-v4-flash-free"
        )
        model = self.catalog["models"]["deepseek-v4-flash"]
        self.assertFalse(route["enabled"])
        self.assertIn("no longer advertises", route["disabled_reason"])
        self.assertEqual(model["availability"], "route-stale-disabled")
        self.assertIn("slug-absent-2026-09-13", model["evidence"])

    def test_antigravity_availability_binds_canonical_and_cli_model_identities(self) -> None:
        high = next(
            route
            for route in self.catalog["routes"]
            if route["id"] == "antigravity-gemini-pro-review-high"
        )
        low = next(
            route
            for route in self.catalog["routes"]
            if route["id"] == "antigravity-gemini-pro-low"
        )
        self.assertFalse(high["enabled"])
        self.assertIn("unsupported", high["disabled_reason"])
        self.assertIn("never silently downgrade", high["disabled_reason"])
        self.assertEqual(high["model"], low["model"])
        high_arg = router._configured_model_arg(high)
        low_arg = router._configured_model_arg(low)
        self.assertIsNotNone(high_arg)
        self.assertIsNotNone(low_arg)
        self.assertNotEqual(high_arg, low_arg)

        state = self._fresh_state()
        provider = state["catalog"]["providers"]["antigravity"]
        provider["models"] = [high["model"]]
        provider["model_args"] = [high_arg]

        available, reason = router._route_available(high, self.catalog, state)
        self.assertTrue(available, reason)
        available, reason = router._route_available(low, self.catalog, state)
        self.assertFalse(available)
        self.assertEqual(reason, "Antigravity route model is absent")

        provider.pop("model_args")
        available, reason = router._route_available(high, self.catalog, state)
        self.assertFalse(available)
        self.assertEqual(reason, "Antigravity route model identity is unverified")

    def test_antigravity_neon_is_exact_metadata_only(self) -> None:
        routes = router._route_map(self.catalog)
        models = [f"gemini-4-neon-{effort}" for effort in ("low", "medium", "high", "xhigh")]
        for model in models:
            with self.subTest(model=model):
                route = routes[f"antigravity-{model}"]
                self.assertEqual(route["model"], model)
                self.assertEqual(route["argv_prefix"], ["agy", "--model", model])
                self.assertFalse(route["enabled"])
                self.assertFalse(route.get("review_only", False))
                self.assertIsNone(self.catalog["models"][model].get("quality_prior_class"))
                with self.assertRaisesRegex(router.CodingAgentRouterError, "enabled contrast route"):
                    router.contrast_route_execution_contract(route["id"])

        state = self._fresh_state()
        provider = state["catalog"]["providers"]["antigravity"]
        route = routes["antigravity-gemini-4-neon-high"]
        provider.update(authenticated=False, models=models, model_args=models)
        self.assertFalse(router._route_available(route, self.catalog, state)[0])
        provider.update(authenticated=True, model_args=["gemini-4-neon-xhigh"])
        self.assertFalse(router._route_available(route, self.catalog, state)[0])
        provider["model_args"] = models
        self.assertTrue(router._route_available(route, self.catalog, state)[0])

        for legacy_id in ("antigravity-gemini-pro-review-high", "antigravity-gemini-flash-high"):
            legacy = routes[legacy_id]
            self.assertFalse(legacy["enabled"])
            self.assertFalse(router._route_available(legacy, self.catalog, state)[0])

    def test_antigravity_observes_gemini_quota_without_promoting_parent_or_third_party_pools(self) -> None:
        now = datetime(2026, 12, 30, 16, 5, 17, tzinfo=timezone.utc)
        state = self._fresh_state()
        state["pools"] = {}
        state["catalog"]["observed_at"] = now.isoformat()
        provider = state["catalog"]["providers"]["antigravity"]
        provider["gemini_quota"] = {
            "source": "agy-usage-json", "observed_at": now.isoformat(),
            "buckets": [
                {"id": "gemini-weekly", "window": "weekly", "remaining_fraction": 0.6,
                 "reset_time": "2027-01-06T16:05:17Z"},
                {"id": "gemini-5h", "window": "5h", "remaining_fraction": 0.4,
                 "reset_time": "2026-12-30T21:05:17Z"},
            ],
        }
        with mock.patch.object(router, "_utc_now", return_value=now):
            pool = router._effective_pool("antigravity-gemini", self.catalog, state)
            view = router._quota_view(pool, pool["_quota_observation"], current=True)
            self.assertEqual(view["quota_status"], "measured")
            self.assertEqual(view["source"], "agy-usage-json")
            self.assertEqual(view["limiting_window"], "gemini-5h")
            self.assertEqual(view["remaining_ratio"], 0.4)
            self.assertEqual(view["reset_at"], "2026-12-30T21:05:17+00:00")
            for other in ("antigravity-account", "antigravity-claude", "antigravity-gptoss", "jules-account"):
                other_pool = router._effective_pool(other, self.catalog, state)
                self.assertEqual(router._quota_view(other_pool, None, current=True)["quota_status"], "unknown")
                self.assertFalse(router._pool_gate(other, self.catalog, state, critical=False)[3])

            # Even the non-limiting window must have a current measured reset.
            provider["gemini_quota"]["buckets"][0]["reset_time"] = now.isoformat()
            state["pools"]["antigravity-gemini"] = {"status": "available", "remaining_ratio": 1}
            pool = router._effective_pool("antigravity-gemini", self.catalog, state)
            self.assertEqual(pool["status"], "unknown")
            self.assertIsNone(pool.get("remaining_ratio"))
            self.assertFalse(router._pool_gate("antigravity-gemini", self.catalog, state, critical=False)[3])

            provider["gemini_quota"]["buckets"][0]["reset_time"] = "2027-01-06T16:05:17Z"
            state["pools"]["antigravity-gemini"] = {"status": "blocked"}
            self.assertFalse(router._pool_gate("antigravity-gemini", self.catalog, state, critical=True)[0])
            state["pools"].clear()
            with mock.patch.dict(state, {"catalog_sha256": "0" * 64}):
                pool = router._effective_pool("antigravity-gemini", self.catalog, state)
                self.assertEqual(pool["status"], "unknown")
            provider["gemini_quota"]["buckets"][1]["remaining_fraction"] = 0
            self.assertFalse(router._pool_gate("antigravity-gemini", self.catalog, state, critical=True)[0])

    def test_external_reviewers_are_independent_from_controller(self) -> None:
        for task_class in ("complex-patch", "deep-debug", "architecture"):
            result = self._route(task_class, need_review=True)
            self.assertEqual(result["decision"], "controller")
            self.assertEqual(result["primary_role"], "controller-integrator")
            self.assertEqual(result["review_gap"], 0)
            self.assertTrue(
                result["reviewers"][0][
                    "execution_eligible_if_separately_authorized"
                ]
            )
            self.assertNotEqual(
                result["reviewers"][0]["provider_family"],
                "openai",
            )
        for task_class in ("critical-review", "security-review"):
            review = self._route(task_class, risk_flags=["public-context"])
            self.assertEqual(review["decision"], "controller")
            self.assertEqual(review["primary_role"], "controller-reviewer")
            self.assertTrue(review["direct_review_required"])
            self.assertEqual(review["review_gap"], 0)
            self.assertTrue(
                review["reviewers"][0][
                    "execution_eligible_if_separately_authorized"
                ]
            )
            self.assertEqual(review["review_quorum"]["direct_operator"], 1)
            self.assertEqual(review["review_quorum"]["external_authoritative_target"], 0)
            self.assertEqual(review["review_quorum"]["external_advisory_target"], 1)
            self.assertTrue(review["external_primary_reviewer_forbidden"])
            self.assertEqual(review["review_authority"], "controller-primary")
            self.assertEqual(review["primary_reviewer_route"], "grabowski-primary")
            self.assertTrue(review["reviewers"][0]["review_capable"])
            self.assertFalse(review["reviewers"][0]["primary_review_authority"])
            self.assertNotEqual(review["reviewers"][0]["provider_family"], "openai")

    def test_disabled_gemini_pro_review_route_preserves_scoped_writer_review_gap(self) -> None:
        for harness, state in self.state["catalog"]["harnesses"].items():
            state["available"] = harness in {"claude", "antigravity"}
        self._measure_claude()
        self._write_state()

        result = self._route(
            "architecture",
            changed_files=24,
            duration_minutes=180,
            novelty="high",
            risk_flags=["high-risk"],
            need_review=True,
            verification_policy="independent_review",
        )

        self.assertEqual("claude-opus-5.5-writer-high", result["writer_route"])
        writer = result["scoped_writer"]
        self.assertIsNotNone(writer)
        self.assertEqual([], result["reviewers"])
        self.assertEqual(1, result["review_gap"])
        self.assertEqual("no-independent-review-route", result["review_status"])
        self.assertIn("reviewer:antigravity-gemini-pro-review-high", result["excluded"])
        self.assertIn(
            "disabled or controller route",
            result["excluded"]["reviewer:antigravity-gemini-pro-review-high"],
        )
        # Flash is never silently substituted for the unavailable Pro
        # high-critical reviewer, even when the same harness is healthy.
        for route_id in (
            "antigravity-gemini-flash-high",
            "antigravity-gemini-flash-medium",
            "antigravity-gemini-flash-low",
        ):
            self.assertIn(
                "disabled or controller route",
                result["excluded"]["reviewer:" + route_id],
            )
        self.assertIn("reviewer:claude-opus-5.5-high", result["excluded"])
        self.assertIn(
            "reviewer shares the primary model lineage",
            result["excluded"]["reviewer:claude-opus-5.5-high"],
        )

    def test_codex_reviewer_preserves_provider_independence(self) -> None:
        for harness, state in self.state["catalog"]["harnesses"].items():
            state["available"] = harness == "codex"
        self.state["pools"]["openai-agentic"] = {"remaining_ratio": 0.9}
        self._write_state()

        direct = self._route("independent-review")
        self.assertEqual([], direct["reviewers"])
        self.assertEqual("no-independent-review-route", direct["review_status"])
        self.assertIn("reviewer:codex-astra-review-high", direct["excluded"])
        self.assertIn(
            "reviewer shares the primary provider family",
            direct["excluded"]["reviewer:codex-astra-review-high"],
        )

        self.state = self._fresh_state()
        for harness, state in self.state["catalog"]["harnesses"].items():
            state["available"] = harness in {"claude", "codex"}
        self._measure_claude()
        self.state["pools"]["openai-agentic"] = {"remaining_ratio": 0.9}
        self._write_state()

        delegated = self._route(
            "architecture",
            changed_files=24,
            duration_minutes=180,
            novelty="high",
            risk_flags=["high-risk"],
            need_review=True,
            verification_policy="independent_review",
        )
        self.assertEqual("claude-opus-5.5-writer-high", delegated["writer_route"])
        self.assertEqual(
            "codex-astra-review-high",
            delegated["reviewers"][0]["route"],
        )
        self.assertNotEqual(
            delegated["scoped_writer"]["provider_family"],
            delegated["reviewers"][0]["provider_family"],
        )
        self.assertNotEqual(
            delegated["scoped_writer"]["independence_group"],
            delegated["reviewers"][0]["independence_group"],
        )

    def test_delivery_scoped_writer_retains_enabled_independent_review(self) -> None:
        # Positive delivery admission must survive retirement of Gemini Pro.
        for harness, state in self.state["catalog"]["harnesses"].items():
            state["available"] = harness in {"claude", "codex"}
        self._measure_claude()
        self.state["pools"]["openai-agentic"] = {"remaining_ratio": 0.9}
        self._write_state()

        delivery = self._route(
            "architecture",
            changed_files=24,
            duration_minutes=180,
            novelty="high",
            risk_flags=["high-risk"],
            need_review=True,
            verification_policy="independent_review",
            effect_profile="delivery",
        )

        self.assertEqual("delivery", delivery["effect_profile"])
        self.assertEqual("scoped_writer", delivery["executor"])
        self.assertEqual("claude-opus-5.5-writer-high", delivery["writer_route"])
        writer = delivery["scoped_writer"]
        self.assertIsNotNone(writer)
        reviewer = delivery["reviewers"][0]
        self.assertEqual("codex-astra-review-high", reviewer["route"])
        self.assertTrue(reviewer["execution_eligible_if_separately_authorized"])
        self.assertNotEqual(writer["provider_family"], reviewer["provider_family"])
        self.assertNotEqual(writer["independence_group"], reviewer["independence_group"])
        self.assertEqual(0, delivery["review_gap"])

    def test_google_plan_evidence_distinguishes_owner_confirmation_and_metadata_scope(self) -> None:
        google = self.catalog["policy"]["subscription_routing_policy"]["plans"]["google"]
        self.assertIn("Google AI Pro (owner-confirmed 2026-12-30", google)
        self.assertIn("Antigravity baseline only", google)
        plan_evidence = self.catalog["quota_pools"]["antigravity-account"]["plan_evidence"]
        self.assertIn("agy-1.5.29-authenticated-metadata-only", plan_evidence)
        self.assertIn("account-wide-quota-unmeasured", plan_evidence)

    def test_selected_scoped_writer_fails_closed_without_independent_review_route(
        self,
    ) -> None:
        for harness, state in self.state["catalog"]["harnesses"].items():
            state["available"] = harness == "claude"
        self._measure_claude()
        self._write_state()

        result = self._route(
            "architecture",
            changed_files=24,
            duration_minutes=180,
            novelty="high",
            risk_flags=["high-risk"],
            need_review=True,
            verification_policy="independent_review",
        )

        self.assertEqual("claude-opus-5.5-writer-high", result["writer_route"])
        self.assertEqual([], result["reviewers"])
        self.assertEqual("no-independent-review-route", result["review_status"])
        self.assertIn(
            "reviewer shares the primary model lineage",
            result["excluded"]["reviewer:claude-opus-5.5-high"],
        )

    def test_fable_contrast_and_review_routes_never_become_primary_writer(self) -> None:
        coding = self._route("complex-patch", need_review=True)
        self.assertEqual(coding["decision"], "controller")
        self.assertEqual(coding["primary_role"], "controller-integrator")
        self.assertNotIn("primary", coding)
        self.assertFalse(
            any(reviewer["route"] == "claude-fable-5-contrast-high" for reviewer in coding["reviewers"])
        )

        public = {
            route["route"]: route
            for model in router.grabowski_coding_agent_catalog(include_disabled=True)["models"]
            for route in model["routes"]
        }
        retired = public["claude-fable-5-writer-high"]
        contrast = public["claude-fable-5-contrast-high"]
        reviewer = public["claude-fable-5-review-high"]
        self.assertFalse(retired["enabled"])
        self.assertTrue(retired["writer_capable"])
        self.assertFalse(retired["enabled"])
        self.assertTrue(contrast["contrast_capable"])
        self.assertFalse(contrast["review_capable"])
        self.assertTrue(contrast["writer_capable"])
        self.assertEqual(contrast["authority_role"], "scoped_writer")
        self.assertTrue(reviewer["review_capable"])
        self.assertFalse(reviewer["contrast_capable"])
        self.assertFalse(reviewer["writer_capable"])

        review = self._route("independent-review")
        all_review_routes = {
            *(item["route"] for item in review["reviewers"]),
            *(item["route"] for item in review["review_fallbacks"]),
        }
        self.assertNotIn("claude-fable-5-contrast-high", all_review_routes)
        self.assertNotIn("claude-fable-5-writer-high", all_review_routes)

    def test_grok_47_quality_and_review_policy_indexes_remain_consistent(self) -> None:
        policy = self.catalog["policy"]
        self.assertEqual(self.catalog["models"]["grok-4.7"]["quality_prior_class"], "A")
        self.assertIn("grok-4.7", policy["quality_classes"]["A"]["models"])
        self.assertIn("grok-4.6", policy["quality_classes"]["A"]["models"])
        self.assertIn("grok-4.7-review-high", policy["frontier_model_policy"]["upper_review_or_contrast_routes"])
        self.assertIn("grok-4.6-review-high", policy["frontier_model_policy"]["upper_review_or_contrast_routes"])

    def test_jules_is_a_managed_harness_not_a_ranked_model_claim(self) -> None:
        model = self.catalog["models"]["jules-managed-latest"]
        self.assertEqual(model["identity_kind"], "managed-harness-placeholder")
        self.assertTrue(model["exclude_from_model_hierarchy"])
        hierarchy_models = {
            model_id
            for group in self.catalog["policy"]["quality_classes"].values()
            for model_id in group["models"]
        }
        self.assertNotIn("jules-managed-latest", hierarchy_models)

    def test_controller_work_survives_missing_state_while_routing_probes(self) -> None:
        self.state_path.unlink()
        coding = self._route("complex-patch", need_review=True)
        self.assertEqual(coding["decision"], "controller")
        self.assertEqual(coding["review_status"], "router-state-unavailable")
        direct_review = self._route("independent-review")
        self.assertEqual(direct_review["decision"], "controller")
        self.assertEqual(direct_review["primary_role"], "controller-reviewer")
        self.assertEqual(direct_review["review_status"], "router-state-unavailable")

        self.state = self._fresh_state()
        self.state["catalog"]["observed_at"] = (
            (datetime.now(timezone.utc) - timedelta(hours=2))
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        self._write_state()
        coding = self._route("complex-patch", need_review=True)
        self.assertEqual(coding["decision"], "controller")
        self.assertEqual(coding["review_status"], "router-state-stale")
        direct_review = self._route("independent-review")
        self.assertEqual(direct_review["decision"], "controller")
        self.assertEqual(direct_review["review_status"], "router-state-stale")

        self.state = self._fresh_state()
        self.state["catalog_sha256"] = "0" * 64
        self._write_state()
        coding = self._route("complex-patch", need_review=True)
        self.assertEqual(coding["decision"], "controller")
        self.assertEqual(coding["review_status"], "router-state-catalog-mismatch")
        direct_review = self._route("independent-review")
        self.assertEqual(direct_review["decision"], "controller")
        self.assertEqual(direct_review["review_status"], "router-state-catalog-mismatch")

    def test_controller_work_and_inventory_survive_invalid_advisory_state(self) -> None:
        self.state_path.write_text("{invalid", encoding="utf-8")
        coding = self._route("complex-patch", need_review=True)
        self.assertEqual(coding["decision"], "controller")
        self.assertEqual(coding["primary_role"], "controller-integrator")
        self.assertEqual(coding["review_status"], "router-state-invalid")
        self.assertEqual(coding["review_state_error_type"], "CodingAgentRouterError")
        self.assertTrue(coding["automatic_execution_authorized"])

        direct_review = self._route("independent-review")
        self.assertEqual(direct_review["decision"], "controller")
        self.assertEqual(direct_review["primary_role"], "controller-reviewer")
        self.assertEqual(direct_review["review_status"], "router-state-invalid")

        inventory = router.grabowski_coding_agent_catalog()
        self.assertTrue(inventory["validation"]["valid"])
        self.assertEqual(inventory["state_status"], "invalid")
        self.assertEqual(inventory["state_error_type"], "CodingAgentRouterError")
        self.assertFalse(inventory["catalog_fresh"])

    def test_malformed_nested_advisory_state_cannot_block_direct_review(self) -> None:
        self.state = self._fresh_state()
        self.state["catalog"]["providers"] = []
        self._write_state()
        result = self._route("security-review")
        self.assertEqual(result["decision"], "controller")
        self.assertEqual(result["primary_role"], "controller-reviewer")
        self.assertEqual(result["review_status"], "router-state-invalid")
        self.assertEqual(result["review_state_error_type"], "AttributeError")
        self.assertEqual(result["reviewers"], [])
        self.assertTrue(result["automatic_execution_authorized"])

    def test_quota_opaque_advisory_only_route_cannot_be_automatic_scoped_writer(
        self,
    ) -> None:
        for harness, state in self.state["catalog"]["harnesses"].items():
            state["available"] = harness == "claude"
        self._write_state()

        result = self._route(
            "bounded-patch",
            changed_files=2,
            duration_minutes=30,
            novelty="medium",
        )

        self.assertEqual(result["executor"], "controller")
        self.assertEqual(result["writer_route"], "grabowski-primary")
        self.assertIsNone(result["scoped_writer"])
        self.assertEqual(result["scoped_writer_fallbacks"], [])
        self.assertEqual(result["scoped_writer_status"], "no-eligible-scoped-writer")
        for route_id in ("claude-sonnet-5-high", "claude-sonnet-5-medium"):
            self.assertIn(f"scoped-writer:{route_id}", result["excluded"] )
            self.assertIn(
                "automatic scoped-writer execution is forbidden",
                result["excluded"][f"scoped-writer:{route_id}"][0],
            )

    def test_known_quota_reenables_automatic_scoped_writer(self) -> None:
        for harness, state in self.state["catalog"]["harnesses"].items():
            state["available"] = harness == "claude"
        self._measure_claude()
        self._write_state()

        result = self._route(
            "complex-patch",
            risk_flags=["high-risk"],
            changed_files=2,
            duration_minutes=30,
            novelty="medium",
        )

        self.assertEqual(result["executor"], "scoped_writer")
        self.assertEqual(result["scoped_writer_status"], "recommended")
        self.assertIsNotNone(result["scoped_writer"])
        self.assertTrue(
            result["scoped_writer"]["execution_eligible_if_separately_authorized"]
        )
        self.assertEqual(result["writer_route"], result["scoped_writer"]["route"])
        # The Sonnet writers name a moving alias, which no event can prove.
        alias_only = self._route(
            "bounded-patch",
            changed_files=2,
            duration_minutes=30,
            novelty="medium",
        )
        self.assertEqual(alias_only["executor"], "controller")
        self.assertIsNone(alias_only["scoped_writer"])

    def test_candidate_effect_profile_remains_the_byte_compatible_default(self) -> None:
        implicit = self._route("bounded-patch")
        explicit = self._route("bounded-patch", effect_profile="candidate")
        self.assertEqual(implicit, explicit)
        self.assertEqual("candidate", implicit["effect_profile"])

    def test_advisory_only_reviewer_remains_visible_but_keeps_review_gap_open(
        self,
    ) -> None:
        original_rank_routes = router._rank_routes

        def rank_routes_with_advisory_reviewer(
            task_class: str,
            catalog: dict,
            state: dict,
            route_derivations: dict | None = None,
            **inputs: object,
        ) -> tuple[list[dict], dict[str, list[str]]]:
            if inputs.get("reviewer") is True:
                return (
                    [
                        {
                            "route": "advisory-review",
                            "execution_eligible_if_separately_authorized": False,
                        }
                    ],
                    {},
                )
            return original_rank_routes(
                task_class,
                catalog,
                state,
                route_derivations=route_derivations,
                **inputs,
            )

        with mock.patch.object(
            router, "_rank_routes", side_effect=rank_routes_with_advisory_reviewer
        ):
            result = self._route(
                "bounded-patch",
                changed_files=2,
                duration_minutes=30,
                novelty="medium",
                verification_policy="independent_review",
                effect_profile="candidate",
            )

        self.assertEqual(result["reviewers"][0]["route"], "advisory-review")
        self.assertEqual(result["review_status"], "recommended")
        self.assertEqual(result["review_gap"], 1)

    def test_delivery_promotes_executable_reviewer_fallback(
        self,
    ) -> None:
        for harness, state in self.state["catalog"]["harnesses"].items():
            state["available"] = harness == "claude"
        self._measure_claude()
        self._write_state()
        original_rank_routes = router._rank_routes

        def rank_routes_with_mixed_reviewers(
            task_class: str,
            catalog: dict,
            state: dict,
            route_derivations: dict | None = None,
            **inputs: object,
        ) -> tuple[list[dict], dict[str, list[str]]]:
            if inputs.get("reviewer") is True:
                return (
                    [
                        {
                            "route": "advisory-review",
                            "execution_eligible_if_separately_authorized": False,
                        },
                        {
                            "route": "executable-review",
                            "execution_eligible_if_separately_authorized": True,
                        },
                    ],
                    {},
                )
            return original_rank_routes(
                task_class,
                catalog,
                state,
                route_derivations=route_derivations,
                **inputs,
            )

        with mock.patch.object(
            router, "_rank_routes", side_effect=rank_routes_with_mixed_reviewers
        ):
            candidate = self._route(
                "complex-patch",
                risk_flags=["high-risk"],
                changed_files=2,
                duration_minutes=30,
                novelty="medium",
                verification_policy="independent_review",
                effect_profile="candidate",
            )
            delivery = self._route(
                "complex-patch",
                risk_flags=["high-risk"],
                changed_files=2,
                duration_minutes=30,
                novelty="medium",
                verification_policy="independent_review",
                effect_profile="delivery",
            )

        self.assertEqual(candidate["reviewers"][0]["route"], "advisory-review")
        self.assertEqual(
            candidate["review_fallbacks"][0]["route"], "executable-review"
        )
        self.assertEqual(candidate["review_gap"], 0)
        self.assertEqual(delivery["reviewers"][0]["route"], "executable-review")
        self.assertTrue(
            delivery["reviewers"][0][
                "execution_eligible_if_separately_authorized"
            ]
        )
        self.assertEqual(delivery["review_fallbacks"][0]["route"], "advisory-review")
        self.assertEqual(delivery["review_gap"], 0)

    def test_delivery_effect_profile_fails_closed_when_independent_model_is_disabled(self) -> None:
        for harness, state in self.state["catalog"]["harnesses"].items():
            state["available"] = harness in {"claude", "antigravity"}
        self._measure_claude()
        self.state["pools"]["antigravity-gemini"] = {"remaining_ratio": 0.9}
        self.state["pools"]["antigravity-account"] = {"remaining_ratio": 0.9}
        self._write_state()

        # A healthy writer and Antigravity subscription do not make an
        # unavailable independent Pro reviewer an authorized fallback.
        with self.assertRaisesRegex(
            router.CodingAgentRouterError,
            "requires an available independent reviewer route",
        ):
            self._route(
                "complex-patch",
                risk_flags=["high-risk"],
                changed_files=2,
                duration_minutes=30,
                novelty="medium",
                verification_policy="independent_review",
                effect_profile="delivery",
            )

    def test_delivery_effect_profile_rejects_deterministic_verification(self) -> None:
        with self.assertRaisesRegex(
            router.CodingAgentRouterError,
            "requires verification_policy=independent_review",
        ):
            self._route(
                "bounded-patch",
                verification_policy="deterministic",
                effect_profile="delivery",
            )

    def test_delivery_effect_profile_fails_closed_on_controller_route(self) -> None:
        with self.assertRaisesRegex(
            router.CodingAgentRouterError, "requires an eligible scoped_writer"
        ):
            self._route("security-review", effect_profile="delivery")

    def test_spark_catalog_route_is_lane_writer_not_contrast_alias(self) -> None:
        validation = router._validate_catalog(self.catalog)
        self.assertTrue(validation["valid"])
        model = self.catalog["models"]["gpt-5.3-codex-spark"]
        pool = self.catalog["quota_pools"]["openai-codex-spark"]
        route = next(
            item for item in self.catalog["routes"] if item["id"] == "codex-spark-low"
        )
        self.assertEqual("live-verified-via-codex-app-server", model["availability"])
        self.assertEqual("codex_bengalfox", pool["provider_limit_id"])
        self.assertEqual(0, pool["marginal_cost_usd"])
        self.assertFalse(pool["payg_fallback_allowed"])
        self.assertFalse(pool["automatic_overage"])
        self.assertFalse(route.get("contrast_only", False))
        self.assertEqual(["openai-codex-spark"], route["quota_pools"])
        self.assertEqual(
            ["mechanical", "triage", "docs", "tests"], route["task_classes"]
        )

    def test_separate_spark_quota_enables_low_risk_scoped_writer(self) -> None:
        self.state["pools"]["openai-agentic"] = {
            "status": "exhausted",
            "remaining_ratio": 0.0,
            "reset_at": (
                datetime.now(timezone.utc) + timedelta(hours=6)
            ).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "verified_at": datetime.now(timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z"),
        }
        self.state["pools"]["openai-codex-spark"] = {
            "status": "available",
            "remaining_ratio": 1.0,
            "reset_at": (
                datetime.now(timezone.utc) + timedelta(days=6)
            ).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "verified_at": datetime.now(timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z"),
        }
        self._write_state()

        result = self._route(
            "docs",
            changed_files=1,
            duration_minutes=15,
            novelty="low",
            need_review=False,
        )

        self.assertEqual("scoped_writer", result["executor"])
        self.assertEqual("codex-spark-low", result["writer_route"])
        self.assertEqual("codex-spark-low", result["scoped_writer"]["route"])
        self.assertTrue(
            result["scoped_writer"]["execution_eligible_if_separately_authorized"]
        )
        self.assertNotIn(
            "codex-spark-low",
            " ".join(result["excluded"].get("scoped-writer:codex-spark-low", [])),
        )

    def test_unknown_spark_quota_remains_advisory_and_cannot_write(self) -> None:
        self.state["pools"]["openai-agentic"] = {
            "status": "exhausted",
            "remaining_ratio": 0.0,
            "reset_at": (
                datetime.now(timezone.utc) + timedelta(hours=6)
            ).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "verified_at": datetime.now(timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z"),
        }
        self.state["pools"]["openai-codex-spark"] = {
            "status": "unknown",
            "verified_at": datetime.now(timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z"),
        }
        # Keep the assertion scoped to Spark: the newly executable Ox writer
        # is an independent valid fallback and would otherwise satisfy docs.
        self.state["catalog"]["harnesses"]["opencode"]["available"] = False
        self._write_state()

        result = self._route(
            "docs",
            changed_files=1,
            duration_minutes=15,
            novelty="low",
            need_review=False,
        )

        self.assertEqual("controller", result["executor"])
        self.assertIsNone(result["scoped_writer"])
        self.assertEqual([], result["scoped_writer_fallbacks"])
        self.assertIn("scoped-writer:codex-spark-low", result["excluded"])
        self.assertIn(
            "automatic scoped-writer execution is forbidden",
            result["excluded"]["scoped-writer:codex-spark-low"][0],
        )

    def test_ox_alpha_preview_contract_is_retired_fail_closed(self) -> None:
        validation = router._validate_catalog(self.catalog)
        self.assertTrue(validation["valid"])
        routes = {item["id"]: item for item in self.catalog["routes"]}
        writer = routes["opencode-openrouter-ox-alpha-free-preview"]
        reviewer = routes["opencode-openrouter-ox-alpha-review-preview"]
        pool = self.catalog["quota_pools"]["openrouter-ox-alpha-preview"]
        model = self.catalog["models"]["ox-alpha"]

        self.assertFalse(writer["enabled"])
        self.assertFalse(reviewer["enabled"])
        self.assertEqual(model["provider_family"], "z-ai")
        self.assertEqual(model["family"], "z-ai-glm-5.3-flash")
        self.assertEqual(pool["cost_mode"], "retired-preview")
        self.assertIsNone(pool["marginal_cost_usd"])
        self.assertEqual(pool["max_concurrency"], 0)
        self.assertIn("paid z-ai/glm-5.3-flash", pool["blocked_reason"])
        self.assertIn("z-ai/glm-5.3-flash:free", pool["blocked_reason"])

    def test_retired_ox_alpha_routes_never_score_even_with_historical_live_state(self) -> None:
        routes = {item["id"]: item for item in self.catalog["routes"]}
        state = self._fresh_state()
        state["catalog"]["providers"]["opencode"]["models"] = [
            "openrouter/stealth/ox-alpha"
        ]
        state["catalog"]["providers"]["openrouter"] = {
            "available": True,
            "model_id": "stealth/ox-alpha",
            "price_source": "public-models-api",
            "zero_price_verified": True,
        }
        state["catalog"]["verified_quota_pools"] = [
            "openrouter-ox-alpha-preview"
        ]
        for route_id, reviewer, task_class in (
            ("opencode-openrouter-ox-alpha-free-preview", False, "architecture"),
            ("opencode-openrouter-ox-alpha-review-preview", True, "security-review"),
        ):
            with self.subTest(route=route_id):
                score, _, _, _, exclusion, execution = router._score_route(
                    routes[route_id],
                    task_class,
                    self.catalog,
                    state,
                    changed_files=20,
                    duration_minutes=180,
                    novelty="high",
                    risk_flags=["public-context"],
                    latency_priority=False,
                    reviewer=reviewer,
                    previous_group="openai-controller" if reviewer else None,
                    previous_provider="openai" if reviewer else None,
                )
                self.assertIsNone(score)
                self.assertFalse(execution)
                self.assertEqual(exclusion, ["disabled or controller route"])

    def test_retired_ox_alpha_pool_rejects_pre_retirement_override_catalog(self) -> None:
        legacy_catalog = json.loads(json.dumps(self.catalog))
        legacy_pool = legacy_catalog["quota_pools"]["openrouter-ox-alpha-preview"]
        legacy_pool.pop("blocked_reason", None)
        legacy_pool.update(
            {
                "cost_mode": "temporary-free-account",
                "marginal_cost_usd": 0,
                "max_concurrency": 1,
                "payg_fallback_allowed": False,
                "credits_allowed": False,
                "freshness_seconds": 7200,
                "unknown_execution": "allowed-while-fresh-zero-cost-preview",
            }
        )
        state = self._fresh_state()
        state["pools"]["openrouter-ox-alpha-preview"] = {
            "status": "available",
            "active_sessions": 0,
            "verified_at": router._utc_now().isoformat(),
        }
        allowed, reasons, _, execution = router._pool_gate(
            "openrouter-ox-alpha-preview",
            legacy_catalog,
            state,
            critical=False,
        )
        self.assertFalse(allowed)
        self.assertFalse(execution)
        self.assertEqual(reasons, ["retired Ox Alpha preview pool"])

    def test_no_enabled_route_substitutes_paid_or_unverified_glm_flash(self) -> None:
        enabled = [
            route for route in self.catalog["routes"]
            if route.get("enabled") is True
        ]
        argv = [
            str(arg)
            for route in enabled
            for arg in route.get("argv_prefix", [])
        ]
        self.assertNotIn("openrouter/z-ai/glm-5.3-flash", argv)
        self.assertNotIn("openrouter/z-ai/glm-5.3-flash:free", argv)

    def test_controller_owned_work_has_no_scoped_writer(self) -> None:
        result = self._route("deployment")
        self.assertEqual(result["decision"], "controller")
        self.assertTrue(result["automatic_execution_authorized"])
        self.assertFalse(result["scoped_writer_allowed"])
        self.assertIsNone(result["scoped_writer"])
        self.assertEqual(result["scoped_writer_status"], "controller-only")
        self.assertEqual(result["executor"], "controller")
        self.assertEqual(result["writer_route"], "grabowski-primary")

    def test_critical_default_routes_to_substantive_self_review_without_provider_gap(self) -> None:
        result = self._route(
            "complex-patch", need_review=False, novelty="high",
            risk_flags=["security-sensitive", "private-context"],
        )
        self.assertEqual(result["verification_policy"], "self_review")
        self.assertTrue(result["verification_floor"]["required"])
        self.assertTrue(result["self_review_required"])
        self.assertFalse(result["independent_review_required"])
        self.assertEqual(result["review_gap"], 0)
        self.assertEqual(result["review_quorum"]["external_advisory_target"], 0)
        self.assertFalse(result["external_review_selection_allowed"])
        self.assertEqual(result["review_status"], "self-review-required")

    def test_explicit_independent_review_still_requires_an_external_provider(self) -> None:
        result = self._route(
            "complex-patch", need_review=True, novelty="high",
            risk_flags=["high-risk"],
        )
        self.assertEqual(result["verification_policy"], "independent_review")
        self.assertTrue(result["independent_review_required"])
        self.assertEqual(result["review_quorum"]["external_advisory_target"], 1)

    def test_low_risk_explicit_self_review_is_not_deterministic_waiver(self) -> None:
        result = self._route(
            "bounded-patch", need_review=False, novelty="low",
            risk_flags=[], verification_policy="self_review",
        )
        self.assertEqual(result["verification_policy"], "self_review")
        self.assertTrue(result["self_review_required"])
        self.assertFalse(result["independent_review_required"])
        self.assertFalse(result["verification_floor"]["required"])

    def test_verification_floor_blocks_downgrades_but_keeps_low_risk_axis(self) -> None:
        floored = self._route(
            "complex-patch", need_review=False, novelty="medium", risk_flags=[]
        )
        self.assertEqual(floored["verification_policy"], "self_review")
        self.assertTrue(floored["verification_floor"]["required"])
        self.assertEqual(floored["verification_floor"]["reasons"], ["task_class:complex-patch"])
        self.assertTrue(floored["self_review_required"])
        self.assertFalse(floored["independent_review_required"])
        self.assertEqual(floored["review_gap"], 0)
        with self.assertRaisesRegex(
            router.CodingAgentRouterError, "verification floor requires"
        ):
            self._route(
                "complex-patch",
                need_review=False,
                novelty="medium",
                risk_flags=[],
                verification_policy="deterministic",
            )
        with self.assertRaisesRegex(
            router.CodingAgentRouterError, "separate contrast surface"
        ):
            self._route(
                "complex-patch",
                need_review=False,
                novelty="medium",
                risk_flags=[],
                verification_policy="competition",
            )
        explicit_review = self._route(
            "bounded-patch",
            need_review=False,
            novelty="low",
            risk_flags=[],
            verification_policy="independent_review",
        )
        self.assertTrue(explicit_review["independent_review_required"])
        self.assertEqual(explicit_review["review_task_class"], "independent-review")
        self.assertEqual(explicit_review["review_quorum"]["external_advisory_target"], 1)
        high_novelty = self._route("bounded-patch", need_review=False, novelty="high", risk_flags=[])
        self.assertEqual(high_novelty["verification_policy"], "self_review")
        self.assertEqual(high_novelty["verification_floor"]["reasons"], ["novelty:high"])
        high_risk = self._route("bounded-patch", need_review=False, novelty="medium", risk_flags=["high-risk"])
        self.assertEqual(high_risk["verification_policy"], "self_review")
        self.assertEqual(high_risk["verification_floor"]["reasons"], ["risk_flag:high-risk"])
        established_critical = self._route(
            "bounded-patch",
            need_review=False,
            novelty="medium",
            risk_flags=["schema", "concurrency", "deployment"],
        )
        self.assertEqual(established_critical["verification_policy"], "self_review")
        self.assertEqual(
            established_critical["verification_floor"]["reasons"],
            ["risk_flag:concurrency", "risk_flag:deployment", "risk_flag:schema"],
        )
        private_context = self._route(
            "bounded-patch",
            need_review=False,
            novelty="medium",
            risk_flags=["private-context", "user_data"],
        )
        self.assertEqual(private_context["verification_policy"], "deterministic")
        self.assertFalse(private_context["verification_floor"]["required"])
        private_floored = self._route(
            "bounded-patch",
            need_review=False,
            novelty="high",
            risk_flags=["private-context", "user_data"],
        )
        self.assertEqual(private_floored["verification_policy"], "self_review")
        self.assertTrue(private_floored["self_review_required"])
        self.assertFalse(private_floored["independent_review_required"])
        self.assertFalse(private_floored["external_review_selection_allowed"])
        self.assertEqual(
            private_floored["external_review_block_reasons"],
            ["sensitive_context:private-context", "sensitive_context:user_data"],
        )
        self.assertEqual(private_floored["reviewers"], [])
        self.assertEqual(private_floored["review_gap"], 0)
        self.assertEqual(private_floored["review_status"], "self-review-required")
        security = self._route(
            "bounded-patch",
            need_review=False,
            novelty="medium",
            risk_flags=["security-sensitive", "public-context"],
        )
        self.assertEqual(security["review_task_class"], "security-review")
        security_direct = self._route(
            "independent-review",
            need_review=False,
            novelty="medium",
            risk_flags=["security-sensitive", "public-context"],
        )
        self.assertEqual(security_direct["review_task_class"], "security-review")
        direct_review = self._route(
            "independent-review",
            need_review=False,
            novelty="low",
            risk_flags=[],
        )
        self.assertEqual(direct_review["verification_policy"], "independent_review")
        self.assertTrue(direct_review["independent_review_required"])
        with self.assertRaisesRegex(
            router.CodingAgentRouterError,
            "independent review task requires verification_policy=independent_review",
        ):
            self._route(
                "independent-review",
                need_review=False,
                novelty="low",
                risk_flags=[],
                verification_policy="deterministic",
            )
        deterministic = self._route("bounded-patch", need_review=False, novelty="low", risk_flags=[])
        self.assertEqual(deterministic["verification_policy"], "deterministic")
        self.assertFalse(deterministic["verification_floor"]["required"])
        self.assertIsNone(deterministic["review_task_class"])
        competition = self._route("bounded-patch", need_review=False, novelty="low", risk_flags=[], verification_policy="competition")
        self.assertEqual(competition["verification_policy"], "competition")
        self.assertFalse(competition["independent_review_required"])
        self.assertIsNone(competition["review_task_class"])
        self.assertEqual(competition["executor"], deterministic["executor"])
        with self.assertRaisesRegex(router.CodingAgentRouterError, "need_review requires"):
            self._route("bounded-patch", need_review=True, novelty="low", risk_flags=[], verification_policy="competition")


    def test_delivery_requires_an_available_independent_reviewer(self) -> None:
        for harness, state in self.state["catalog"]["harnesses"].items():
            state["available"] = harness == "claude"
        self._measure_claude()
        self._write_state()
        with self.assertRaisesRegex(
            router.CodingAgentRouterError, "available independent reviewer"
        ):
            self._route(
                "complex-patch",
                need_review=True,
                novelty="medium",
                risk_flags=["high-risk"],
                effect_profile="delivery",
            )

    def test_delivery_rejects_advisory_only_independent_reviewer(self) -> None:
        for harness, state in self.state["catalog"]["harnesses"].items():
            state["available"] = harness in {"claude", "antigravity"}
        self._measure_claude()
        self._write_state()
        original_rank_routes = router._rank_routes

        def rank_routes_with_advisory_reviewer(
            task_class: str,
            catalog: dict,
            state: dict,
            route_derivations: dict | None = None,
            **inputs: object,
        ) -> tuple[list[dict], dict[str, list[str]]]:
            if inputs.get("reviewer") is True:
                return (
                    [
                        {
                            "route": "advisory-review",
                            "execution_eligible_if_separately_authorized": False,
                        }
                    ],
                    {},
                )
            return original_rank_routes(
                task_class,
                catalog,
                state,
                route_derivations=route_derivations,
                **inputs,
            )

        with mock.patch.object(
            router, "_rank_routes", side_effect=rank_routes_with_advisory_reviewer
        ):
            with self.assertRaisesRegex(
                router.CodingAgentRouterError,
                "requires an available independent reviewer route",
            ):
                self._route(
                    "complex-patch",
                    risk_flags=["high-risk"],
                    changed_files=2,
                    duration_minutes=30,
                    novelty="medium",
                    verification_policy="independent_review",
                    effect_profile="delivery",
                )

    def test_request_validation_rejects_coercive_values(self) -> None:
        with self.assertRaisesRegex(router.CodingAgentRouterError, "boolean"):
            router.grabowski_coding_agent_catalog(include_disabled="false")  # type: ignore[arg-type]
        with self.assertRaisesRegex(router.CodingAgentRouterError, "changed_files"):
            router.grabowski_coding_agent_route("complex-patch", changed_files=True)  # type: ignore[arg-type]
        with self.assertRaisesRegex(router.CodingAgentRouterError, "unknown"):
            router.grabowski_coding_agent_route("invented-task")
        with self.assertRaisesRegex(router.CodingAgentRouterError, "novelty"):
            router.grabowski_coding_agent_route(
                "complex-patch",
                novelty=["high"],  # type: ignore[arg-type]
            )

    def test_recommendation_keeps_controller_integration_authoritative(
        self,
    ) -> None:
        self._measure_claude()
        self._write_state()
        result = self._route("complex-patch", risk_flags=["high-risk"])
        self.assertEqual(result["decision"], "controller")
        self.assertEqual(result["controller"], "grabowski-primary")
        self.assertEqual(result["primary_role"], "controller-integrator")
        self.assertEqual(result["integration_owner"], "controller")
        self.assertIn(result["executor"], {"controller", "scoped_writer"})
        if result["executor"] == "scoped_writer":
            self.assertEqual(result["writer_route"], result["scoped_writer"]["route"])
        else:
            self.assertEqual(result["writer_route"], "grabowski-primary")
        self.assertEqual(result["effect_profile"], "candidate")
        self.assertEqual(result["verification_policy"], "independent_review")
        self.assertFalse(result["direct_implementation_required"])
        self.assertFalse(result["external_primary_writer_forbidden"])
        self.assertTrue(result["capacity_fallback_to_external_writer"])
        self.assertTrue(result["automatic_execution_authorized"])
        self.assertTrue(result["single_mutating_writer"])
        self.assertEqual(
            result["single_mutating_writer_scope"],
            "overlapping-resource-lane",
        )
        self.assertFalse(result["external_results_advisory"])
        self.assertEqual(result["external_results_authority"], "role-dependent")
        self.assertIsNotNone(result["scoped_writer"])
        self.assertTrue(result["contrast_programming"]["requires_explicit_request"])
        self.assertFalse(result["contrast_programming"]["automatic_patch_apply"])
        self.assertEqual(
            result["contrast_programming"]["route_tool"],
            "grabowski_coding_agent_route",
        )
        self.assertIn("execution_authority", result["does_not_establish"])
        self.assertIn("merge_readiness", result["does_not_establish"])

    def test_runtime_capability_and_packaging_integration_is_declared(self) -> None:
        runtime = (ROOT / "src" / "grabowski_runtime.py").read_text(encoding="utf-8")
        mcp_source = (ROOT / "src" / "grabowski_mcp.py").read_text(encoding="utf-8")
        capabilities = (ROOT / "src" / "grabowski_capabilities.py").read_text(
            encoding="utf-8"
        )
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("import grabowski_coding_agent_router", runtime)
        for tool_name in (
            "grabowski_coding_agent_catalog",
            "grabowski_coding_agent_route",
        ):
            self.assertIn(f'"{tool_name}": ()', mcp_source)
            self.assertIn(f'"{tool_name}": {{', capabilities)
        self.assertIn('"grabowski_coding_agent_router"', pyproject)

    def test_module_exposes_both_read_only_tool_functions(self) -> None:
        self.assertTrue(callable(router.grabowski_coding_agent_catalog))
        self.assertTrue(callable(router.grabowski_coding_agent_route))
        self.assertTrue(callable(router.canonical_execution_route))


class ClaudeStatuslineRouterAdvisoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 12, 25, 20, 0, tzinfo=timezone.utc)
        self.pool = {
            "status": "unknown", "reserve_floor": 0.3,
            "cost_mode": "subscription_included",
        }
        self.receipt = {
            "source": "claude-code-statusline-advisory-v1",
            "status": "unknown", "advisory_only": True,
            "execution_authorized": False, "paid_fallback_authorized": False,
            "model": "claude-opus-5-6", "first_seen_at": self.now.isoformat(),
            "windows": {
                "five_hour": {"used_percentage": 20.0, "resets_at": int((self.now + timedelta(hours=4)).timestamp())},
                "seven_day": {"used_percentage": 40.0, "resets_at": int((self.now + timedelta(days=3)).timestamp())},
            },
        }

    def test_statusline_display_has_no_execution_effect(self) -> None:
        with mock.patch.object(router, "_utc_now", return_value=self.now):
            baseline = router._quota_view(self.pool, None, current=True)
            result = router._quota_view(self.pool, self.receipt, current=True)
        self.assertEqual("unknown", result["quota_status"])
        self.assertIsNone(result["remaining_ratio"])
        self.assertIsNone(result["verified_at"])
        self.assertIsNone(result["source"])
        advisory = result.pop("statusline_advisory")
        self.assertEqual(result, baseline)
        self.assertFalse(advisory["execution_authorized"])
        self.assertIsNone(advisory["provider_observed_at"])
        self.assertIn("account or cloud executor binding", advisory["does_not_establish"])

    def test_expired_or_untrusted_statusline_never_changes_normal_quota(self) -> None:
        for changed in (
            {"execution_authorized": True}, {"paid_fallback_authorized": True},
            {"status": "available"}, {"advisory_only": False},
            {"first_seen_at": (self.now - timedelta(hours=2)).isoformat()},
            {"first_seen_at": (self.now + timedelta(seconds=1)).isoformat()},
            {"windows": {"five_hour": {"used_percentage": False, "resets_at": 1}}},
            {"windows": {"five_hour": {
                "used_percentage": 10**400,
                "resets_at": int((self.now + timedelta(hours=4)).timestamp())}}},
            {"first_seen_at": "0001-01-01T00:00:00+14:00"},
        ):
            with self.subTest(changed=changed), mock.patch.object(router, "_utc_now", return_value=self.now):
                data = router._quota_view(self.pool, {**self.receipt, **changed}, current=True)
                self.assertNotIn("statusline_advisory", data)
                self.assertEqual("unknown", data["quota_status"])
                self.assertIsNone(data["remaining_ratio"])
        with mock.patch.object(router, "_utc_now", return_value=self.now):
            data = router._quota_view(self.pool, self.receipt, current=False)
            self.assertNotIn("statusline_advisory", data)


class ClaudeProviderEventTests(unittest.TestCase):
    """Only a complete, fresh and surface-bound provider event may open a route."""

    setUp = CodingAgentRouterTests.setUp
    tearDown = CodingAgentRouterTests.tearDown
    _fresh_state = CodingAgentRouterTests._fresh_state
    _write_state = CodingAgentRouterTests._write_state
    _probe_claude_login = CodingAgentRouterTests._probe_claude_login
    _store = CodingAgentRouterTests._store_claude_event
    LOGIN = CodingAgentRouterTests.CLAUDE_LOGIN

    def _info(self, **changes: object) -> dict:
        now = int(datetime.now(timezone.utc).timestamp())
        return {
            "status": "allowed", "rateLimitType": "five_hour", "resetsAt": now + 9000,
            "overageStatus": "rejected", "isUsingOverage": False,
            "unifiedWindows": {
                "five_hour": {"utilization": 0.43, "resetsAt": now + 9000, "status": "allowed"},
                "seven_day": {"utilization": 0.45, "resetsAt": now + 90000, "status": "allowed"},
            },
            **changes,
        }

    def _project(self, info: object, **changes: object) -> dict:
        return router.project_claude_rate_limit(info, **{
            "surface": "claude-code", "model": "claude-opus-5-5", "session_id": "s-1",
            "observed_at": datetime.now(timezone.utc), "execution_verified": True,
            "account_binding_sha256": self.LOGIN, **changes,
        })

    def _gate(self, *, critical: bool = False) -> tuple:
        return router._pool_gate("claude-pro", self.catalog, self.state, critical=critical)

    def _health(self, route_id: str) -> dict:
        route = next(item for item in self.catalog["routes"] if item["id"] == route_id)
        return router._catalog_route_health(
            route, self.catalog, self.state, current=True, grok_current=True)

    def test_tightest_window_wins(self) -> None:
        observed = self._project(self._info())
        self.assertEqual(("available", 0.55, "seven_day"), (
            observed["status"], observed["remaining_ratio"], observed["limiting_window"]))
        info = self._info()
        info["unifiedWindows"]["seven_day_opus"] = {
            "utilization": 0.9, "resetsAt": info["resetsAt"] + 5}
        self.assertEqual(0.1, self._project(info)["remaining_ratio"])
        named_only = self._info(rateLimitType="seven_day_opus", utilization=0.8)
        self.assertEqual("seven_day_opus", self._project(named_only)["limiting_window"])

    def test_incomplete_paid_or_unbound_events_stay_unknown(self) -> None:
        past = int(datetime.now(timezone.utc).timestamp()) - 1
        window = self._info()["unifiedWindows"]["five_hour"]
        cases = [None, [], {}, self._info(unifiedWindows=None), self._info(status="odd"),
                 self._info(unifiedWindows={"five_hour": window}),
                 self._info(rateLimitType="seven_day_opus"),
                 self._info(overageStatus="allowed"), self._info(overageStatus=None),
                 self._info(isUsingOverage=None), self._info(status=["allowed"]),
                 self._info(rateLimitType=["five_hour"]), self._info(rateLimitType={})]
        for value in (None, True, "0.1", -0.1, float("nan"), 10**400):
            cases.append(self._info(unifiedWindows={
                "five_hour": {**window, "utilization": value}, "seven_day": window}))
        for value in (None, past, 1.5, True, 10**20):
            cases.append(self._info(unifiedWindows={
                "five_hour": {**window, "resetsAt": value}, "seven_day": window}))
        for info in cases:
            with self.subTest(info=info):
                observed = self._project(info)
                self.assertEqual(("unknown", None, False), (
                    observed["status"], observed["remaining_ratio"],
                    observed["paid_fallback_excluded"]))
        for changes in ({"model": "opus"}, {"model": None}, {"session_id": None},
                        {"session_id": "\ud800"}):
            with self.subTest(changes=changes):
                self.assertEqual("unknown", self._project(self._info(), **changes)["status"])

    def test_refusal_and_overage_use_are_exhausted(self) -> None:
        for info, reason in (
            (self._info(status="rejected"), "provider_rejected"),
            (self._info(status="rejected", unifiedWindows=None), "provider_rejected"),
            (self._info(isUsingOverage=True), "paid_overage_in_use"),
            (self._info(status="rejected", rateLimitType=[]), "provider_rejected"),
            (self._info(status="rejected", unifiedWindows={
                "five_hour": {"utilization": 10**400}}), "provider_rejected"),
        ):
            with self.subTest(reason=reason):
                observed = self._project(info)
                self.assertEqual(("exhausted", 0.0, reason), (
                    observed["status"], observed["remaining_ratio"], observed["reason"]))
                self.assertIsNotNone(observed["reset_at"])

    def _writer(self, task_class: str) -> dict:
        ranked, _ = router._rank_routes(
            task_class, self.catalog, self.state, changed_files=3, duration_minutes=60,
            novelty="normal", risk_flags=["high-risk"], latency_priority=False,
            reviewer=False, previous_group=None, previous_provider=None)
        return next(item for item in ranked if item["route"] == "claude-opus-5.5-writer-high")

    def _writer_admission(self) -> dict:
        self._write_state()
        route = next(item for item in self.catalog["routes"]
                     if item["id"] == "claude-opus-5.5-writer-high")
        return router.coding_agent_pre_dispatch_admission(
            [*route["argv_prefix"], "-p", "Edit files"], cwd=str(self.root))

    def _assert_writer(self, admitted: bool, reason: str | None = None) -> None:
        """Selection, the last gate before the start and the catalog agree."""
        for task_class in ("architecture", "complex-patch", "deep-debug", "migration"):
            writer = self._writer(task_class)
            self.assertEqual("scoped-writer", writer["route_role"])
            self.assertIs(admitted, writer["execution_eligible_if_separately_authorized"])
            exclusion = router._automatic_scoped_writer_exclusion_reason(writer)
            self.assertIs(admitted, exclusion is None)
        admission = self._writer_admission()
        self.assertIs(admitted, admission["admitted"], admission)
        self.assertEqual("available" if admitted else "degraded",
                         self._health("claude-opus-5.5-writer-high")["status"])
        if reason is not None:
            self.assertIn(reason, admission["quota_pools"][0]["reasons"])

    def test_unknown_quota_permits_a_cost_safe_exact_model_attempt(self) -> None:
        self.assertEqual((True, ["quota is opaque"], 0.55, True), self._gate())
        self._assert_writer(True)
        self.assertIn("quota unverified", self._health("claude-opus-5.5-writer-high")["reason"])
        view = router.grabowski_coding_agent_catalog()["quota_pool_runtime"]["claude-pro"]
        self.assertEqual(("unknown", None), (view["quota_status"], view["remaining_ratio"]))
        # Neither the model behind an event nor a low remainder decides any more.
        self._probe_claude_login()
        info = self._info()
        info["unifiedWindows"]["five_hour"]["utilization"] = 0.95
        for changes in ({}, {"model": "claude-sonnet-5-5"}, {"execution_verified": False}):
            with self.subTest(changes=changes):
                self._store(self._project(info, **changes))
                self.assertEqual((True, ["remaining=0.05"]), self._gate()[:2])
                self._assert_writer(True)

    def test_unproven_cost_safety_blocks_the_writer_despite_ample_quota(self) -> None:
        self._probe_claude_login()
        self._store(self._project(self._info()))
        self._assert_writer(True)
        claude = self.state["catalog"]["providers"]["claude"]
        good = claude["auth"]
        login = "subscription login is not proven"
        credits = "usage credits are not confirmed off for this account"
        for change, reason in (
            ({"auth_method": "oauth_token"}, login),
            ({"subscription_type": "team"}, login),
            ({"usage_credits_off_confirmed": False}, credits),
            ({"usage_credits_off_confirmed": None}, credits),
        ):
            with self.subTest(change=change):
                claude["auth"] = {**good, **change}
                self._assert_writer(False, reason)
                self._write_state()
                review = next(item for item in self.catalog["routes"]
                              if item["id"] == "claude-opus-5.5-high")
                admission = router.coding_agent_pre_dispatch_admission(
                    [*review["argv_prefix"], "-p", "Review"], cwd=str(self.root))
                self.assertFalse(admission["admitted"])
                if admission["quota_pools"]:
                    self.assertIn(reason, admission["quota_pools"][0]["reasons"])
        claude["auth"] = {**good, "auth_method": None}
        self.assertFalse(self._writer_admission()["admitted"])
        for field in ("automatic_overage", "credits_allowed", "payg_fallback_allowed"):
            catalog = json.loads(json.dumps(self.catalog))
            catalog["quota_pools"]["claude-pro"][field] = True
            self.assertFalse(router._pool_gate(
                "claude-pro", catalog, self.state, critical=True)[0])

    def test_login_change_after_the_probe_blocks_the_start(self) -> None:
        self._write_state()
        good = self.state["catalog"]["providers"]["claude"]["auth"]
        login = "subscription login is not proven"
        routes = [next(item for item in self.catalog["routes"] if item["id"] == route_id)
                  for route_id in ("claude-opus-5.5-writer-high", "claude-opus-5.5-high")]

        def reasons() -> list[list[str]]:
            admissions = [router.coding_agent_pre_dispatch_admission(
                [*route["argv_prefix"], "-p", "Work"], cwd=str(self.root)) for route in routes]
            return [[] if item["admitted"] else item["quota_pools"][0]["reasons"]
                    for item in admissions]

        # The confirmed account starts with an unknown quota.
        self.assertEqual([[], []], reasons())
        self.current_login_mock.assert_called_with(review=False)
        for current, reason in (
            ({**good, "usage_credits_off_confirmed": False},
             "usage credits are not confirmed off for this account"),
            ({"logged_in": False, "auth_method": None, "subscription_type": None}, login),
            ({**good, "auth_method": "oauth_token"}, login), ({}, login),
        ):
            with self.subTest(current=current):
                self.current_login_mock.side_effect = lambda *, review: current
                for found in reasons():
                    self.assertIn(reason, found)
        self.current_login_mock.side_effect = OSError("no binary")
        for found in reasons():
            self.assertIn("current Claude login is not observable", found)

    def test_bound_review_checks_cost_for_the_sandbox_login(self) -> None:
        self._write_state()
        route = next(item for item in self.catalog["routes"]
                     if item["id"] == "claude-opus-5.5-high")
        command = [*route["argv_prefix"], "Review"]
        good = self.state["catalog"]["providers"]["claude"]["auth"]

        def defect(argv: list[str] = command) -> str | None:
            with mock.patch("grabowski_agent_sandbox.claude_headless_settings_path", return_value=None):
                return router.claude_review_cost_defect(argv, str(self.root))

        self.assertIsNone(defect())
        self.current_login_mock.assert_called_once_with(review=True)
        self.assertEqual("no enabled catalog route matches this review",
                         defect(["claude", "--model", "opus", "Review"]))
        self.current_login_mock.side_effect = lambda *, review: {
            **good, "usage_credits_off_confirmed": False}
        self.assertEqual("usage credits are not confirmed off for this account", defect())
        self.current_login_mock.side_effect = lambda *, review: good
        settings = self.root / ".claude" / "settings.json"
        settings.parent.mkdir(exist_ok=True)
        settings.write_text('{"env": {"ANTHROPIC_API_KEY": "fixture-value"}}', encoding="utf-8")
        self.assertEqual("ANTHROPIC_API_KEY overrides the subscription login", defect())
        settings.unlink()
        self.assertIsNone(defect())
        self.state["provider_paid_overage"] = {"claude-pro": {
            "status": "possible", "observed_at": datetime.now(timezone.utc).isoformat()}}
        self._write_state()
        self.assertEqual("provider did not exclude paid overage", defect())

    def test_launch_environment_and_options_cannot_leave_the_subscription(self) -> None:
        route = next(item for item in self.catalog["routes"]
                     if item["id"] == "claude-opus-5.5-writer-high")
        review = next(item for item in self.catalog["routes"]
                      if item["id"] == "claude-opus-5.5-high")

        def reasons(prefix: list[str], *extra: str) -> list[str]:
            admission = router.coding_agent_pre_dispatch_admission([*prefix, *extra], cwd=str(self.root))
            self.assertFalse(admission["admitted"], extra)
            return admission["quota_pools"][0]["reasons"]

        for name in (
            "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL",
            "ANTHROPIC_AWS_API_KEY", "ANTHROPIC_FOUNDRY_API_KEY", "ANTHROPIC_FOUNDRY_AUTH_TOKEN",
            "ANTHROPIC_PROFILE", "ANTHROPIC_FEDERATION_RULE_ID", "ANTHROPIC_DEFAULT_OPUS_MODEL",
            "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY",
            "CLAUDE_CODE_USE_ANTHROPIC_AWS", "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD",
            "CLAUDE_CODE_USE_GATEWAY", "CLAUDE_CODE_OAUTH_TOKEN",
            "CLAUDE_CODE_OAUTH_REFRESH_TOKEN", "CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR",
            "CLAUDE_CONFIG_DIR",
        ):
            self.launch_environment_mock.return_value = {
                "returncode": 0, "stdout": f"LANG=C\n{name}=fixture-value\n"}
            for prefix in (route["argv_prefix"], review["argv_prefix"]):
                with self.subTest(name=name, prefix=prefix[-1]):
                    found = reasons(prefix, "-p", "Edit files")
                    self.assertIn(f"{name} overrides the subscription login", found)
                    self.assertNotIn("fixture-value", json.dumps(found))
        for observed in ({"returncode": 1, "stdout": ""}, {"returncode": 0, "timed_out": True},
                         {"returncode": 0, "stdout": "", "stdout_truncated": True}):
            self.launch_environment_mock.return_value = observed
            self.assertIn("launch environment is not observable",
                          reasons(route["argv_prefix"], "-p", "Edit files"))
        self.launch_environment_mock.side_effect = OSError("no user manager")
        self.assertIn("launch environment is not observable",
                      reasons(route["argv_prefix"], "-p", "Edit files"))
        self.launch_environment_mock.side_effect = None
        self.launch_environment_mock.return_value = {"returncode": 0, "stdout": "LANG=C\n"}
        for extra in (["--model", "claude-fable-5"], ["--model=claude-fable-5"], ["--bare"],
                      ["--settings", "{}"], ["--fallback-model", "claude-fable-5"]):
            with self.subTest(extra=extra):
                reasons(route["argv_prefix"], *extra, "-p", "Edit files")
        self.assertTrue(router.coding_agent_pre_dispatch_admission(
            [*route["argv_prefix"], "-p", "--", "--model"], cwd=str(self.root))["admitted"])
        paid = next(item for item in self.catalog["routes"]
                    if item["id"] == "claude-fable-5-review-high")
        self._probe_claude_login()
        self._store(self._project(self._info()))
        self._write_state()
        self.assertIn("route bills paid usage credits", reasons(paid["argv_prefix"], "Review"))

    def test_persisted_claude_configuration_cannot_leave_the_subscription(self) -> None:
        prefixes = [next(item for item in self.catalog["routes"] if item["id"] == route_id)[
            "argv_prefix"] for route_id in ("claude-opus-5.5-writer-high", "claude-opus-5.5-high")]
        self._probe_claude_login()
        self._store(self._project(self._info()))
        self._write_state()
        settings = self.claude_auth_root / "settings.json"
        login = "overrides the subscription login"

        def check(admitted: bool, reason: str = "") -> None:
            for prefix in prefixes:
                admission = router.coding_agent_pre_dispatch_admission([*prefix, "-p", "Work"], cwd=str(self.root))
                self.assertIs(admitted, admission["admitted"], admission["quota_pools"])
                if not admitted:
                    self.assertIn(reason, admission["quota_pools"][0]["reasons"])
                self.assertNotIn("fixture-value", json.dumps(admission))

        with tempfile.TemporaryDirectory() as home, mock.patch.object(
            router.operator, "HOME", Path(home)
        ):
            for text, reason in (
                ('{"fastMode": true}', "fast mode bills usage credits"),
                ('{"apiKeyHelper": "fixture-value"}', f"apiKeyHelper {login}"),
                ('{"env": {"ANTHROPIC_BASE_URL": "fixture-value"}}', f"ANTHROPIC_BASE_URL {login}"),
                ('{"env": []}', "Claude settings are not readable"),
                ("[]", "Claude settings are not readable"),
                ("{", "Claude settings are not readable"),
            ):
                with self.subTest(text=text):
                    settings.write_text(text, encoding="utf-8")
                    check(False, reason)
            settings.write_text('{"fastMode": false, "env": {"LANG": "C"}}', encoding="utf-8")
            check(True)
            settings.unlink()
            check(True)
            (Path(home) / ".config" / "anthropic").mkdir(parents=True)
            check(False, "an Anthropic profile can replace the subscription login")

    def test_project_settings_cannot_leave_the_subscription(self) -> None:
        route = next(item for item in self.catalog["routes"]
                     if item["id"] == "claude-opus-5.5-writer-high")
        self._probe_claude_login()
        self._store(self._project(self._info()))
        self._write_state()
        repo, other = self.root / "repo", self.root / "other"
        worktree = self.root / "worktrees" / "lane"
        gitdir = repo / ".git" / "worktrees" / "lane"
        for folder in (repo / "sub", worktree, gitdir, other):
            folder.mkdir(parents=True)
        (worktree / ".git").write_text(f"gitdir: {gitdir}\n", encoding="utf-8")
        (gitdir / "commondir").write_text("../..\n", encoding="utf-8")

        def check(cwd: Path | str | None, reason: str | None) -> None:
            admission = router.coding_agent_pre_dispatch_admission(
                [*route["argv_prefix"], "-p", "Work"], cwd=None if cwd is None else str(cwd))
            self.assertIs(reason is None, admission["admitted"], admission["quota_pools"])
            if reason is not None:
                self.assertIn(reason, admission["quota_pools"][0]["reasons"])
            self.assertNotIn("fixture-value", json.dumps(admission))

        key = "ANTHROPIC_API_KEY overrides the subscription login"
        for name in ("settings.json", "settings.local.json"):
            settings = repo / ".claude" / name
            settings.parent.mkdir(exist_ok=True)
            for cwd in (repo, repo / "sub", worktree):
                with self.subTest(name=name, cwd=cwd):
                    check(cwd, None)
                    settings.write_text(
                        '{"env": {"ANTHROPIC_API_KEY": "fixture-value"}}', encoding="utf-8")
                    check(cwd, key)
                    check(other, None)
                    settings.write_text(
                        " " * (router.MAX_CLAUDE_SETTINGS_BYTES + 1), encoding="utf-8")
                    check(cwd, "Claude settings are not readable")
                    settings.unlink()
        for cwd in (None, "relative/run"):
            check(cwd, "Claude settings locations are not known")
        with mock.patch.dict(os.environ, {router.CLAUDE_AUTH_ROOT_ENV: "relative/claude"}):
            check(repo, "Claude settings locations are not known")
        (self.root / "managed").mkdir()
        check(repo, "managed Claude settings are not checked")

    def test_exhaustion_defers_until_the_reset_and_then_resumes(self) -> None:
        refusal = self._project(self._info(status="rejected"))
        self._store(refusal)
        self.assertEqual("exhausted", refusal["status"])
        self.assertFalse(self._writer_admission()["admitted"])
        self.assertEqual("unavailable", self._health("claude-opus-5.5-writer-high")["status"])
        reset = datetime.fromisoformat(refusal["reset_at"])
        # Only the pool clock moves; login and catalog stay as fresh as before.
        for offset, admitted in ((-1, False), (1, True)):
            with self.subTest(offset=offset), mock.patch.object(
                router, "_utc_now", return_value=reset + timedelta(seconds=offset)
            ), mock.patch.object(router, "_state_catalog_fresh", return_value=True):
                self.assertIs(admitted, self._gate(critical=True)[0])
                self.assertIs(admitted, self._gate(critical=True)[3])

    def test_possible_paid_overage_closes_every_claude_route(self) -> None:
        for changes, verdict in (
            ({}, "excluded"), ({"overageStatus": "allowed"}, "possible"),
            ({"isUsingOverage": True}, "possible"), ({"isUsingOverage": "no"}, "possible"),
            ({"overageStatus": ["rejected"]}, "possible"),
            ({"overageStatus": "allowed", "unifiedWindows": None}, "possible"),
            ({"overageStatus": None}, "unobserved"), ({"isUsingOverage": None}, "unobserved"),
        ):
            with self.subTest(changes=changes):
                self.assertEqual(verdict, self._project(self._info(**changes))["paid_overage"])
        self.assertEqual("unobserved", self._project(None)["paid_overage"])
        moment = "2026-01-01T00:00:00+00:00"
        # Only a readable exclusion opens the pool; anything else counts as a warning.
        self.assertFalse(router._paid_overage_possible("claude-pro", {"provider_paid_overage": {
            "claude-pro": {"status": "excluded", "observed_at": moment}}}))
        for record in (moment, {}, {"status": "unobserved"}, []):
            with self.subTest(record=record):
                self.assertTrue(router._paid_overage_possible(
                    "claude-pro", {"provider_paid_overage": {"claude-pro": record}}))
        self.assertTrue(router._paid_overage_possible("claude-pro", {"provider_paid_overage": []}))
        self.assertTrue(router._paid_overage_possible(
            "openai-agentic", {"provider_paid_overage": []}))
        self.state["provider_paid_overage"] = {
            "claude-pro": {"status": "possible", "observed_at": moment}}
        self._write_state()
        for route_id in ("claude-opus-5.5-writer-high", "claude-opus-5.5-high"):
            route = next(item for item in self.catalog["routes"] if item["id"] == route_id)
            admission = router.coding_agent_pre_dispatch_admission(
                [*route["argv_prefix"], "-p", "Work"], cwd=str(self.root))
            self.assertFalse(admission["admitted"])
            self.assertEqual(["provider did not exclude paid overage"],
                             admission["quota_pools"][0]["reasons"])

    def test_other_model_event_keeps_the_read_only_review(self) -> None:
        self._probe_claude_login()
        self._store(self._project(self._info(), model="claude-sonnet-5-5"))
        self._write_state()
        review = next(item for item in self.catalog["routes"]
                      if item["id"] == "claude-opus-5.5-high")
        admission = router.coding_agent_pre_dispatch_admission(
            [*review["argv_prefix"], "-p", "Review"], cwd=str(self.root))
        self.assertTrue(admission["admitted"], admission)

    def test_contradictory_figures_for_one_window_measure_nothing(self) -> None:
        self._probe_claude_login()
        info = self._info()
        own, weekly = (info["unifiedWindows"][name] for name in ("five_hour", "seven_day"))
        matching = self._info(utilization=0.43)
        self._store(self._project(matching))
        self.assertEqual((True, ["remaining=0.55"]), self._gate()[:2])
        cases = [self._info(utilization=value) for value in (0.99, 0.01, "0.43", 10**400)]
        cases += [self._info(resetsAt=value) for value in (own["resetsAt"] + 60, 1, "soon")]
        cases += [self._info(rateLimitType=None, utilization=0.99),
                  self._info(rateLimitType=None, resetsAt=weekly["resetsAt"] + 60)]
        for case in cases:
            with self.subTest(case=str(case)[:160]):
                observed = self._project(case)
                self.assertEqual("limiting_window_contradictory", observed["reason"])
                self._store(observed)
                self._assert_unknown("provider_event_not_positive")
        odd = self._info()
        odd["unifiedWindows"]["seven_day"]["status"] = ["rejected"]
        observed = self._project(odd)
        self.assertEqual("rate_limit_status_invalid", observed["reason"])
        self._store(observed)
        self._assert_unknown("provider_event_not_positive")

    def test_contradiction_never_softens_a_refusal(self) -> None:
        later = self._info()["resetsAt"] + 600
        windows = self._info()["unifiedWindows"]
        refused_window = {**windows["seven_day"], "status": "rejected"}
        for info, reset in (
            (self._info(status="rejected", utilization=0.1, resetsAt=later), later),
            (self._info(unifiedWindows={
                "seven_day": refused_window, "five_hour": {"utilization": None}}),
             refused_window["resetsAt"]),
            (self._info(status=[], unifiedWindows={**windows, "seven_day": refused_window}),
             refused_window["resetsAt"]),
        ):
            with self.subTest(info=info):
                observed = self._project(info)
                self.assertEqual(("exhausted", 0.0), (
                    observed["status"], observed["remaining_ratio"]))
                self.assertEqual(
                    reset, datetime.fromisoformat(observed["reset_at"]).timestamp())

    def _assert_unknown(self, reason: str) -> None:
        opaque = (True, ["quota is opaque"], 0.55, True)
        self.assertEqual(opaque, self._gate())
        self.assertEqual(opaque, self._gate(critical=True))
        self.assertIn("quota unverified", self._health("claude-opus-5.5-writer-high")["reason"])
        self._write_state()
        view = router.grabowski_coding_agent_catalog()["quota_pool_runtime"]["claude-pro"]
        self.assertEqual(("unknown", None, "unknown", reason), (
            view["quota_status"], view["remaining_ratio"], view["status"], view["reason"]))

    def test_reset_of_any_window_ends_the_measurement(self) -> None:
        # The limiting weekly window is still valid; only the other one has reset.
        self._probe_claude_login()
        event = self._project(
            self._info(), observed_at=datetime.now(timezone.utc) - timedelta(seconds=120))
        self._store(event)
        self.assertEqual((True, ["remaining=0.55"]), self._gate()[:2])
        past = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat()
        for windows in (
            {**event["windows"], "five_hour": {"used_ratio": 0.1, "reset_at": past}},
            {**event["windows"], "seven_day_opus": {"used_ratio": 0.1, "reset_at": past}},
            {**event["windows"], "five_hour": {"used_ratio": 0.1}},
            {"seven_day": event["windows"]["seven_day"]}, None,
        ):
            with self.subTest(windows=windows):
                self._store({**event, "windows": windows})
                self._assert_unknown("quota_window_expired")

    def test_login_change_ends_the_measurement_with_unchanged_windows(self) -> None:
        self._probe_claude_login()
        self._store(self._project(self._info()))
        self.assertEqual(["remaining=0.55"], self._gate()[1])
        self._probe_claude_login("e" * 64)
        self._assert_unknown("login_binding_not_current")
        claude = self.state["catalog"]["providers"]["claude"]
        self._probe_claude_login()
        claude["review_model_inventory"]["inventory_observed_at"] = "2026-01-01T00:00:00Z"
        self._assert_unknown("login_binding_not_current")
        del claude["review_model_inventory"]
        self._assert_unknown("login_binding_not_current")
        self._probe_claude_login()
        self._store(self._project(self._info(), account_binding_sha256=None))
        self._assert_unknown("login_binding_not_current")
        self._store(self._project(self._info()))
        self.assertEqual(["remaining=0.55"], self._gate()[1])
        old = datetime.now(timezone.utc) - timedelta(seconds=router.CATALOG_FRESHNESS_SECONDS + 5)
        self.state["catalog"]["observed_at"] = old.isoformat()
        self.assertEqual(["quota is opaque"], self._gate()[1])

    def test_ratio_without_a_usable_provider_event_stays_unmeasured(self) -> None:
        self._probe_claude_login()
        self.state["pools"]["claude-pro"] = {
            "status": "available", "remaining_ratio": 0.9,
            "verified_at": datetime.now(timezone.utc).isoformat()}
        self._assert_unknown("no_current_provider_event")
        self._store(self._project(None))
        self._assert_unknown("provider_event_not_positive")
        # A refusal is kept: missing evidence must not relax a block.
        self._store(self._project(self._info(status="rejected")))
        self.assertFalse(self._gate()[0])

    def test_stale_or_mismatching_events_measure_nothing(self) -> None:
        self._probe_claude_login()
        old = datetime.now(timezone.utc) - timedelta(seconds=router.CATALOG_FRESHNESS_SECONDS + 5)
        self._store(self._project(self._info(), observed_at=old))
        self.assertEqual(["quota is opaque"], self._gate()[1])
        self._store(self._project(self._info()))
        self.state["pools"]["claude-pro"]["remaining_ratio"] = 0.99
        self.assertEqual(["quota is opaque"], self._gate()[1])

    def test_relayed_cloud_event_is_advice_and_never_admits(self) -> None:
        route = "claude-opus-5.6-cloud-high"
        self._probe_claude_login()
        event = self._project(self._info(), surface="claude-code-cloud", model="claude-opus-5-6")
        self.assertEqual(("unknown", None, False, False), (
            event["status"], event["remaining_ratio"], event["execution_verified"],
            event["paid_fallback_excluded"]))
        self.state["provider_quota_observations"] = {"claude-code-cloud": event}
        # Even a pool that claims the relayed value must not open anything.
        for pool in (None, {"status": "available", "remaining_ratio": 0.55,
                            "verified_at": event["observed_at"]}):
            if pool is not None:
                self.state["pools"]["claude-code-cloud"] = pool
            with self.subTest(pool=pool):
                self.assertEqual("degraded", self._health(route)["status"])
                gate = router._pool_gate(
                    "claude-code-cloud", self.catalog, self.state, critical=True)
                self.assertEqual((["quota is opaque"], False), (gate[1], gate[3]))
        self._write_state()
        selected = router.select_contrast_routes(
            "architecture", duration_minutes=240, max_candidates=2)
        self.assertNotIn(route, json.dumps(selected.get("candidates", selected.get("routes"))))
        view = router.grabowski_coding_agent_catalog()["quota_pool_runtime"]["claude-code-cloud"]
        self.assertEqual(("unknown", None), (view["quota_status"], view["remaining_ratio"]))
        advice = view["relay_advisory"]
        self.assertEqual(("none", 0.55, "executor-relay", "claude-opus-5-6"), (
            advice["admission_effect"], advice["remaining_ratio"], advice["provenance"],
            advice["model"]))
        event["windows"]["five_hour"]["reset_at"] = "2026-01-01T00:00:00+00:00"
        self._write_state()
        view = router.grabowski_coding_agent_catalog()["quota_pool_runtime"]["claude-code-cloud"]
        self.assertNotIn("relay_advisory", view)

    def test_catalog_rejects_mixed_surfaces(self) -> None:
        for route_id, change in (
            ("claude-opus-5.6-cloud-high", {"session_bound": False}),
            ("claude-opus-5.6-cloud-high", {"quota_pools": ["claude-pro"]}),
            ("claude-opus-5.5-writer-high", {"quota_pools": ["claude-code-cloud"]}),
            ("claude-opus-5.5-writer-high", {"session_bound": True}),
        ):
            catalog = json.loads(json.dumps(self.catalog))
            next(r for r in catalog["routes"] if r["id"] == route_id).update(change)
            with self.subTest(route=route_id, change=change), self.assertRaises(
                router.CodingAgentRouterError
            ):
                router._validate_catalog(catalog)


class DedicatedClaudeReviewCostGateTests(unittest.TestCase):
    def test_owner_attested_oauth_is_review_only_and_live_generation_bound(self):
        import grabowski_coding_agent_router_cli as cli
        auth = {"logged_in": True, "auth_method": "oauth_token", "subscription_type": None,
                "usage_credits_off_confirmed": False, "dedicated_owner_cost_binding_sha256": "a" * 64}
        state = {"catalog": {"providers": {"claude": {"auth": auth}}}}
        with mock.patch.object(cli, "claude_dedicated_cost_binding", return_value="a" * 64):
            self.assertIsNone(router._claude_account_cost_defect(state, review_only=True))
            self.assertIsNotNone(router._claude_account_cost_defect(state))
        for binding in (None, "b" * 64):
            with mock.patch.object(cli, "claude_dedicated_cost_binding", return_value=binding):
                self.assertIsNotNone(router._claude_account_cost_defect(state, review_only=True))


    def test_isolated_admission_cannot_authorize_direct_claude(self):
        import grabowski_decision_reviews as decisions

        prefix = ["claude", "--model", "exact", "--effort", "high", "--permission-mode", "plan"]
        command = [*prefix, "Review"]
        argv = ["launcher", "--", *command]
        route = dict(harness="claude", id="bound", model="exact", review_only=True,
                     enabled=True, argv_prefix=prefix)
        provenance = dict(review_route=dict(route_id="bound", provider_family="anthropic"))
        pool = dict(max_concurrency=1, active_sessions=0)
        with (mock.patch.object(decisions, "review_role_provenance", return_value=provenance) as role,
              mock.patch.object(router, "_load_catalog", return_value=(
                  {"routes": [route]}, {"catalog_sha256": "c" * 64})),
              mock.patch.object(router, "_route_quota_pools", return_value=["claude-pro"]),
              mock.patch.object(router, "_current_contrast_state", return_value=({}, "current", None)),
              mock.patch.object(router, "_physical_pool_occupancy", return_value={}),
              mock.patch.object(router, "_route_available", return_value=(True, "")),
              mock.patch.object(router, "_effective_pool", return_value=pool),
              mock.patch.object(router, "_pool_gate", return_value=(True, [], 0, True)) as gate,
              mock.patch.object(router, "_claude_cost_defect", return_value=None),
              mock.patch.object(router, "_claude_launch_cost_defect", return_value=None),
              mock.patch.object(router, "_claude_login_cost_defect", return_value="denied") as direct,
              mock.patch.object(router, "claude_review_cost_defect", return_value=None) as sealed):
            def admit(args):
                return router.coding_agent_pre_dispatch_admission(
                    args, cwd="/fixture", decision_review_binding={"slot": "claude"},
                )

            self.assertTrue(admit(argv)["admitted"])
            self.assertEqual(router._canonical_sha256(argv), admit(argv)["argv_sha256"])
            direct.assert_not_called()
            self.assertFalse(router.coding_agent_pre_dispatch_admission(
                command, cwd="/fixture")["admitted"])
            direct.assert_called_once()
            sealed.return_value = "account changed"
            self.assertFalse(admit(argv)["admitted"])
            sealed.return_value = None
            gate.return_value = (False, ["full"], 1, False)
            self.assertFalse(admit(argv)["admitted"])
            with self.assertRaises(router.CodingAgentRouterError):
                admit(argv + ["--settings"])
            route["id"] = "changed"
            with self.assertRaises(router.CodingAgentRouterError):
                admit(argv)
            role.return_value = None
            with self.assertRaises(router.CodingAgentRouterError):
                admit(command)

    def test_dedicated_review_launch_reuses_bound_observation_no_provider_precheck(self):
        import grabowski_agent_sandbox as sandbox
        import grabowski_coding_agent_router_cli as cli
        route = {"harness": "claude", "enabled": True, "review_only": True,
                 "argv_prefix": ["claude", "--permission-mode", "plan"]}
        catalog = {"routes": [route]}
        validation = {"catalog_sha256": "c" * 64}
        auth = {"logged_in": True, "auth_method": "oauth_token", "subscription_type": None,
                "dedicated_owner_cost_binding_sha256": "a" * 64}
        state = {"catalog_sha256": "c" * 64, "catalog": {
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "providers": {"claude": {"auth": auth}}}}
        with (mock.patch.object(router, "_load_catalog", return_value=(catalog, validation)),
              mock.patch.object(router, "_unqualified_claude_review", return_value=False),
              mock.patch.object(router, "_load_state", return_value=state),
              mock.patch.object(router, "_route_quota_pools", return_value=["claude-pro"]),
              mock.patch.object(router, "_effective_pool", return_value={"status": "available"}) as pool,
              mock.patch.object(sandbox, "claude_headless_settings_path", return_value=Path("/fixture")),
              mock.patch.object(cli, "claude_dedicated_cost_binding", return_value="a" * 64),
              mock.patch.object(router, "_claude_config_cost_defect", return_value=None),
              mock.patch.object(router, "_claude_login_cost_defect") as fresh):
            self.assertIsNone(router.claude_review_cost_defect(route["argv_prefix"], "/fixture"))
            fresh.assert_not_called()
            pool.return_value = {"status": "exhausted"}
            self.assertIn("exhausted", router.claude_review_cost_defect(route["argv_prefix"], "/fixture"))
            fresh.assert_not_called()
            pool.return_value = {"status": "available"}
            auth["dedicated_owner_cost_binding_sha256"] = "b" * 64
            self.assertIsNotNone(router.claude_review_cost_defect(route["argv_prefix"], "/fixture"))
            fresh.assert_not_called()



if __name__ == "__main__":
    unittest.main()
