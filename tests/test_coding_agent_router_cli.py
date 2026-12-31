from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import base64
import contextlib
from datetime import datetime, timedelta, timezone
import io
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
import grabowski_coding_agent_router_cli as cli  # noqa: E402


class CodingAgentRouterCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.state = self.root / "state.json"
        self.environment = mock.patch.dict(
            os.environ,
            {router.STATE_ENV: str(self.state)},
            clear=False,
        )
        self.environment.start()
        os.environ.pop(router.CATALOG_ENV, None)
        os.environ.pop(router.CATALOG_OVERRIDE_ENV, None)

    def tearDown(self) -> None:
        self.environment.stop()
        self.temporary.cleanup()

    def _main(self, argv: list[str]) -> tuple[int, dict]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = cli.main(argv)
        text = stdout.getvalue() if status == 0 else stderr.getvalue()
        return status, json.loads(text)

    def _grok_auth_home(
        self,
        *,
        tier: int | None = 1,
        explicit_null_tier: bool = False,
        issued_at: int = 1_000,
        expires_at: int = 2_000,
        principal_id: str = "user-123",
        file_mode: int = 0o600,
        extra_account: bool = False,
    ) -> Path:
        home = self.root / f"grok-home-{len(list(self.root.glob('grok-home-*')))}"
        home.mkdir(mode=0o700)
        grok = home / ".grok"
        grok.mkdir(mode=0o755)
        issuer = "https://auth.x.ai"
        client_id = "client-123"
        team_id = "team-123"
        header = base64.urlsafe_b64encode(b'{"alg":"RS256"}').decode().rstrip("=")
        claims = {
            "iss": issuer,
            "aud": client_id,
            "sub": principal_id,
            "principal_id": principal_id,
            "principal_type": "User",
            "team_id": team_id,
            "iat": issued_at,
            "exp": expires_at,
        }
        if tier is not None or explicit_null_tier:
            claims["tier"] = tier
        encoded_claims = base64.urlsafe_b64encode(
            json.dumps(claims, separators=(",", ":"), sort_keys=True).encode()
        ).decode().rstrip("=")
        token = f"{header}.{encoded_claims}.{'s' * 64}"
        record = {
            "auth_mode": "Oidc",
            "key": token,
            "oidc_client_id": client_id,
            "oidc_issuer": issuer,
            "principal_id": principal_id,
            "principal_type": "User",
            "team_id": team_id,
            "user_id": principal_id,
        }
        payload = {f"{issuer}::{client_id}": record}
        if extra_account:
            payload[f"{issuer}::other-client"] = dict(record)
        auth = grok / "auth.json"
        auth.write_text(json.dumps(payload), encoding="utf-8")
        auth.chmod(file_mode)
        return home

    def test_recommend_is_direct_first_for_large_work_and_review(self) -> None:
        status, coding = self._main(
            [
                "recommend",
                "--task-class",
                "complex-patch",
                "--changed-files",
                "50",
                "--duration-minutes",
                "600",
                "--novelty",
                "high",
                "--need-review",
            ]
        )
        self.assertEqual(status, 0)
        self.assertEqual(coding["decision"], "controller")
        self.assertEqual(coding["controller"], "grabowski-primary")
        self.assertEqual(coding["primary_role"], "controller-integrator")
        self.assertFalse(coding["external_primary_writer_forbidden"])
        self.assertTrue(coding["automatic_execution_authorized"])

        status, review = self._main(
            ["recommend", "--task-class", "security-review"]
        )
        self.assertEqual(status, 0)
        self.assertEqual(review["primary_role"], "controller-reviewer")
        self.assertTrue(review["external_primary_reviewer_forbidden"])

    def test_auth_attention_is_deduplicated_and_rearmed_only_after_recovery(self):
        _, validation = router._load_catalog()
        def probe(observed, providers):
            value = {
                "schema_version": 2, "observed_at": observed,
                "harnesses": {}, "providers": providers,
                "verified_quota_pools": [],
                "api_key_environment_scrubbed": [],
                "model_invocations": 0, "paid_api_requests_authorized": 0,
            }
            value["catalog_probe_sha256"] = cli._probe_digest(value)
            return value
        def at(minute):
            return f"2026-12-04T08:{minute:02d}:00Z"
        due = {"claude": {"signin_lifetime": {"status": "renewal_soon"}},
               "codex": {"review_model_inventory": {"status": "unavailable",
                          "reason": "chatgpt_auth_unavailable"}}}
        unknown = {"claude": {"signin_lifetime": {"status": "unobserved"}},
                   "codex": {"review_model_inventory": {"status": "unavailable",
                             "reason": "reviewer_auth_busy"}}}
        healthy = {"claude": {"signin_lifetime": {"status": "valid_until_window"},
                              "auth": {"logged_in": True}},
                   "codex": {"review_model_inventory": {"status": "observed",
                             "remote_usage_authenticated": True}}}
        with mock.patch("grabowski_alert_outbox.enqueue_and_schedule",
                        side_effect=[{"dispatch_scheduled": False},
                                     {"dispatch_scheduled": True},
                                     {"dispatch_scheduled": True},
                                     {"dispatch_scheduled": True},
                                     {"dispatch_scheduled": True}]) as enqueue:
            cli._write_probe(probe(at(1), due), validation)
            first = enqueue.call_args_list[0].kwargs
            self.assertEqual(first["subject"], "claude")
            self.assertEqual(enqueue.call_args_list[1].kwargs["event_class"], "blocked_operation")
            cli._write_probe(probe(at(2), unknown), validation)
            self.assertEqual(enqueue.call_args_list[2].kwargs, first)
            cli._write_probe(probe(at(3), due), validation)
            self.assertEqual(enqueue.call_count, 3)
            downgrade = {"claude": {"signin_lifetime": {"status": "unsupported_cli"},
                                    "auth": {"logged_in": True}}}
            cli._write_probe(probe(at(3), downgrade), validation)
            self.assertIn("claude", json.loads(self.state.read_text())["provider_auth_attention"])
            self.assertEqual(enqueue.call_count, 3)
            cli._write_probe(probe(at(4), healthy), validation)
            self.assertEqual(json.loads(self.state.read_text())["provider_auth_attention"], {})
            cli._write_probe(probe(at(5), due), validation)
            self.assertEqual(enqueue.call_count, 5)
            self.assertNotEqual(enqueue.call_args_list[3].kwargs["deduplication_key"],
                                first["deduplication_key"])
            self.assertTrue(all(x["dispatch_scheduled"] for x in
                                json.loads(self.state.read_text())["provider_auth_attention"].values()))

    def test_probe_never_replaces_newer_auth_observation(self):
        _, validation = router._load_catalog()
        def observation(minute, healthy):
            return {
                "observed_at": f"2026-12-09T19:{minute:02d}:00Z",
                "verified_quota_pools": [],
                "providers": {"claude": {
                    "signin_lifetime": {"status": "valid_until_window" if healthy else "sign_in_required"},
                    "auth": {"logged_in": healthy},
                }},
            }
        with mock.patch("grabowski_alert_outbox.enqueue_and_schedule",
                        return_value={"dispatch_scheduled": True}) as enqueue:
            cli._write_probe(observation(55, False), validation)
            newer = self.state.read_bytes()
            for minute in (50, 55):
                cli._write_probe(observation(minute, True), validation)
                self.assertEqual(self.state.read_bytes(), newer)
            stale_catalog = {**validation, "catalog_sha256": "a" * 64}
            cli._write_probe(observation(50, True), stale_catalog)
            self.assertEqual(self.state.read_bytes(), newer)
            cli._write_probe(observation(56, True), validation)
            recovered = self.state.read_bytes()
            self.assertEqual(json.loads(recovered)["provider_auth_attention"], {})
            cli._write_probe(observation(55, False), validation)
            self.assertEqual(self.state.read_bytes(), recovered)
            self.assertEqual(enqueue.call_count, 1)

    def test_probe_serializes_collection_and_write_with_existing_lock(self):
        _, validation = router._load_catalog()
        active = False
        original_lock = cli._exclusive_state_write_lock
        original_write = cli._write_probe_locked

        @contextlib.contextmanager
        def tracked_lock(path):
            nonlocal active
            with original_lock(path):
                self.assertFalse(active)
                active = True
                try:
                    yield
                finally:
                    active = False

        def collect(_catalog, *, previous_probe=None):
            self.assertTrue(active)
            return next(observations)

        def write(probe, verified):
            self.assertTrue(active)
            return original_write(probe, verified)

        def observation(fraction, healthy):
            return {
                "observed_at": f"2026-12-10T03:00:00.{fraction}Z",
                "verified_quota_pools": [],
                "providers": {"claude": {
                    "signin_lifetime": {"status": "valid_until_window" if healthy else "sign_in_required"},
                    "auth": {"logged_in": healthy},
                }},
            }
        first = observation("100000", True)
        second = observation("200000", False)
        observations = iter((first, second, first))
        with (
            mock.patch.object(cli, "_exclusive_state_write_lock", tracked_lock),
            mock.patch.object(cli, "_probe", side_effect=collect),
            mock.patch.object(cli, "_write_probe_locked", side_effect=write),
            mock.patch("grabowski_alert_outbox.enqueue_and_schedule", return_value={"dispatch_scheduled": True}) as enqueue,
        ):
            self.assertEqual(self._main(["probe"]), (0, first))
            self.assertEqual(self._main(["probe"]), (0, second))
            newest = self.state.read_bytes()
            self.assertEqual(json.loads(newest)["catalog"], second)
            self.assertEqual(enqueue.call_count, 1)
            status, _ = self._main(["probe"])
            self.assertEqual(status, 1)
            self.assertEqual(self.state.read_bytes(), newest)
        self.assertFalse(active)

    def test_auth_attention_no_write_does_not_enqueue(self):
        fake = {"providers": {"claude": {"signin_lifetime": {"status": "sign_in_required"}}}}
        with mock.patch.object(cli, "_probe", return_value=fake), \
             mock.patch("grabowski_alert_outbox.enqueue_and_schedule") as enqueue:
            status, result = self._main(["probe", "--no-write"])
        self.assertEqual(status, 0)
        self.assertEqual(result, fake)
        enqueue.assert_not_called()
        self.assertFalse(self.state.exists())

    def test_probe_preserves_history_and_status_binds_deployment_catalog(self) -> None:
        catalog, validation = router._load_catalog()
        previous = {
            "schema_version": 2,
            "updated_at": "2026-07-19T00:00:00Z",
            "catalog_sha256": "old",
            "catalog": {},
            "pools": {"claude-pro": {"status": "unknown"}},
            "routes": {"route": {"runs": 4}},
            "history": {"marker": {"value": 1}},
        }
        self.state.write_text(json.dumps(previous), encoding="utf-8")
        os.chmod(self.state, 0o600)
        fake_probe = {
            "schema_version": 2,
            "observed_at": cli._iso_now(),
            "harnesses": {},
            "providers": {},
            "verified_quota_pools": [],
            "api_key_environment_scrubbed": [],
            "model_invocations": 0,
            "paid_api_requests_authorized": 0,
        }
        fake_probe["catalog_probe_sha256"] = cli._probe_digest(fake_probe)
        with mock.patch.object(cli, "_probe", return_value=fake_probe):
            status, result = self._main(["probe"])
        self.assertEqual(status, 0)
        self.assertEqual(result, fake_probe)
        stored = json.loads(self.state.read_text(encoding="utf-8"))
        self.assertEqual(stored["history"], previous["history"])
        self.assertEqual(stored["routes"], {})
        self.assertEqual(stored["pools"], {})
        self.assertEqual(stored["catalog"], fake_probe)
        self.assertEqual(stored["catalog_sha256"], validation["catalog_sha256"])
        self.assertEqual(catalog["catalog_version"], "lane-scoped-writer-v9")

        status, readback = self._main(["status"])
        self.assertEqual(status, 0)
        self.assertTrue(readback["catalog_fresh"])
        self.assertEqual(readback["catalog_source"], "deployment_catalog")
        self.assertEqual(readback["authoritative_work"], "direct_operator")
        self.assertFalse(readback["automatic_execution_authorized"])


    def test_claude_signin_lifetime_only_projects_documented_dates(self) -> None:
        from datetime import datetime, timezone

        now = datetime(2026, 12, 4, tzinfo=timezone.utc)
        valid = {"ok": True, "stdout": (
            "Email: private-account-marker\n"
            "Sign-in ends: between 2026-12-10 and 2026-12-13 "
            "(2026-12-13T17:04:11.000Z)\n"
        )}
        observed = cli._claude_signin_lifetime(valid, now=now)
        self.assertEqual(observed, {
            "status": "renewal_soon",
            "renew_by": "2026-12-10",
            "latest_end_date": "2026-12-13",
        })
        self.assertNotIn("private-account-marker", json.dumps(observed))
        for line in ("Sign-in ends: any day now", "Sign-in may have ended"):
            self.assertEqual(cli._claude_signin_lifetime(
                {"ok": True, "stdout": line}, now=now
            ), {"status": "renewal_due"})
        for line in ("", "Sign-in ends: unknown private marker",
                     "Sign-in ends: between 2026-12-13 and 2026-12-10 "
                     "(2026-12-10T17:04:11.000Z)"):
            self.assertEqual(cli._claude_signin_lifetime(
                {"ok": True, "stdout": line}, now=now
            ), {"status": "unobserved"})

    def test_claude_signin_lifetime_old_cli_and_explicit_signout(self) -> None:
        with mock.patch.object(cli, "_run_harness_metadata") as metadata:
            self.assertEqual(cli._claude_native_signin_status(
                {"claude": {"version": ["2.1.308 (Claude Code)"]}}, {},
                {"ok": True}, {"logged_in": True, "auth_method": "claude.ai"},
            ), {"status": "unsupported_cli"})
            self.assertEqual(cli._claude_native_signin_status(
                {}, {}, {"returncode": 1}, {"logged_in": False},
            ), {"status": "sign_in_required"})
            self.assertEqual(cli._claude_native_signin_status(
                {}, {}, {"returncode": 1}, {},
            ), {"status": "unobserved"})
            self.assertEqual(cli._claude_native_signin_status(
                {}, {}, {"ok": True}, {"logged_in": True, "auth_method": "oauth_token"},
            ), {"status": "long_lived_end_unobserved"})
            metadata.assert_not_called()

    def test_claude_auth_summary_emits_only_fixed_categories(self) -> None:
        raw = {
            "loggedIn": True,
            "authMethod": "claude.ai",
            "subscriptionType": "pro",
            "apiProvider": "secret-provider-value",
            "password": "must-not-propagate",
            "token": "must-not-propagate",
        }
        summary = cli._claude_auth_summary(raw)
        self.assertEqual(
            summary,
            {
                "logged_in": True,
                "auth_method": "claude.ai",
                "subscription_type": "pro",
            },
        )
        long_lived = cli._claude_auth_summary(
            {
                "loggedIn": True,
                "authMethod": "oauth_token",
            }
        )
        self.assertEqual(
            long_lived,
            {
                "logged_in": True,
                "auth_method": "oauth_token",
                "subscription_type": None,
            },
        )

        unknown_oauth = cli._claude_auth_summary(
            {
                "loggedIn": True,
                "authMethod": "oauth_token",
                "subscriptionType": "future-or-unrecognized-plan",
            }
        )
        self.assertEqual(
            unknown_oauth,
            {
                "logged_in": True,
                "auth_method": "oauth_token",
                "subscription_type": "unknown",
            },
        )
        catalog = json.loads(
            (ROOT / "config" / "coding-agent-catalog.json").read_text(
                encoding="utf-8"
            )
        )
        route = next(
            route
            for route in catalog["routes"]
            if route["id"] == "claude-sonnet-5-high"
        )
        available, reason = router._route_available(
            route,
            catalog,
            {
                "catalog": {
                    "harnesses": {"claude": {"available": True}},
                    "providers": {"claude": {"auth": unknown_oauth}},
                }
            },
        )
        self.assertFalse(available)
        self.assertEqual(reason, "Claude plan authentication is unavailable")

        encoded = json.dumps(summary, sort_keys=True)
        self.assertNotIn("secret-provider-value", encoded)
        self.assertNotIn("must-not-propagate", encoded)

        unknown = cli._claude_auth_summary(
            {
                "loggedIn": True,
                "authMethod": "password-derived-method",
                "subscriptionType": "password-derived-plan",
            }
        )
        self.assertEqual(
            unknown,
            {
                "logged_in": True,
                "auth_method": None,
                "subscription_type": "unknown",
            },
        )

    def test_grok_auth_file_identity_tracks_login_replace_logout_and_unsafe_file(self) -> None:
        home = self.root / "grok-identity-home"
        home.mkdir(mode=0o700)
        missing = router._grok_auth_file_identity(home=home)
        self.assertRegex(missing or "", r"^[0-9a-f]{64}$")

        grok = home / ".grok"
        grok.mkdir(mode=0o700)
        auth = grok / "auth.json"
        auth.write_bytes(b'{"fixture":"credential-a"}\n')
        auth.chmod(0o600)
        present = router._grok_auth_file_identity(home=home)
        self.assertRegex(present or "", r"^[0-9a-f]{64}$")
        self.assertNotEqual(present, missing)
        self.assertEqual(router._grok_auth_file_identity(home=home), present)

        replacement = grok / "auth.json.new"
        replacement.write_bytes(b'{"fixture":"credential-a"}\n')
        replacement.chmod(0o600)
        replacement.replace(auth)
        replaced = router._grok_auth_file_identity(home=home)
        self.assertRegex(replaced or "", r"^[0-9a-f]{64}$")
        self.assertNotEqual(replaced, present)

        auth.unlink()
        self.assertEqual(router._grok_auth_file_identity(home=home), missing)

        auth.write_bytes(b'{"fixture":"credential-b"}\n')
        auth.chmod(0o644)
        self.assertIsNone(router._grok_auth_file_identity(home=home))

        auth.chmod(0o600)
        grok.chmod(0o770)
        self.assertIsNone(router._grok_auth_file_identity(home=home))

        grok.chmod(0o700)
        safe_directory = home / ".grok.safe"
        grok.replace(safe_directory)
        grok.symlink_to(safe_directory, target_is_directory=True)
        self.assertIsNone(router._grok_auth_file_identity(home=home))

        grok.unlink()
        safe_directory.replace(grok)
        rebound = router._grok_auth_file_identity(home=home)
        self.assertRegex(rebound or "", r"^[0-9a-f]{64}$")

    def test_grok_auth_file_identity_rejects_rotated_directory_entry(self) -> None:
        home = self.root / "grok-identity-race-home"
        home.mkdir(mode=0o700)
        grok = home / ".grok"
        grok.mkdir(mode=0o700)
        auth = grok / "auth.json"
        auth.write_bytes(b'{"fixture":"credential-a"}\n')
        auth.chmod(0o600)
        replacement = grok / "auth.json.new"
        replacement.write_bytes(b'{"fixture":"credential-b"}\n')
        replacement.chmod(0o600)
        real_stat = os.stat
        rotated = False

        def rotate_before_link_read(path, *args, **kwargs):
            nonlocal rotated
            if path == "auth.json" and not rotated:
                rotated = True
                replacement.replace(auth)
            return real_stat(path, *args, **kwargs)

        with mock.patch.object(router.os, "stat", side_effect=rotate_before_link_read):
            self.assertIsNone(router._grok_auth_file_identity(home=home))
        self.assertTrue(rotated)

    def test_grok_subscription_auth_rejects_rotated_directory_entry(self) -> None:
        catalog, _ = router._load_catalog()
        home = self._grok_auth_home()
        auth = home / ".grok" / "auth.json"
        replacement = auth.with_name("auth.json.new")
        replacement.write_bytes(auth.read_bytes())
        replacement.chmod(0o600)
        real_stat = os.stat
        rotated = False

        def rotate_before_link_read(path, *args, **kwargs):
            nonlocal rotated
            if path == "auth.json" and not rotated:
                rotated = True
                replacement.replace(auth)
            return real_stat(path, *args, **kwargs)

        with mock.patch.object(cli.os, "stat", side_effect=rotate_before_link_read):
            status = cli._grok_subscription_auth_status(
                catalog, home=home, now_unix=1_100
            )
        self.assertTrue(rotated)
        self.assertEqual(status["status"], "changed-during-read")
        self.assertFalse(status["authenticated"])
        self.assertFalse(status["entitlement_verified"])

    def test_grok_subscription_auth_requires_exact_private_oidc_tier(self) -> None:
        catalog, _ = router._load_catalog()
        valid_home = self._grok_auth_home()
        valid = cli._grok_subscription_auth_status(
            catalog,
            home=valid_home,
            now_unix=1_100,
        )
        self.assertEqual(valid["status"], "valid")
        self.assertTrue(valid["authenticated"])
        self.assertTrue(valid["entitlement_verified"])
        self.assertEqual(valid["subscription_tier"], "SuperGrok")
        self.assertRegex(valid["account_binding_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(
            valid["auth_file_identity_sha256"],
            router._grok_auth_file_identity(home=valid_home),
        )

        missing_home = self.root / "grok-auth-missing-home"
        missing_home.mkdir(mode=0o700)
        missing = cli._grok_subscription_auth_status(
            catalog, home=missing_home, now_unix=1_100
        )
        self.assertEqual(missing["status"], "missing")
        self.assertEqual(
            missing["auth_file_identity_sha256"],
            router._grok_auth_file_identity(home=missing_home),
        )

        wrong_tier = cli._grok_subscription_auth_status(
            catalog,
            home=self._grok_auth_home(tier=0),
            now_unix=1_100,
        )
        self.assertEqual(wrong_tier["status"], "entitlement-mismatch")
        self.assertFalse(wrong_tier["entitlement_verified"])

        expired = cli._grok_subscription_auth_status(
            catalog,
            home=self._grok_auth_home(expires_at=1_120),
            now_unix=1_100,
        )
        self.assertEqual(expired["status"], "entitlement-mismatch")

        unsafe = cli._grok_subscription_auth_status(
            catalog,
            home=self._grok_auth_home(file_mode=0o644),
            now_unix=1_100,
        )
        self.assertEqual(unsafe["status"], "unsafe-file")

        unsafe_directory_home = self._grok_auth_home()
        (unsafe_directory_home / ".grok").chmod(0o770)
        unsafe_directory = cli._grok_subscription_auth_status(
            catalog,
            home=unsafe_directory_home,
            now_unix=1_100,
        )
        self.assertEqual(unsafe_directory["status"], "unsafe-directory")

        ambiguous = cli._grok_subscription_auth_status(
            catalog,
            home=self._grok_auth_home(extra_account=True),
            now_unix=1_100,
        )
        self.assertEqual(ambiguous["status"], "ambiguous-account")

    def test_tierless_grok_oidc_login_never_claims_paid_entitlement(self) -> None:
        catalog, _ = router._load_catalog()
        home = self._grok_auth_home(tier=None)
        verified_login = cli._grok_subscription_auth_status(
            catalog, home=home, now_unix=1_100,
        )
        self.assertEqual(verified_login["status"], "tier-unverified")
        self.assertTrue(verified_login["authenticated"])
        self.assertFalse(verified_login["entitlement_verified"])
        self.assertIsNone(verified_login["subscription_tier"])
        self.assertRegex(
            verified_login["account_binding_sha256"], r"^[0-9a-f]{64}$",
        )
        self.assertEqual(
            verified_login["auth_file_identity_sha256"],
            router._grok_auth_file_identity(home=home),
        )

        def metadata(_harnesses, harness, arguments, _catalog):
            if harness == "grok" and arguments == ["models"]:
                return {
                    "ok": True,
                    "stdout": (
                        "You are logged in with grok.com.\\n"
                        "Default model: grok-4.7\\n"
                        "Available models:\\n  * grok-4.7 (default)\\n"
                    ),
                    "stderr": "",
                }
            return {"ok": False, "stdout": "", "stderr": ""}

        with (
            mock.patch.object(
                cli, "_binary_versions",
                return_value={"grok": {"available": True, "binary": "/grok"}},
            ),
            mock.patch.object(cli, "_run_harness_metadata", side_effect=metadata),
            mock.patch.object(
                cli, "_grok_subscription_auth_status",
                side_effect=[dict(verified_login), dict(verified_login)],
            ),
            mock.patch.object(
                cli, "_openhands_subscription_auth_status",
                return_value={"authenticated": False},
            ),
            mock.patch.object(cli, "_resolve_executable", return_value=None),
        ):
            probe = cli._probe(catalog)
        grok = probe["providers"]["grok"]
        self.assertTrue(grok["logged_in"])
        self.assertFalse(grok["entitlement_verified"])
        self.assertIsNone(grok["subscription_tier"])
        self.assertEqual(grok["models"], ["grok-4.7"])
        self.assertNotIn("grok-com", probe["verified_quota_pools"])
        route47 = next(
            r for r in catalog["routes"] if r["id"] == "grok-4.7-review-high"
        )
        route46 = next(
            r for r in catalog["routes"] if r["id"] == "grok-4.6-review-high"
        )
        self.assertEqual(
            router._route_available(route47, catalog, {"catalog": probe}),
            (False, "Grok SuperGrok entitlement is unverified"),
        )
        self.assertFalse(router._route_available(route46, catalog, {"catalog": probe})[0])

        # An explicitly null tier is not the same as an absent tier claim.
        null_tier = cli._grok_subscription_auth_status(
            catalog, home=self._grok_auth_home(tier=None, explicit_null_tier=True), now_unix=1_100,
        )
        self.assertEqual(null_tier["status"], "entitlement-mismatch")
        self.assertFalse(null_tier["authenticated"])

    def _claude_picker_fixture(self, *, opus: str = "claude-opus-5-5", sonnet: str = "claude-sonnet-5-5") -> dict:
        return {
            "type": "control_response",
            "response": {
                "subtype": "success",
                "request_id": cli._CLAUDE_PICKER_REQUEST_ID,
                "pending_permission_requests": [],
                "response": {
                    "claude_code_version": "2.1.308",
                    "account": {"email": "private-account-marker", "tokenSource": "private-token-marker"},
                    "models": [
                        {"value": "opus", "resolvedModel": opus,
                         "supportedEffortLevels": ["low", "high"]},
                        {"value": "sonnet", "resolvedModel": sonnet,
                         "supportedEffortLevels": ["low", "high"]},
                        {"value": "default", "resolvedModel": "claude-fable-5-2"},
                        {"value": "fable", "resolvedModel": "claude-fable-5-2",
                         "description": "private-description-marker"},
                    ],
                },
            },
        }

    def test_claude_picker_detects_exact_family_drift_without_promoting_paid_or_alias_routes(self) -> None:
        catalog, _ = router._load_catalog()
        message = self._claude_picker_fixture(opus="claude-opus-6")
        result = cli._claude_picker_projection(json.dumps(message), catalog)
        self.assertEqual("observed", result["status"])
        self.assertEqual({"opus": "claude-opus-6", "sonnet": "claude-sonnet-5-5"}, result["aliases"])
        self.assertEqual(["claude-opus-6"], result["unconfigured_models"])
        self.assertEqual(["claude-opus-6"], result["qualification_required"])
        self.assertFalse(result["subscription_entitlement_verified"])
        self.assertFalse(result["model_execution_verified"])
        self.assertTrue(result["no_model_request_sent"])
        serialized = json.dumps(result)
        self.assertNotIn("private-", serialized)
        self.assertNotIn("fable", serialized)
        cli._assert_probe_digest_safe(result)
        route = next(r for r in catalog["routes"] if r["id"] == "claude-opus-5.5-high")
        state = {"catalog": {"harnesses": {"claude": {"available": True}},
                             "providers": {"claude": {"auth": {"logged_in": True,
                                "auth_method": "claude.ai", "subscription_type": "pro"},
                                "review_model_inventory": result}}}}
        available, reason = router._route_available(route, catalog, state)
        self.assertTrue(available)
        self.assertIn("requires qualification", reason)
        result = cli._claude_picker_projection(json.dumps(self._claude_picker_fixture()), catalog)
        state["catalog"]["providers"]["claude"]["review_model_inventory"] = result
        self.assertEqual([], result["qualification_required"])
        self.assertIn("matches configured exact reviewer", router._route_available(route, catalog, state)[1])
        state["catalog"]["providers"]["claude"]["review_model_inventory"] = {"status": "unavailable"}
        self.assertIn("picker unavailable", router._route_available(route, catalog, state)[1])

    def test_claude_picker_rejects_ambiguous_malformed_or_model_turn_envelopes(self) -> None:
        catalog, _ = router._load_catalog()
        for case in ("wrong-id", "missing-family", "duplicate-family", "wrong-family", "bad-effort", "pending-permission", "model-turn"):
            with self.subTest(case=case):
                msg = self._claude_picker_fixture()
                response = msg["response"]
                rows = response["response"]["models"]
                if case == "wrong-id":
                    response["request_id"] = "different"
                elif case == "missing-family":
                    rows.pop(0)
                elif case == "duplicate-family":
                    rows.append(dict(rows[0]))
                elif case == "wrong-family":
                    rows[0]["resolvedModel"] = "claude-fable-5-2"
                elif case == "bad-effort":
                    rows[0]["supportedEffortLevels"] = ["high", {"invalid": True}]
                elif case == "pending-permission":
                    response["pending_permission_requests"] = [{}]
                raw = json.dumps(msg)
                if case == "model-turn":
                    raw += "\n" + json.dumps({"type": "assistant", "message": {}})
                with self.assertRaises((ValueError, TypeError)):
                    cli._claude_picker_projection(raw, catalog)

    def test_reuse_requires_the_same_client_and_picker_version(self):
        record = {"available": True, "binary": "/opt/claude", "version_ok": True,
                  "version": ["2.1.358 (Claude Code)"]}
        inventory = {"cli_version": "2.1.358"}
        before = {"harnesses": {"claude": record},
                  "providers": {"claude": {"review_model_inventory": inventory}}}
        def cached(**change):
            return cli._same_probe_client(before, {"claude": dict(record, **change)}, "claude")
        self.assertIs(cached(), inventory)
        self.assertIsNone(cached(binary="/opt/new-client"))
        self.assertIsNone(cached(version=["2.1.359 (Claude Code)"]))
        self.assertIsNone(cached(version_ok=False))
        inventory["cli_version"] = "2.1.337"
        self.assertIsNone(cached())

    def test_public_model_hints_do_not_grant_execution_or_reset_gap_age(self):
        catalog, _ = router._load_catalog()
        now = datetime.now(timezone.utc)
        local = {"aliases": {"opus": "claude-opus-5-5", "sonnet": "claude-sonnet-5-5"}}
        line = "| Claude API ID | `claude-opus-5-10` | `claude-sonnet-5-5` |"
        previous = {}
        def observe(hours):
            result = cli._claude_freshness(catalog, previous, local, now + timedelta(hours=hours))
            previous["providers"] = {"claude": {"model_freshness": result}}
            return result
        with mock.patch.object(cli, "_resolve_executable", return_value="/usr/bin/curl"), \
                mock.patch.object(cli, "_run_metadata", return_value={"ok": True, "stdout": line}) as get:
            first = observe(0)
            self.assertEqual(first["gaps"]["opus"]["reason"], "check_client_or_entitlement")
            self.assertFalse(first["execution_authorized"])
            self.assertEqual(first, observe(23))
            get.assert_called_once()
            local["aliases"]["opus"] = "claude-opus-5-10"
            local["qualification_required"] = ["claude-opus-5-10"]
            pending = observe(24)
            self.assertEqual(get.call_count, 2)
            self.assertEqual(pending["gaps"]["opus"]["reason"], "qualification_required")
            self.assertFalse(pending["gaps"]["opus"]["overdue"])
            self.assertTrue(observe(48)["gaps"]["opus"]["overdue"])
            self.assertEqual(get.call_count, 3)
            state = {}
            with mock.patch("grabowski_alert_outbox.enqueue_and_schedule",
                            return_value={"dispatch_scheduled": True}) as notify:
                self.assertTrue(cli._notify_model_delays(state, previous))
                self.assertFalse(cli._notify_model_delays(state, previous))
                notify.assert_called_once()
            local["qualification_required"] = []
            self.assertEqual(observe(49)["gaps"], {})
            self.assertTrue(cli._notify_model_delays(state, previous))
            self.assertEqual(state["model_delay_notices"], {})
            get.return_value = {"ok": True, "stdout": line + "\n" + line}
            self.assertEqual(observe(74)["published"]["status"], "unavailable")

    def test_publication_outage_alone_never_creates_a_delay_notice(self):
        catalog, _ = router._load_catalog()
        now = datetime.now(timezone.utc)
        local = {"aliases": {"opus": "claude-opus-5-5", "sonnet": "claude-sonnet-5-5"}}
        provider = {}
        probe = {"providers": {"claude": provider}}
        with mock.patch.object(cli, "_resolve_executable", return_value="/usr/bin/curl"), \
                mock.patch.object(cli, "_run_metadata", return_value={"ok": False}), \
                mock.patch("grabowski_alert_outbox.enqueue_and_schedule") as notify:
            for hours in (0, 48, 72):
                freshness = cli._claude_freshness(catalog, probe, local, now + timedelta(hours=hours))
                provider["model_freshness"] = freshness
                self.assertEqual(freshness["published"]["status"], "unavailable")
                cli._notify_model_delays({}, probe)
            notify.assert_not_called()
            self.assertEqual(freshness["gaps"], {})
            local["qualification_required"] = ["claude-opus-5-5"]
            gap = cli._claude_freshness(catalog, probe, local, now + timedelta(hours=73))["gaps"]
            self.assertEqual(gap["opus"]["reason"], "qualification_required")
            self.assertFalse(gap["opus"]["overdue"])

    def test_outage_and_missing_login_do_not_duplicate_attention(self):
        catalog, _ = router._load_catalog()
        now = datetime.now(timezone.utc)
        legacy = {"reason": "publication_unavailable", "model": None, "overdue": True,
                  "initial_reason": "publication_unavailable", "since": now.isoformat()}
        provider = {"signin_lifetime": {"status": "sign_in_required"},
                    "model_freshness": {"gaps": {"opus": legacy}}}
        probe = {"providers": {"claude": provider}}
        local = cli._claude_review_inventory(catalog, available=True, auth={})
        self.assertEqual(cli._provider_auth_attention(probe)["claude"], "sign_in_required")
        publication = {"models": {"opus": "claude-opus-5-6", "sonnet": "claude-sonnet-5-6"}}
        with mock.patch.object(cli, "_published_claude", return_value=publication), \
                mock.patch("grabowski_alert_outbox.enqueue_and_schedule") as notify:
            self.assertFalse(cli._notify_model_delays({}, probe))
            for hours in (0, 49):
                result = cli._claude_freshness(catalog, probe, local, now + timedelta(hours=hours))
                self.assertEqual(result["gaps"], {})
                provider["model_freshness"] = result
                self.assertFalse(cli._notify_model_delays({}, probe))
            notify.assert_not_called()

    def test_outage_retains_known_gap_age_without_paging_on_stale_publication(self):
        catalog, _ = router._load_catalog()
        now = datetime.now(timezone.utc)
        local = {"aliases": {"opus": "claude-opus-5-5", "sonnet": "claude-sonnet-5-5"}}
        good = {"status": "observed", "models": dict(local["aliases"], opus="claude-opus-5-6")}
        down = {"status": "unavailable", "models": {}}
        provider = {}
        probe = {"providers": {"claude": provider}}
        state = {}
        def observe(hours, publication):
            with mock.patch.object(cli, "_published_claude", return_value=publication):
                fresh = cli._claude_freshness(catalog, probe, local, now + timedelta(hours=hours))
            provider["model_freshness"] = fresh
            return fresh["gaps"]
        with mock.patch("grabowski_alert_outbox.enqueue_and_schedule",
                        return_value={"dispatch_scheduled": True}) as notify:
            start = observe(0, good)["opus"]["since"]
            for hours, page in [(24, down), (26, good), (48, down)]:
                self.assertEqual(observe(hours, page)["opus"]["since"], start)
                self.assertFalse(cli._notify_model_delays(state, probe))
            notify.assert_not_called()
            self.assertTrue(observe(49, good)["opus"]["overdue"])
            self.assertTrue(cli._notify_model_delays(state, probe))
            observe(50, down)
            self.assertFalse(cli._notify_model_delays(state, probe))
            observe(51, good)
            self.assertFalse(cli._notify_model_delays(state, probe))
            notify.assert_called_once()
            local["aliases"]["opus"] = "claude-opus-5-6"
            self.assertEqual(observe(52, down), {})

    def test_pending_qualification_survives_simultaneous_metadata_failure(self):
        catalog, _ = router._load_catalog()
        now = datetime.now(timezone.utc)
        model = "claude-opus-5-6"
        local = {"aliases": {"opus": model}, "qualification_required": [model]}
        good = {"status": "observed", "models": dict(local["aliases"])}
        down = {"status": "unavailable", "models": {}}
        failed = {"status": "unavailable", "reason": "initialize_failed"}
        signed_out = dict(failed, reason="subscription_auth_unavailable")
        provider = {}
        probe = {"providers": {"claude": provider}}
        state = {}
        def observe(hours, page, inventory):
            with mock.patch.object(cli, "_published_claude", return_value=page):
                fresh = cli._claude_freshness(catalog, probe, inventory, now + timedelta(hours=hours))
            provider["model_freshness"] = fresh
            return fresh["gaps"]
        with mock.patch("grabowski_alert_outbox.enqueue_and_schedule",
                        return_value={"dispatch_scheduled": True}) as notify:
            self.assertEqual(observe(-1, down, failed), {})
            initial = observe(0, good, local)["opus"]
            for hours, page, inventory in [(24, down, failed), (25, down, failed),
                                            (26, good, local), (47, good, signed_out),
                                            (48, down, failed)]:
                gap = observe(hours, page, inventory)["opus"]
                self.assertEqual(gap["since"], initial["since"])
                self.assertEqual(gap["model"], model)
                self.assertFalse(cli._notify_model_delays(state, probe))
            notify.assert_not_called()
            self.assertTrue(observe(49, good, local)["opus"]["overdue"])
            self.assertTrue(cli._notify_model_delays(state, probe))
            observe(50, down, failed)
            self.assertFalse(cli._notify_model_delays(state, probe))
            observe(51, good, local)
            self.assertFalse(cli._notify_model_delays(state, probe))
            notify.assert_called_once()
            self.assertEqual(observe(52, down, dict(local, qualification_required=[])), {})

    def test_outbox_conflict_is_visible_and_retry_keeps_identity(self):
        from grabowski_alert_outbox import AlertOutboxConflictError
        gap = {"model": "claude-sonnet-5-6", "initial_reason": "qualification_required",
               "reason": "qualification_required", "overdue": True, "since": "2026-12-25T00:00:00Z"}
        provider = {"model_freshness": {"gaps": {"sonnet": gap}}}
        probe = {"providers": {"claude": provider}}
        state = {}
        errors = io.StringIO()
        with redirect_stderr(errors), mock.patch("grabowski_alert_outbox.enqueue_and_schedule",
                side_effect=[AlertOutboxConflictError("private material"), {"dispatch_scheduled": True}]) as send:
            self.assertFalse(cli._notify_model_delays(state, probe))
            self.assertIn("AlertOutboxConflictError", errors.getvalue())
            self.assertNotIn("private material", errors.getvalue())
            self.assertTrue(cli._notify_model_delays(state, probe))
            self.assertEqual(send.call_args_list[0], send.call_args_list[1])

    def test_overdue_notice_survives_reason_change_after_enqueue(self):
        catalog, _ = router._load_catalog()
        now = datetime.now(timezone.utc)
        local = {"aliases": {"opus": "claude-opus-5-5", "sonnet": "claude-sonnet-5-5"}}
        published = {"status": "observed", "models": dict(local["aliases"], opus="claude-opus-5-6")}
        provider = {}
        probe = {"providers": {"claude": provider}}
        state = {}
        outbox = self.root / "private-alerts"
        def observe(hours):
            provider["model_freshness"] = cli._claude_freshness(
                catalog, probe, local, now + timedelta(hours=hours))
        with mock.patch.object(cli, "_published_claude", return_value=published), \
                mock.patch.dict(os.environ, {"GRABOWSKI_ALERT_OUTBOX_ROOT": str(outbox)}), \
                mock.patch("grabowski_alert_outbox.schedule_dispatch", side_effect=[False, True]) as schedule:
            observe(0)
            observe(48)
            self.assertFalse(cli._notify_model_delays(state, probe))
            self.assertEqual(len(list(outbox.glob("*.json"))), 1)
            local["aliases"]["opus"] = "claude-opus-5-6"
            local["qualification_required"] = ["claude-opus-5-6"]
            observe(49)
            self.assertEqual(provider["model_freshness"]["gaps"]["opus"]["reason"], "qualification_required")
            self.assertTrue(cli._notify_model_delays(state, probe))
            self.assertFalse(cli._notify_model_delays(state, probe))
            self.assertEqual(schedule.call_count, 2)
            self.assertEqual(schedule.call_args_list[0], schedule.call_args_list[1])
            self.assertEqual(len(list(outbox.glob("*.json"))), 1)

    def test_only_successful_native_claude_review_supplies_role_evidence(self):
        import grabowski_agent_role as role
        model = "claude-opus-5-6"
        payload = dict(role="review", returncode=0, verdict="NEEDS_CHANGE",
                       review_provider_contract=role.CLAUDE_REVIEW_JSON_CONTRACT,
                       review_document_contract=role.REVIEW_DOCUMENT_CONTRACT,
                       review_actual_model=model, review_requested_model=model,
                       expected_dirty=False, worktree_dirty_after=False,
                       expected_head="a"*40, head_before="a"*40, head_after="a"*40,
                       expected_diff_sha256="b"*64, diff_after="b"*64,
                       review_attempt_unit="grabowski-job-123456abcdef",
                       review_attempt_origin_sha256="c"*64)
        self.assertTrue(role._successful_claude_review(payload))
        for keys in (("expected_head", "head_before", "head_after"),
                     ("expected_diff_sha256", "diff_after")):
            for value in (None, "", "invalid", 1):
                with self.subTest(keys=keys, value=value):
                    broken = {k: v for k, v in payload.items() if k not in keys}
                    if value is not None:
                        broken.update(dict.fromkeys(keys, value))
                    self.assertFalse(role._successful_claude_review(broken))
        for key, value in (("role", "writer"), ("returncode", 125), ("verdict", "INVALID"),
                           ("review_actual_model", "claude-opus-5-5"), ("head_after", "f"*40),
                           ("worktree_dirty_after", True), ("review_attempt_unit", None),
                           ("review_refutation_error", "invalid")):
            with self.subTest(key=key):
                self.assertFalse(role._successful_claude_review({**payload, key: value}))

    def test_bound_receipt_clears_only_matching_alarm_without_granting_routing(self):
        catalog, validation = router._load_catalog()
        arg = "claude-opus-5-6"
        other = "claude-sonnet-5-6"
        route = next(r for r in catalog["routes"] if r["id"] == "claude-opus-5.6-high")
        binding = "a"*64
        now = datetime.now(timezone.utc) - timedelta(seconds=30)
        auth = {"logged_in": True, "subscription_type": "pro", "auth_method": "claude.ai",
                "usage_credits_off_confirmed": True}
        inv = {"status": "observed", "cli_version": "2.1.358", "models": {arg: ["high"], other: ["high"]},
               "aliases": {"opus": arg, "sonnet": other}, "qualification_required": [arg, other],
               "inventory_observed_at": now.isoformat(), "inventory_reused": False,
               "account_binding_sha256": binding}
        provider = {"auth": auth, "review_model_inventory": inv}
        state = cli._default_state(validation["catalog_sha256"])
        state["catalog"] = {"observed_at": now.isoformat(), "harnesses": {"claude": {"available": True}},
                            "providers": {"claude": provider}}
        cli._atomic_write_private_json(self.state, state)
        event = dict(info={"isUsingOverage": False, "overageStatus": "rejected"},
                     surface="claude-code", model=arg, execution_verified=True,
                     account_binding_sha256=binding, session_id="test-session",
                     review_receipt_sha256="e"*64)
        for i, patch in enumerate(({"review_receipt_sha256": None}, {"execution_verified": False},
                                   {"account_binding_sha256": "b"*64}, {"info": {}},
                                   {"session_id": None}, {"model": "opus"})):
            with self.subTest(i=i):
                cli.record_claude_provider_event(**{**event, **patch},
                    observed_at=(now + timedelta(seconds=i)).isoformat())
                self.assertFalse(router._bound_claude_qualification(route, router._load_state()))
        cli.record_claude_provider_event(**event, observed_at=(now + timedelta(seconds=10)).isoformat())
        current = router._load_state()
        self.assertTrue(router._bound_claude_qualification(route, current))
        score = router._score_route(route, "independent-review", catalog, current, changed_files=1,
                                    duration_minutes=25, novelty="low", risk_flags=[], latency_priority=False,
                                    reviewer=True, previous_group=None, previous_provider=None)
        self.assertIsNone(score[0])
        with self.assertRaisesRegex(router.CodingAgentRouterError, "bound native review"):
            router.review_route_execution_contract(route["id"])
        health = router._catalog_route_health(route, catalog, current, current=True, grok_current=False)
        self.assertEqual(health["status"], "degraded")
        self.assertIn("automatic routing not enabled", health["reason"])
        self.assertFalse(router._bound_claude_qualification(dict(route, effort="low"), current))
        cli._apply_review_qualifications(catalog, provider, current)
        self.assertEqual(inv["qualification_required"], [other])
        with mock.patch.object(cli, "_published_claude", return_value={"models": inv["aliases"]}):
            gaps = cli._claude_freshness(catalog, {}, inv, now)["gaps"]
            self.assertEqual(list(gaps), ["sonnet"])
        current_inv = current["catalog"]["providers"]["claude"]["review_model_inventory"]
        current_inv["account_binding_sha256"] = "b"*64
        self.assertFalse(router._bound_claude_qualification(route, current))
        current_inv["account_binding_sha256"] = binding
        current_inv["models"][arg] = []
        self.assertFalse(router._bound_claude_qualification(route, current))
        self.assertNotIn(route["model"], catalog["quota_pools"]["claude-pro"]["included_models_live_verified"])

    def test_dedicated_review_proof_follows_exact_generation_across_catalog_reset(self):
        catalog, validation = router._load_catalog()
        route = next(r for r in catalog["routes"] if r["id"] == "claude-opus-5.6-high")
        model = "claude-opus-5-6"
        now = datetime.now(timezone.utc).isoformat()
        generation = "a"*64
        auth = dict(logged_in=True, subscription_type=None, auth_method="oauth_token",
                    usage_credits_off_confirmed=False, dedicated_owner_cost_binding_sha256=generation)
        for reset in (False, True):
            for live, observed, expect, denied in (
                    (generation, generation, True, None), (None, generation, False, None),
                    ("b"*64, generation, False, None), (generation, "b"*64, False, None),
                    (generation, generation, False, "blocked"), (generation, generation, False, "cooldown"),
                    (generation, generation, False, "exhausted")):
                with self.subTest(reset=reset, live=live, observed=observed, denied=denied):
                    inv = dict(status="observed", models={model: ["high"]}, cli_version="2.1.358",
                               inventory_observed_at=now, inventory_reused=False,
                               account_binding_sha256=observed, qualification_required=[model])
                    state = cli._default_state("0"*64 if reset else validation["catalog_sha256"])
                    if denied:
                        state["pools"]["claude-pro"] = dict(status=denied)
                    state["catalog"] = {"observed_at": now, "harnesses": {"claude": {"available": True}},
                                        "providers": {"claude": {"auth": auth, "review_model_inventory": inv}}}
                    cli._atomic_write_private_json(self.state, state)
                    with mock.patch.object(cli, "claude_dedicated_cost_binding", return_value=live):
                        cli.record_claude_provider_event(
                            {"isUsingOverage": False, "overageStatus": "rejected"},
                            surface="claude-code", model=model, execution_verified=True,
                            account_binding_sha256=observed, session_id="test-session",
                            review_receipt_sha256="e"*64, observed_at=now)
                    saved = router._load_state()
                    proof = saved["routes"].get(route["id"], {}).get("review_qualification")
                    self.assertEqual(bool(proof), expect)
                    if proof:
                        self.assertEqual(proof["account_binding_sha256"], generation)
                    if denied:
                        self.assertEqual(saved["pools"], state["pools"])
                        self.assertEqual(saved["routes"], state["routes"])
                        self.assertEqual(saved["catalog_sha256"], state["catalog_sha256"])
                        if reset:
                            self.assertEqual(saved, state)
                    elif reset:
                        self.assertNotIn("harnesses", saved["catalog"])

    def test_first_review_after_catalog_change_survives_without_restoring_old_auth(self):
        catalog, validation = router._load_catalog()
        route = next(r for r in catalog["routes"] if r["id"] == "claude-opus-5.6-high")
        model = "claude-opus-5-6"
        now = datetime.now(timezone.utc)
        binding = "a"*64
        auth = {"logged_in": True, "subscription_type": "pro", "auth_method": "claude.ai",
                "usage_credits_off_confirmed": True}
        inv = {"status": "observed", "models": {model: ["high"]}, "cli_version": "2.1.358",
               "inventory_observed_at": now.isoformat(), "inventory_reused": False,
               "account_binding_sha256": binding, "qualification_required": [model]}
        probe = {"observed_at": now.isoformat(), "harnesses": {"claude": {"available": True}},
                 "providers": {"claude": {"auth": auth, "review_model_inventory": inv}}}
        event = dict(info={"isUsingOverage": False, "overageStatus": "rejected"},
                     surface="claude-code", model=model, execution_verified=True,
                     account_binding_sha256=binding, session_id="test-session",
                     review_receipt_sha256="e"*64, observed_at=now.isoformat())
        for patch, changes, expect in (
            ({"account_binding_sha256": "b"*64}, {}, False),
            ({"execution_verified": False}, {}, False),
            ({"info": {"isUsingOverage": True}}, {}, False),
            ({}, {"observed_at": (now - timedelta(days=2)).isoformat()}, False),
            ({}, {}, True),
        ):
            with self.subTest(patch=patch, changes=changes):
                state = cli._default_state("0"*64)
                state["catalog"] = {**probe, **changes}
                cli._atomic_write_private_json(self.state, state)
                cli.record_claude_provider_event(**{**event, **patch})
                saved = router._load_state()
                self.assertEqual(saved["catalog_sha256"], validation["catalog_sha256"])
                self.assertNotIn("harnesses", saved["catalog"])
                self.assertFalse(router._bound_claude_qualification(route, saved))
                current = {**saved, "catalog": probe}
                self.assertEqual(router._bound_claude_qualification(route, current), expect)
                if expect:
                    proof = saved["routes"][route["id"]]["review_qualification"]
                    self.assertEqual(proof["cli_version"], "2.1.358")
                    self.assertEqual(proof["receipt_sha256"], event["review_receipt_sha256"])
                    fresh = {**inv, "cli_version": "2.1.359"}
                    cli._apply_review_qualifications(catalog, {"review_model_inventory": fresh}, saved)
                    self.assertEqual(fresh["qualification_required"], [])

    def test_review_proof_survives_unrelated_catalog_change_and_first_probe(self):
        catalog, validation = router._load_catalog()
        route = next(r for r in catalog["routes"] if r["id"] == "claude-opus-5.6-high")
        model = "claude-opus-5-6"
        binding = "a"*64
        proof = {"receipt_sha256": "b"*64, "route_sha256": router._canonical_sha256(route),
                 "account_binding_sha256": binding, "model": model, "cli_version": "2.1.358"}
        state = cli._default_state(validation["catalog_sha256"])
        state["routes"][route["id"]] = {"review_qualification": proof, "last_outcome": "failure"}
        state["routes"]["other"] = {"last_outcome": "success"}
        updated = {**catalog, "routes": [*catalog["routes"], {"id": "unrelated", "enabled": False}]}
        digest = router._canonical_sha256(updated)
        self.assertNotEqual(digest, state["catalog_sha256"])
        reset = cli._load_mutable_state(digest, value=state)
        self.assertEqual(reset["routes"], {route["id"]: {"review_qualification": proof}})
        self.assertEqual(reset["catalog"], {})

        def pending(snapshot, candidate, account=binding, version="2.1.358"):
            inv = {"status": "observed", "models": {model: ["high"]},
                   "qualification_required": [model], "account_binding_sha256": account,
                   "cli_version": version,
                   "inventory_observed_at": datetime.now(timezone.utc).isoformat(),
                   "inventory_reused": False}
            cli._apply_review_qualifications(candidate, {"review_model_inventory": inv}, snapshot)
            return inv["qualification_required"]

        for snapshot in (state, reset):
            self.assertEqual(pending(snapshot, updated), [])
            self.assertEqual(pending(snapshot, updated, "d"*64), [model])
            self.assertEqual(pending(snapshot, updated, version="2.1.359"), [])
            self.assertEqual(pending(snapshot, updated, version=None), [model])
            for patch in ({"effort": "low"}, {"model": "claude-opus-5.7"},
                          {"enabled": False}, {"argv_prefix": [*route["argv_prefix"], "--other"]}):
                changed = dict(updated, routes=[dict(route, **patch)])
                self.assertEqual(pending(snapshot, changed), [model])

    def test_first_review_alert_renders_action_without_dispatching_a_model(self):
        from grabowski_ntfy_dispatch import render_alert_notification
        root = self.root / "alert-test"
        gap = {"model": "claude-sonnet-5-6", "initial_reason": "qualification_required",
               "reason": "qualification_required", "overdue": True, "since": "2026-12-25T00:00:00Z"}
        provider = {"model_freshness": {"gaps": {"sonnet": gap}}}
        with mock.patch.dict(os.environ, {"GRABOWSKI_ALERT_OUTBOX_ROOT": str(root)}), \
                mock.patch("grabowski_alert_outbox.schedule_dispatch", return_value=True):
            self.assertTrue(cli._notify_model_delays({}, {"providers": {"claude": provider}}))
            receipt = json.loads(next(root.glob("*.json")).read_text())
            rendered = render_alert_notification(receipt)
            self.assertIn("claude-sonnet-5-6", rendered["body"])
            self.assertIn("Review", rendered["body"])
            self.assertIn("Planmodus", rendered["body"])

    def test_local_review_candidates_require_live_picker_and_real_qualification(self):
        catalog, _ = router._load_catalog()
        for family in ("opus", "sonnet"):
            arg = f"claude-{family}-5-6"
            route = next(r for r in catalog["routes"] if r["model"] == f"claude-{family}-5.6"
                         and r["harness"] == "claude")
            self.assertTrue(router._claude_read_only_review_route(route))
            self.assertTrue(router._unqualified_claude_review(route, catalog))
            self.assertEqual(route["quota_pools"], ["claude-pro"])
            inv = {"status": "observed", "models": {arg: ["high"]}}
            state = {"catalog": {"harnesses": {"claude": {"available": True}},
                                  "providers": {"claude": {"auth": {"logged_in": True,
                                      "auth_method": "claude.ai", "subscription_type": "pro"},
                                      "review_model_inventory": inv}}}}
            self.assertTrue(router._route_available(route, catalog, state)[0])
            projection = cli._claude_inventory_for_catalog(catalog, inv["models"])
            self.assertIn(arg, projection["qualification_required"])
            self.assertNotIn(arg, projection["unconfigured_models"])
            score = router._score_route(route, "independent-review", catalog, state, changed_files=1,
                                        duration_minutes=25, novelty="low", risk_flags=[], latency_priority=False,
                                        reviewer=True, previous_group=None, previous_provider=None)
            self.assertIsNone(score[0])
            inv["models"][arg] = ["low"]
            self.assertFalse(router._route_available(route, catalog, state)[0])
            inv["models"] = None
            self.assertFalse(router._route_available(route, catalog, state)[0])
        self.assertEqual(router._route_family("claude-opus-5.10-high"), "claude-opus-high")
        self.assertEqual(router._route_family("claude-opus-5.10-high"),
                         router._route_family("claude-opus-5.6-high"))
        self.assertGreater(router._model_revision({"model": "claude-opus-5.10"}),
                           router._model_revision({"model": "claude-opus-5.6"}))

    def test_candidate_requires_fresh_bound_native_review_and_pool_admission(self):
        catalog, validation = router._load_catalog()
        route = next(r for r in catalog["routes"] if r["id"] == "claude-opus-5.6-high")
        argv = [*route["argv_prefix"], "Review"]
        auth = {"logged_in": True, "subscription_type": "pro", "auth_method": "claude.ai",
                "usage_credits_off_confirmed": True}
        inv = {"status": "observed", "models": {"claude-opus-5-6": ["high"]}}
        state = {"catalog": {"harnesses": {"claude": {"available": True}},
                             "providers": {"claude": {"auth": auth, "review_model_inventory": inv}}},
                 "pools": {"claude-pro": {}}, "catalog_sha256": validation["catalog_sha256"]}
        for capability in ("any", "review"):
            with self.assertRaisesRegex(router.CodingAgentRouterError, "bound native review"):
                router._advisory_route_execution_contract(
                    route["id"], capability=capability, paid_execution_authorized=False)
        def defect():
            with mock.patch("grabowski_agent_sandbox.claude_headless_settings_path", return_value=None):
                return router.claude_review_cost_defect(argv, str(self.root))
        with mock.patch.object(router, "_load_optional_advisory_state", return_value=(state, None)), \
                mock.patch.object(router, "_state_catalog_fresh", return_value=True) as fresh, \
                mock.patch.object(router, "_claude_config_cost_defect", return_value=None), \
                mock.patch.object(router, "_claude_login_cost_defect", return_value=None) as login:
            self.assertIsNone(defect())
            login.assert_called_once()
            self.assertEqual(router._catalog_route_health(
                route, catalog, state, current=True, grok_current=False)["status"], "degraded")
            for pool in ({"status": "blocked"}, {"status": "exhausted"}, {"active_sessions": 1}):
                state["pools"]["claude-pro"] = pool
                self.assertIsNotNone(defect())
            state["pools"]["claude-pro"] = {}
            auth["usage_credits_off_confirmed"] = False
            self.assertIsNotNone(defect())
            auth["usage_credits_off_confirmed"] = True
            inv["models"] = {}
            self.assertIsNotNone(defect())
            inv["models"] = {"claude-opus-5-6": ["high"]}
            fresh.return_value = False
            self.assertIsNotNone(defect())
            fresh.return_value = True
            state["catalog_sha256"] = "0" * 64
            self.assertIsNotNone(defect())
            login.assert_called_once()

    def test_catalog_refresh_preserves_claude_denial_and_active_sessions(self):
        for status in ("exhausted", "blocked", "cooldown"):
            pool = {"status": status, "active_sessions": 1, "blocked_reason": "limit",
                    "cooldown_until": "2027-01-01T00:00:00Z"}
            old = {"schema_version": 2, "pools": {"claude-pro": pool},
                   "provider_paid_overage": {"claude-pro": {"status": "blocked"}}}
            state = cli._load_mutable_state("a" * 64, value=old)
            self.assertEqual(state["pools"]["claude-pro"], pool)
            self.assertEqual(state["provider_paid_overage"], old["provider_paid_overage"])

    def test_routine_claude_inventory_reuses_only_current_bound_auth_profile(self) -> None:
        from datetime import datetime, timedelta, timezone

        catalog, _ = router._load_catalog()
        binary = "/opt/tools/claude-pinned"
        auth = {"logged_in": True, "auth_method": "oauth_token", "subscription_type": "pro"}
        binding = "a" * 64
        cache = cli._claude_picker_projection(json.dumps(self._claude_picker_fixture()), catalog)
        cache.update(
            account_binding_sha256=binding,
            inventory_observed_at=datetime.now(timezone.utc).isoformat(),
            inventory_reused=False,
        )
        with mock.patch.object(cli, "_run_metadata") as run:
            observed = cli._claude_review_inventory(
                catalog, available=True, auth=auth, executable=binary,
                routine=True, account_binding=binding, cached_inventory=cache,
            )
            unavailable = cli._claude_review_inventory(
                catalog, available=True, auth={}, executable=binary,
                routine=True, account_binding=binding, cached_inventory=cache,
            )
        run.assert_not_called()
        self.assertTrue(observed["inventory_reused"])
        self.assertEqual(cache["inventory_observed_at"], observed["inventory_observed_at"])
        self.assertEqual(cache["models"], observed["models"])
        self.assertFalse(observed["subscription_entitlement_verified"])
        self.assertFalse(observed["model_execution_verified"])
        self.assertEqual("subscription_auth_unavailable", unavailable["reason"])
        self.assertEqual({}, unavailable["models"])
        self.assertFalse(cli._claude_reusable_inventory(cache, "b" * 64))
        self.assertFalse(cli._claude_reusable_inventory(
            dict(cache, inventory_observed_at=(
                datetime.now(timezone.utc) - timedelta(hours=12)
            ).isoformat()), binding,
        ))
        self.assertFalse(cli._claude_reusable_inventory(
            dict(cache, model_execution_verified=True), binding,
        ))

    def test_unbound_claude_inventory_observes_fresh_but_never_reuses(self) -> None:
        import grabowski_agent_sandbox as sandbox

        catalog, _ = router._load_catalog()
        binary = "/opt/tools/claude-pinned"
        auth = {"logged_in": True, "auth_method": "oauth_token", "subscription_type": "pro"}
        prepared = mock.Mock(command=("claude",), extra_read_only=(), extra_read_write=(),
                             extra_directories=())
        with (
            mock.patch.object(sandbox, "prepare_external_agent_command", return_value=prepared),
            mock.patch.object(sandbox, "minimal_sandbox_argv", return_value=["sandbox"]),
            mock.patch.object(sandbox, "runtime_sandbox_argv", return_value=["runtime"]),
            mock.patch.object(cli, "_run_metadata", return_value={
                "ok": True, "stdout": json.dumps(self._claude_picker_fixture())
            }) as run,
        ):
            result = cli._claude_review_inventory(
                catalog, available=True, auth=auth, executable=binary,
                routine=True, account_binding=None,
            )
        run.assert_called_once()
        self.assertEqual("observed", result["status"])
        self.assertEqual("fresh_unbound_not_reusable", result["inventory_reuse_status"])
        self.assertNotIn("account_binding_sha256", result)
        self.assertFalse(result["subscription_entitlement_verified"])

    def test_claude_profile_binding_ignores_mutable_project_state(self) -> None:
        import grabowski_agent_sandbox as sandbox

        credential = self.root / ".credentials.json"
        project = self.root / ".claude.json"
        for path in (credential, project):
            path.write_text("fixture")
            path.chmod(0o600)
        prepared = mock.Mock(profile="standard", extra_read_only=(
            (credential, Path("/tmp/.claude/.credentials.json")),
            (project, Path("/tmp/.claude.json")),
        ))
        with (
            mock.patch.object(sandbox, "claude_headless_settings_path", return_value=None),
            mock.patch.object(sandbox, "prepare_external_agent_command", return_value=prepared),
        ):
            first = cli._claude_review_binding("/opt/claude")
            self.assertIsNotNone(first)
            project.write_text("changed project state")
            self.assertEqual(first, cli._claude_review_binding("/opt/claude"))
            credential.write_text("rotated credential")
            self.assertNotEqual(first, cli._claude_review_binding("/opt/claude"))

    def test_claude_inventory_recomputes_catalog_qualification_without_renewing_time(self) -> None:
        from datetime import datetime, timezone

        catalog, _ = router._load_catalog()
        cache = cli._claude_picker_projection(
            json.dumps(self._claude_picker_fixture(opus="claude-opus-6")), catalog
        )
        binding = "a" * 64
        cache.update(account_binding_sha256=binding,
                     inventory_observed_at=datetime.now(timezone.utc).isoformat())
        cache["qualification_required"] = []  # never trust a persisted policy projection
        cache["unconfigured_models"] = []
        result = cli._claude_review_inventory(
            catalog, available=True,
            auth={"logged_in": True, "auth_method": "claude.ai", "subscription_type": "pro"},
            executable="/opt/claude", routine=True, account_binding=binding,
            cached_inventory=cache,
        )
        self.assertEqual(["claude-opus-6"], result["qualification_required"])
        self.assertEqual(["claude-opus-6"], result["unconfigured_models"])
        self.assertEqual(cache["inventory_observed_at"], result["inventory_observed_at"])

    def test_claude_picker_auth_unavailable_does_not_spawn(self) -> None:
        catalog, _ = router._load_catalog()
        with mock.patch.object(cli, "_run_metadata") as run:
            result = cli._claude_review_inventory(catalog, available=True, auth={})
        run.assert_not_called()
        self.assertEqual("subscription_auth_unavailable", result["reason"])
        self.assertFalse(result["model_execution_verified"])

    def test_claude_probe_pins_same_override_for_version_auth_and_picker(self) -> None:
        catalog, _ = router._load_catalog()
        binary = "/opt/tools/claude-pinned"
        auth = {"logged_in": True, "auth_method": "claude.ai", "subscription_type": "pro"}
        with (
            mock.patch.dict(os.environ, {"GRABOWSKI_CLAUDE_BIN": binary}),
            mock.patch.object(cli.sandbox, "resolve_antigravity_executable", side_effect=RuntimeError("other harness not under test")),
            mock.patch.object(cli, "_resolve_executable", side_effect=lambda value: value if value == binary else None),
            mock.patch.object(cli, "_run_metadata", return_value={"ok": True, "stdout": "2.1.318"}) as run,
        ):
            harnesses = cli._binary_versions(catalog)
        self.assertEqual(binary, harnesses["claude"]["binary"])
        run.assert_called_once_with([binary, "--version"], catalog)
        import grabowski_agent_sandbox as sandbox
        with (
            mock.patch.object(sandbox, "claude_headless_settings_path", return_value=Path("/fixture/settings.json")),
            mock.patch.object(sandbox, "prepare_external_agent_command", side_effect=RuntimeError("stop after pin")) as prepare,
        ):
            cli._claude_auth_metadata(harnesses, catalog, ["auth", "status"])
            self.assertEqual(binary, prepare.call_args.kwargs["claude_executable"])
            cli._claude_review_inventory(catalog, available=True, auth=auth, executable=binary)
            self.assertEqual(binary, prepare.call_args.kwargs["claude_executable"])
        with (
            mock.patch.object(sandbox, "claude_headless_settings_path", return_value=None),
            mock.patch.object(cli, "_run_metadata", return_value={"ok": True}) as run,
        ):
            cli._claude_auth_metadata(harnesses, catalog, ["auth", "status"])
            run.assert_called_once_with([binary, "auth", "status"], catalog)

    def test_metadata_bounded_stdin_delivers_exact_bytes_and_eof(self) -> None:
        catalog, _ = router._load_catalog()
        argv = [sys.executable, "-c", "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"]
        result = cli._run_metadata(argv, catalog, stdin_data=b"initialize only", timeout=5)
        self.assertTrue(result["ok"])
        self.assertEqual("initialize only", result["stdout"])
        self.assertEqual("input_limit", cli._run_metadata(argv, catalog, stdin_data=b"x" * 1025)["error_type"])

    def test_codex_review_inventory_preserves_new_model_and_exact_efforts(self) -> None:
        catalog, _ = router._load_catalog()
        observation = {
            "models": {"gpt-6-astra": ["high"], "gpt-new-test": ["high", "xhigh"]},
        }
        with mock.patch.object(cli, "observe_codex_model_inventory", return_value=observation):
            result = cli._codex_review_inventory(catalog, available=True)
        self.assertEqual("observed", result["status"])
        self.assertEqual(["gpt-new-test"], result["unconfigured_models"])
        self.assertEqual(observation["models"], result["models"])
        self.assertTrue(result["no_thread_request_sent"])
        route = next(r for r in catalog["routes"] if r["id"] == "codex-astra-review-high")
        state = {"catalog": {"harnesses": {"codex": {"available": True}},
                             "providers": {"codex": {"models": ["gpt-6-astra"],
                                                     "review_model_inventory": result}}}}
        self.assertTrue(router._route_available(route, catalog, state)[0])
        result["models"]["gpt-6-astra"] = ["low"]
        self.assertFalse(router._route_available(route, catalog, state)[0])
        del result["models"]["gpt-6-astra"]
        self.assertFalse(router._route_available(route, catalog, state)[0])

    def test_exhausted_codex_quota_preserves_separate_metadata_not_reviewer_admission(self) -> None:
        catalog, _ = router._load_catalog()
        denial = cli.CodexPreflightDenied("remote_quota_exhausted")
        denial.phase = "usage"
        denial.inventory_observation = {
            "models": {"gpt-6-astra": ["high"], "gpt-5.3-codex-spark": ["low"]},
            "account_binding_sha256": "a" * 64,
            "inventory_observed_at": "2026-12-14T05:00:00+00:00",
            "inventory_reused": True, "spark_model_verified": True,
        }
        with mock.patch.object(cli, "observe_codex_model_inventory", side_effect=denial):
            result = cli._codex_review_inventory(catalog, available=True)
        self.assertEqual("unavailable", result["status"])
        self.assertEqual({}, result["models"])
        self.assertEqual("remote_quota_exhausted", result["reason"])
        observed = result["authenticated_model_inventory"]
        self.assertEqual("observed", observed["status"])
        self.assertEqual(denial.inventory_observation["models"], observed["models"])
        provider = {"models": ["gpt-6-astra"], "review_model_inventory": result}
        probe = {"providers": {"codex": provider}}
        self.assertEqual(observed, cli._previous_review_inventory(probe, "codex"))
        state = {"catalog": {**probe, "harnesses": {"codex": {"available": True}}}}
        review = next(r for r in catalog["routes"] if r["id"] == "codex-astra-review-high")
        self.assertFalse(router._route_available(review, catalog, state)[0])

    def test_codex_review_inventory_failure_never_claims_configured_models_observed(self) -> None:
        catalog, _ = router._load_catalog()
        denial = cli.CodexPreflightDenied("invalid_rpc_reply")
        denial.phase = "account"
        with mock.patch.object(cli, "observe_codex_model_inventory", side_effect=denial):
            result = cli._codex_review_inventory(catalog, available=True)
        self.assertEqual("unavailable", result["status"])
        self.assertEqual("account", result["phase"])
        self.assertEqual({}, result["models"])
        self.assertEqual([], result["unconfigured_models"])
        with mock.patch.object(cli, "observe_codex_model_inventory") as call:
            absent = cli._codex_review_inventory(catalog, available=False)
        call.assert_not_called()
        self.assertEqual("binary_unavailable", absent["reason"])

    def test_explicit_codex_review_auth_denial_excludes_reviewer_not_writer(self) -> None:
        catalog, _ = router._load_catalog()
        review = next(r for r in catalog["routes"] if r["id"] == "codex-astra-review-high")
        writer = next(r for r in catalog["routes"]
                      if r["harness"] == "codex" and r["model"] == review["model"]
                      and not r.get("review_only"))
        provider = {"models": [review["model"]], "review_model_inventory": {
            "status": "unavailable", "reason": "chatgpt_auth_unavailable",
        }}
        state = {"catalog": {"harnesses": {"codex": {"available": True}},
                             "providers": {"codex": provider}}}
        self.assertFalse(router._route_available(review, catalog, state)[0])
        self.assertTrue(router._route_available(writer, catalog, state)[0])
        for code in ("remote_usage_unavailable", "remote_usage_denied", "remote_quota_exhausted"):
            with self.subTest(code=code):
                denial = cli.CodexPreflightDenied(code)
                denial.phase = "usage"
                if code == "remote_quota_exhausted":
                    denial.quota_diagnostic = {"used_percent": 100, "window_minutes": 10080,
                                               "reset_at_unix": 1796888950}
                with mock.patch.object(cli, "observe_codex_model_inventory", side_effect=denial):
                    inventory = cli._codex_review_inventory(catalog, available=True)
                provider["review_model_inventory"] = inventory
                self.assertEqual(code, inventory["reason"])
                self.assertEqual(denial.quota_diagnostic, inventory.get("quota_diagnostic"))
                self.assertFalse(router._route_available(review, catalog, state)[0])
                self.assertTrue(router._route_available(writer, catalog, state)[0])
                self.assertNotIn("codex", cli._provider_auth_attention({"providers": {"codex": provider}}))
        provider["review_model_inventory"] = {
            "status": "unavailable", "reason": "invalid_rpc_reply",
            "rpc_error_kind": "credential_rejected",
        }
        self.assertEqual("sign_in_required", cli._provider_auth_attention({"providers": {"codex": provider}})["codex"])
        self.assertFalse(router._route_available(review, catalog, state)[0])
        provider["review_model_inventory"]["rpc_error_kind"] = "workspace_routing_timeout"
        available, reason = router._route_available(review, catalog, state)
        self.assertTrue(available)
        self.assertIn("exact pre-inference preflight required", reason)

    def test_configured_models_fail_closed_without_routes(self) -> None:
        with self.assertRaisesRegex(
            ValueError, "catalog routes are missing or invalid"
        ):
            cli._configured_models({}, "grok")

    def test_antigravity_model_discovery_preserves_canonical_and_cli_ids(self) -> None:
        catalog, _ = router._load_catalog()
        output = (
            "gemini-3.1-pro-high\tGemini 3.1 Pro (High)\n"
            "gemini-3.6-flash\tGemini 3.6 Flash\n"
            "invented-model\tGemini 3.1 Pro (High)\n"
            "Gemini 3.1 Pro (High)\n"
        )
        inventory = cli._antigravity_model_inventory_from_output(catalog, output)
        self.assertEqual(
            inventory,
            {
                "models": ["gemini-3.1-pro", "gemini-3.6-flash"],
                "model_args": ["gemini-3.1-pro-high", "gemini-3.6-flash"],
            },
        )
        self.assertEqual(
            cli._antigravity_models_from_output(catalog, output),
            inventory["models"],
        )

    def _agy_usage(self) -> dict:
        return {
            "status": "SUCCESS", "num_turns": 0,
            "usage": {
                "input_tokens": 0, "output_tokens": 0, "thinking_tokens": 0,
                "cache_read_tokens": 0, "total_tokens": 0,
            },
            "command": {"data": {"groups": [
                {"name": "Gemini Models", "buckets": [
                    {"id": "gemini-weekly", "window": "weekly", "remaining_fraction": 1,
                     "reset_time": "2027-01-06T16:05:17Z"},
                    {"id": "gemini-5h", "window": "5h", "remaining_fraction": 1,
                     "reset_time": "2026-12-30T21:05:17Z"},
                ]},
                {"name": "Claude and GPT models", "buckets": [
                    {"id": "3p-weekly", "window": "weekly", "remaining_fraction": 1},
                    {"id": "3p-5h", "window": "5h", "remaining_fraction": 1},
                ]},
            ]}},
        }

    def test_antigravity_usage_preserves_both_resets_and_uses_the_tighter_window(self) -> None:
        now = datetime(2026, 12, 30, 16, 5, 17, tzinfo=timezone.utc)
        envelope = self._agy_usage()
        quota = cli._antigravity_usage_from_output(json.dumps(envelope), now=now)
        self.assertEqual(quota["remaining_ratio"], 1)
        self.assertEqual(quota["limiting_window"], "gemini-weekly")
        self.assertEqual(quota["reset_at"], "2027-01-06T16:05:17+00:00")
        self.assertEqual({bucket["id"]: bucket["reset_time"] for bucket in quota["buckets"]}, {
            "gemini-weekly": "2027-01-06T16:05:17+00:00",
            "gemini-5h": "2026-12-30T21:05:17+00:00",
        })
        buckets = envelope["command"]["data"]["groups"][0]["buckets"]
        buckets[1]["remaining_fraction"] = 0
        quota = cli._antigravity_usage_from_output(json.dumps(envelope), now=now)
        self.assertEqual(quota["status"], "exhausted")
        self.assertEqual(quota["limiting_window"], "gemini-5h")
        self.assertEqual(quota["reset_at"], "2026-12-30T21:05:17+00:00")

    def test_antigravity_usage_requires_exact_complete_gemini_windows_and_zero_turns(self) -> None:
        now = datetime(2026, 12, 30, 16, 5, 17, tzinfo=timezone.utc)
        for field, invalid_values in (
            ("id", ("other", "gemini-weekly", None)),
            ("window", ("weekly", None)),
            ("remaining_fraction", (True, "1", None, -0.01, 1.01, float("nan"), float("inf"))),
            ("reset_time", (None, "2026-12-30T21:05:17", "2026-12-30T16:05:17Z", "invalid")),
        ):
            for value in invalid_values:
                with self.subTest(field=field, value=value):
                    usage = self._agy_usage()
                    usage["command"]["data"]["groups"][0]["buckets"][1][field] = value
                    self.assertIsNone(cli._antigravity_usage_from_output(json.dumps(usage), now=now))
        for invalid_turns in (False, None, 1, "0"):
            usage = self._agy_usage()
            usage["num_turns"] = invalid_turns
            self.assertIsNone(cli._antigravity_usage_from_output(json.dumps(usage), now=now))
        for counter in self._agy_usage()["usage"]:
            usage = self._agy_usage()
            usage["usage"][counter] = 1
            self.assertIsNone(cli._antigravity_usage_from_output(json.dumps(usage), now=now))
        usage = self._agy_usage()
        usage["command"]["data"]["groups"].pop(0)
        self.assertIsNone(cli._antigravity_usage_from_output(json.dumps(usage), now=now))
        self.assertIsNone(cli._antigravity_usage_from_output('{"num_turns":1,' + json.dumps(self._agy_usage())[1:], now=now))

    def test_antigravity_probe_uses_override_and_binds_exact_authenticated_model_args(self) -> None:
        catalog, _ = router._load_catalog()
        executable = self.root / "named-override"
        executable.write_text("fixture only\n", encoding="utf-8")
        executable.chmod(0o700)
        auth_root = self.root / "antigravity-cli"
        auth_root.mkdir(mode=0o700)
        token = auth_root / "antigravity-oauth-token"
        settings = auth_root / "settings.json"
        for path, content in ((token, "opaque fixture"), (settings, '{"useG1Credits":false}')):
            path.write_text(content, encoding="utf-8")
            path.chmod(0o600)

        args = [f"gemini-4-neon-{effort}" for effort in ("high", "low", "medium", "xhigh")]
        output = {
            ("--version",): "agy 1.5.29\n",
            ("models",): "\n".join([*(f"{model}\tGemini 4 Neon" for model in args),
                                  "gemini-4-neon-high-extra\tGemini 4 Neon", "gemini-4-neon"]),
            ("usage", "--json"): json.dumps(self._agy_usage()),
        }
        now = datetime(2026, 12, 30, 16, 5, 17, tzinfo=timezone.utc)
        calls = []

        def metadata(argv, _catalog):
            command = tuple(argv[argv.index("--") + 1:])
            self.assertEqual(command[0], str(cli.sandbox.ANTIGRAVITY_SANDBOX_EXECUTABLE))
            self.assertIn(str(executable), argv)
            self.assertIn("--clearenv", argv)
            calls.append(command[1:])
            return {"ok": True, "stdout": output[command[1:]]}

        with (
            mock.patch.dict(os.environ, {
                "GRABOWSKI_ANTIGRAVITY_BIN": str(executable),
                "GRABOWSKI_ANTIGRAVITY_AUTH_ROOT": str(auth_root),
            }),
            mock.patch.object(cli, "_resolve_executable", return_value=None),
            mock.patch.object(cli.sandbox, "_NIX_STORE", self.root / "absent-nix-store"),
            mock.patch.object(cli.sandbox, "runtime_sandbox_argv", side_effect=lambda argv: argv),
            mock.patch.object(cli, "_run_metadata", side_effect=metadata),
            mock.patch.object(router, "_utc_now", return_value=now),
        ):
            harness = cli._binary_versions(catalog)["antigravity"]
            provider = cli._antigravity_probe(harness, catalog)
            self.assertEqual(calls, [("--version",), ("models",), ("usage", "--json")])
            self.assertEqual(harness["version"], ["1.5.29"])
            self.assertTrue(provider["authenticated"])
            self.assertEqual(provider["model_args"], args)
            self.assertEqual(provider["models"], args)
            self.assertEqual(provider["gemini_quota"]["source"], "agy-usage-json")
            self.assertNotIn("antigravity-account", provider)

            output[("usage", "--json")] = '{"status":"ERROR"}'
            denied = cli._antigravity_probe(harness, catalog)
            self.assertEqual(denied["model_args"], args)
            self.assertFalse(denied["authenticated"])
            self.assertIsNone(denied["gemini_quota"])

            def rotate_login(argv, active_catalog):
                result = metadata(argv, active_catalog)
                if calls[-1] == ("models",):
                    token.write_text("replacement fixture", encoding="utf-8")
                return result

            output[("usage", "--json")] = json.dumps(self._agy_usage())
            with mock.patch.object(cli, "_run_metadata", side_effect=rotate_login):
                rotated = cli._antigravity_probe(harness, catalog)
            self.assertFalse(rotated["authenticated"])
            self.assertEqual(rotated["model_args"], [])
            self.assertIsNone(rotated["gemini_quota"])

            executable.chmod(0o720)
            unavailable = cli._binary_versions(catalog)["antigravity"]
            self.assertFalse(unavailable["available"])
            self.assertIsNone(unavailable["binary"])
            self.assertEqual(calls, [("--version",)] + [("models",), ("usage", "--json")] * 3)

    def test_grok_model_discovery_accepts_legacy_and_inline_sections_only(self) -> None:
        catalog, _ = router._load_catalog()
        legacy = (
            "Default model: grok-4.6\n"
            "Available models:\n"
            "* grok-4.6 default\n"
            "- arbitrary-label\n"
        )
        current = (
            "Default model: grok-4.6\n"
            "Available models: grok-4.6, arbitrary-label\n"
        )
        self.assertEqual(
            cli._grok_models_from_output(catalog, legacy), ["grok-4.6"]
        )
        self.assertEqual(
            cli._grok_models_from_output(catalog, current), ["grok-4.6"]
        )
        self.assertEqual(
            cli._grok_models_from_output(
                catalog,
                "Default model: grok-4.6\nAvailable models: arbitrary-label\n",
            ),
            [],
        )
        self.assertEqual(
            cli._grok_models_from_output(
                catalog,
                "Available models:\n"
                "- arbitrary-label\n"
                "\n"
                "Troubleshooting: try grok-4.6 if enabled later.\n",
            ),
            [],
        )

    def test_fresh_metadata_readmits_grok_with_unknown_quota(self) -> None:
        catalog, _ = router._load_catalog()
        now = datetime.now(timezone.utc)
        expires_at = int(now.timestamp()) + 600
        home = self._grok_auth_home(
            issued_at=int(now.timestamp()) - 60, expires_at=expires_at,
        )
        stale = cli._default_state("0" * 64)
        stale["catalog"] = {
            "observed_at": (now - timedelta(days=1)).isoformat(),
            "providers": {"grok": {"logged_in": False, "entitlement_verified": False}},
        }
        cli._atomic_write_private_json(self.state, stale)
        command = ["grok", "--model", "grok-4.7", "-p", "Fixture review"]
        self.assertFalse(router.coding_agent_pre_dispatch_admission(command)["admitted"])

        with (
            mock.patch.object(Path, "home", return_value=home),
            mock.patch.object(cli, "_binary_versions", return_value={
                "grok": {"available": True, "binary": "/fixture/grok"},
            }),
            mock.patch.object(cli, "_resolve_executable", return_value=None),
            mock.patch.object(cli, "_enqueue_provider_auth_attention", return_value=False),
            mock.patch.object(cli, "_run_metadata", return_value={
                "ok": True,
                "stdout": "You are logged in with grok.com.\n"
                "Available models: grok-4.7, grok-4.7-build-fast, grok-4.6, grok-4.5\n",
            }) as metadata,
        ):
            status, probe = self._main(["probe"])
            self.assertEqual(status, 0, probe)
            metadata.assert_called_once_with(["/fixture/grok", "models"], catalog)
            self.assertEqual(probe["model_invocations"], 0)
            self.assertEqual(probe["paid_api_requests_authorized"], 0)
            self.assertIn("grok-com", probe["verified_quota_pools"])
            self.assertEqual(probe["providers"]["grok"]["entitlement_expires_at_unix"], expires_at)
            self.assertIsNone(router._load_state()["pools"]["grok-com"].get("remaining_ratio"))
            self.assertFalse(router.coding_agent_pre_dispatch_admission(command)["admitted"])
            state = router._load_state()
            state.setdefault("provider_paid_overage", {})["grok-com"] = {
                "status": "excluded", "source": "owner-decision",
                "observed_at": probe["observed_at"],
                "account_binding_sha256": probe["providers"]["grok"]["account_binding_sha256"],
            }
            cli._atomic_write_private_json(self.state, state)
            admission = router.coding_agent_pre_dispatch_admission(command)
            self.assertTrue(admission["admitted"], admission["quota_pools"])
            contract = router.review_route_execution_contract("grok-4.7-review-high")
            self.assertFalse(contract["paid_only"])
            status, plan = self._main(["recommend", "--task-class", "independent-review"])
            self.assertEqual(status, 0, plan)
            self.assertEqual(plan["review_capacity"]["selected_pools"], ["grok-com"])
            self.assertEqual(plan["reviewers"][0]["route"], "grok-4.7-review-high")
            self.assertTrue(plan["reviewers"][0]["execution_eligible_if_separately_authorized"])

            with mock.patch.object(router, "_utc_now", return_value=now + timedelta(minutes=10)):
                expired = router.coding_agent_pre_dispatch_admission(command)
            self.assertEqual(expired["reason_code"], "route_unavailable")
            self.assertIn("expiry", expired["route_unavailability"][0]["reason"])

            rotated = self._grok_auth_home(
                issued_at=int(now.timestamp()) - 60, expires_at=expires_at, principal_id="user-456",
            )
            (rotated / ".grok/auth.json").replace(home / ".grok/auth.json")
            stale_account = router.coding_agent_pre_dispatch_admission(command)
            self.assertEqual(stale_account["reason_code"], "router_state_not_current")

            metadata.return_value = {"ok": False, "returncode": 1}
            status, denied = self._main(["probe"])
            self.assertEqual(status, 0, denied)
            self.assertNotIn("grok-com", denied["verified_quota_pools"])
            self.assertEqual(router.coding_agent_pre_dispatch_admission(command)["reason_code"], "route_unavailable")

    def test_grok_cost_environment_excludes_all_paid_credentials(self) -> None:
        catalog, _ = router._load_catalog()
        variables = {"XAI_API_KEY", "GROK_API_KEY", "XAI_API_TOKEN"}
        with mock.patch.dict(os.environ, dict.fromkeys(variables, "fixture")):
            self.assertTrue(variables.isdisjoint(cli._clean_environment(catalog)))

    def test_catalog_rebind_retains_grok_provider_denial(self) -> None:
        _, validation = router._load_catalog()
        old = cli._default_state("0" * 64)
        reset_at = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
        old["pools"]["grok-com"] = {
            "status": "exhausted", "reset_at": reset_at, "active_sessions": 1,
            "remaining_ratio": 0.0, "blocked_reason": "Recorded provider refusal",
        }
        cli._atomic_write_private_json(self.state, old)
        observed_at = cli._iso_now()
        cli._write_probe({"observed_at": observed_at, "verified_quota_pools": ["grok-com"]}, validation)
        state = router._load_state()
        self.assertEqual(state["pools"]["grok-com"], {
            "status": "exhausted", "reset_at": reset_at, "active_sessions": 1,
            "blocked_reason": "Recorded provider refusal", "verified_at": observed_at,
        })

    def test_probe_verifies_grok_pool_only_with_stable_supergrok_binding(self) -> None:
        catalog, _ = router._load_catalog()
        auth = {
            "authenticated": True,
            "entitlement_verified": True,
            "status": "valid",
            "subscription_tier": "SuperGrok",
            "account_binding_sha256": "a" * 64,
            "auth_file_identity_sha256": "c" * 64,
        }

        def metadata(_harnesses, harness, arguments, _catalog):
            if harness == "grok" and arguments == ["models"]:
                return {
                    "ok": True,
                    "stdout": "Default model: grok-4.6\nAvailable models:\n* grok-4.6 default\n",
                    "stderr": "",
                }
            return {"ok": False, "stdout": "", "stderr": ""}

        with (
            mock.patch.object(
                cli,
                "_binary_versions",
                return_value={"grok": {"available": True, "binary": "/grok"}},
            ),
            mock.patch.object(cli, "_run_harness_metadata", side_effect=metadata),
            mock.patch.object(
                cli,
                "_grok_subscription_auth_status",
                side_effect=[dict(auth), dict(auth)],
            ),
            mock.patch.object(
                cli,
                "_openhands_subscription_auth_status",
                return_value={"authenticated": False},
            ),
            mock.patch.object(cli, "_resolve_executable", return_value=None),
            mock.patch.object(
                router, "_grok_auth_file_identity", return_value="d" * 64
            ) as live_auth_identity,
        ):
            verified = cli._probe(catalog)
        live_auth_identity.assert_not_called()
        self.assertIn("grok-com", verified["verified_quota_pools"])
        self.assertTrue(verified["providers"]["grok"]["logged_in"])
        self.assertTrue(verified["providers"]["grok"]["entitlement_verified"])
        self.assertEqual(
            verified["providers"]["grok"]["subscription_tier"], "SuperGrok"
        )
        self.assertEqual(
            verified["providers"]["grok"]["auth_file_identity_sha256"],
            "c" * 64,
        )

        changed = dict(auth)
        changed["account_binding_sha256"] = "b" * 64
        with (
            mock.patch.object(
                cli,
                "_binary_versions",
                return_value={"grok": {"available": True, "binary": "/grok"}},
            ),
            mock.patch.object(cli, "_run_harness_metadata", side_effect=metadata),
            mock.patch.object(
                cli,
                "_grok_subscription_auth_status",
                side_effect=[dict(auth), changed],
            ),
            mock.patch.object(
                cli,
                "_openhands_subscription_auth_status",
                return_value={"authenticated": False},
            ),
            mock.patch.object(cli, "_resolve_executable", return_value=None),
        ):
            rejected = cli._probe(catalog)
        self.assertNotIn("grok-com", rejected["verified_quota_pools"])
        self.assertFalse(rejected["providers"]["grok"]["entitlement_verified"])

        rotated = dict(auth)
        rotated["auth_file_identity_sha256"] = "d" * 64
        with (
            mock.patch.object(
                cli,
                "_binary_versions",
                return_value={"grok": {"available": True, "binary": "/grok"}},
            ),
            mock.patch.object(cli, "_run_harness_metadata", side_effect=metadata),
            mock.patch.object(
                cli,
                "_grok_subscription_auth_status",
                side_effect=[dict(auth), rotated],
            ),
            mock.patch.object(
                cli,
                "_openhands_subscription_auth_status",
                return_value={"authenticated": False},
            ),
            mock.patch.object(cli, "_resolve_executable", return_value=None),
        ):
            rejected_rotation = cli._probe(catalog)
        self.assertNotIn("grok-com", rejected_rotation["verified_quota_pools"])
        self.assertFalse(
            rejected_rotation["providers"]["grok"]["entitlement_verified"]
        )

    def test_probe_verifies_entitlement_with_only_grok_47_available(self) -> None:
        # Regression: a valid SuperGrok account with only the current model
        # must not lose its quota pool/account binding during a fresh probe.
        catalog, _ = router._load_catalog()
        auth = {
            "authenticated": True,
            "entitlement_verified": True,
            "status": "valid",
            "subscription_tier": "SuperGrok",
            "account_binding_sha256": "a" * 64,
            "auth_file_identity_sha256": "c" * 64,
        }

        def metadata(_harnesses, harness, arguments, _catalog):
            if harness == "grok" and arguments == ["models"]:
                return {
                    "ok": True,
                    "stdout": "You are logged in with grok.com.\nDefault model: grok-4.7\n\nAvailable models:\n  * grok-4.7 (default)\n",
                    "stderr": "",
                }
            return {"ok": False, "stdout": "", "stderr": ""}

        with (
            mock.patch.object(
                cli, "_binary_versions",
                return_value={"grok": {"available": True, "binary": "/grok"}},
            ),
            mock.patch.object(cli, "_run_harness_metadata", side_effect=metadata),
            mock.patch.object(
                cli, "_grok_subscription_auth_status",
                side_effect=[dict(auth), dict(auth)],
            ),
            mock.patch.object(
                cli, "_openhands_subscription_auth_status",
                return_value={"authenticated": False},
            ),
            mock.patch.object(cli, "_resolve_executable", return_value=None),
        ):
            verified = cli._probe(catalog)
        self.assertEqual(verified["providers"]["grok"]["models"], ["grok-4.7"])
        self.assertTrue(verified["providers"]["grok"]["entitlement_verified"])
        self.assertEqual(verified["providers"]["grok"]["subscription_tier"], "SuperGrok")
        self.assertEqual(verified["providers"]["grok"]["account_binding_sha256"], "a" * 64)
        self.assertIn("grok-com", verified["verified_quota_pools"])

    def test_probe_digest_safety_guard_rejects_sensitive_fields(self) -> None:
        with self.assertRaisesRegex(
            cli.CodingAgentRouterCliError,
            r"sensitive field: providers\.claude\.auth\.password",
        ):
            cli._assert_probe_digest_safe(
                {"providers": {"claude": {"auth": {"password": "redacted"}}}}
            )
        for sensitive_field in ("token_hint", "auth_secret", "credential_value"):
            with self.subTest(sensitive_field=sensitive_field):
                with self.assertRaisesRegex(
                    cli.CodingAgentRouterCliError, "sensitive field"
                ):
                    cli._assert_probe_digest_safe({sensitive_field: "redacted"})
        cli._assert_probe_digest_safe(
            {
                "api_key_environment_scrubbed": ["OPENAI_API_KEY"],
                "context_token_count": 4096,
            }
        )

    def test_probe_output_declares_no_model_or_paid_invocation(self) -> None:
        catalog, _ = router._load_catalog()
        completed_at = "2026-12-10T03:05:00.123456Z"
        now = "2026-12-10T03:00:00.000000Z"
        def collect_versions(_catalog):
            nonlocal now
            now = completed_at
            return {}
        with (
            mock.patch.object(cli, "_iso_now", side_effect=lambda *, timespec="seconds": now),
            mock.patch.object(cli, "_binary_versions", side_effect=collect_versions),
            mock.patch.object(
                cli,
                "_run_metadata",
                return_value={"ok": False, "stdout": "", "stderr": ""},
            ),
            mock.patch.object(cli.shutil, "which", return_value=None),
            mock.patch.object(
                cli,
                "_openhands_subscription_auth_status",
                return_value={"authenticated": False},
            ),
            mock.patch.object(
                cli,
                "_grok_subscription_auth_status",
                return_value={
                    "authenticated": False,
                    "entitlement_verified": False,
                    "status": "missing",
                    "subscription_tier": None,
                    "account_binding_sha256": None,
                },
            ),
        ):
            probe = cli._probe(catalog)
        self.assertEqual(probe["observed_at"], completed_at)
        self.assertEqual(probe["model_invocations"], 0)
        self.assertEqual(probe["paid_api_requests_authorized"], 0)
        self.assertEqual(probe["verified_quota_pools"], [])
        self.assertEqual(probe["providers"]["antigravity"]["models"], [])
        self.assertEqual(probe["providers"]["antigravity"]["model_args"], [])
        self.assertIn("OPENROUTER_API_KEY", probe["api_key_environment_scrubbed"])
        digest_input = dict(probe)
        digest = digest_input.pop("catalog_probe_sha256")
        self.assertEqual(digest, cli._probe_digest(digest_input))

    def test_probe_never_reverifies_retired_ox_preview(self) -> None:
        catalog, _ = router._load_catalog()

        def metadata(_harnesses, harness, arguments, _catalog):
            if harness == "opencode" and arguments == ["models"]:
                return {
                    "ok": True,
                    "stdout": "openrouter/stealth/ox-alpha\n",
                    "stderr": "",
                }
            return {"ok": False, "stdout": "", "stderr": ""}

        with contextlib.ExitStack() as stack:
            stack.enter_context(
                mock.patch.object(
                    cli,
                    "_binary_versions",
                    return_value={
                        "opencode": {"available": True, "binary": "/opencode"}
                    },
                )
            )
            stack.enter_context(
                mock.patch.object(
                    cli, "_run_harness_metadata", side_effect=metadata
                )
            )
            stack.enter_context(
                mock.patch.object(
                    cli,
                    "_openhands_subscription_auth_status",
                    return_value={"authenticated": False},
                )
            )
            stack.enter_context(
                mock.patch.object(
                    cli,
                    "_grok_subscription_auth_status",
                    return_value={
                        "authenticated": False,
                        "entitlement_verified": False,
                        "status": "missing",
                        "subscription_tier": None,
                        "account_binding_sha256": None,
                    },
                )
            )
            stack.enter_context(
                mock.patch.object(cli, "_resolve_executable", return_value=None)
            )
            probe = cli._probe(catalog)

        self.assertNotIn(
            "openrouter-ox-alpha-preview", probe["verified_quota_pools"]
        )
        self.assertEqual(
            probe["providers"]["openrouter"]["pricing_status"],
            "ox-alpha-preview-retired",
        )
        self.assertFalse(
            probe["providers"]["openrouter"]["zero_price_verified"]
        )

    def test_catalog_change_resets_historical_ox_pool_state(self) -> None:
        _, validation = router._load_catalog()
        historical = {
            "schema_version": 2,
            "updated_at": "2026-08-24T05:00:00Z",
            "catalog_sha256": "0" * 64,
            "catalog": {
                "verified_quota_pools": ["openrouter-ox-alpha-preview"]
            },
            "pools": {
                "openrouter-ox-alpha-preview": {
                    "status": "available",
                    "verified_at": "2026-08-24T05:00:00Z",
                }
            },
            "routes": {
                "opencode-openrouter-ox-alpha-free-preview": {
                    "status": "available"
                }
            },
            "history": {"kept": {"runs": 1}},
        }
        self.state.write_text(json.dumps(historical), encoding="utf-8")

        reset = cli._load_mutable_state(validation["catalog_sha256"])

        self.assertEqual(reset["catalog"], {})
        self.assertEqual(reset["pools"], {})
        self.assertEqual(reset["routes"], {})
        self.assertEqual(reset["history"], historical["history"])

    def test_opencode_free_entitlement_accepts_current_builtin_free_models_only(self) -> None:
        self.assertTrue(cli._opencode_free_model_verified(["opencode/hy3-free"]))
        self.assertTrue(cli._opencode_free_model_verified(["opencode/future:free"]))
        self.assertFalse(
            cli._opencode_free_model_verified(["openrouter/stealth/ox-alpha"])
        )
        self.assertFalse(
            cli._opencode_free_model_verified(["openrouter/example/model:free"])
        )
        self.assertFalse(cli._opencode_free_model_verified(["opencode/paid-model"]))

    def test_state_write_lock_is_private_and_wraps_mutation(self) -> None:
        lock = self.state.parent / ".coding-agent-router-state.lock"
        self.assertFalse(lock.exists())
        with cli._exclusive_state_write_lock(self.state):
            self.assertTrue(lock.is_file())
            self.assertEqual(lock.stat().st_mode & 0o777, 0o600)

        active = {"value": False}

        @contextlib.contextmanager
        def tracked_lock(_path: Path):
            active["value"] = True
            try:
                yield
            finally:
                active["value"] = False

        def observed(_arguments, _catalog, _validation):
            self.assertTrue(active["value"])
            return {"recorded": True}

        arguments = mock.Mock()
        with (
            mock.patch.object(cli, "_exclusive_state_write_lock", tracked_lock),
            mock.patch.object(cli, "_observe_locked", side_effect=observed),
        ):
            result = cli._observe(arguments, {}, {})
        self.assertEqual(result, {"recorded": True})
        self.assertFalse(active["value"])

    def test_atomic_write_keeps_private_mode_without_path_chmod(self) -> None:
        with mock.patch.object(cli.os, "chmod") as path_chmod:
            cli._atomic_write_private_json(self.state, {"schema_version": 2})
        path_chmod.assert_not_called()
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o600)

    def test_state_target_symlink_is_rejected(self) -> None:
        real = self.root / "real-state.json"
        real.write_text("{}\n", encoding="utf-8")
        self.state.symlink_to(real)
        with self.assertRaisesRegex(
            cli.CodingAgentRouterCliError, "owned single-link regular file"
        ):
            cli._atomic_write_private_json(self.state, {"schema_version": 2})
        self.assertEqual(real.read_text(encoding="utf-8"), "{}\n")

    def test_observe_rejects_unknown_route_and_invalid_measurements_without_state(self) -> None:
        cases = [
            ["observe", "--route", "unknown", "--outcome", "success"],
            [
                "observe",
                "--route",
                "claude-fable-5-review-high",
                "--outcome",
                "success",
                "--remaining-ratio",
                "1.1",
            ],
            [
                "observe",
                "--route",
                "claude-fable-5-review-high",
                "--outcome",
                "quota_exhausted",
                "--reset-at",
                "not-a-time",
            ],
            [
                "observe",
                "--route",
                "claude-fable-5-review-high",
                "--outcome",
                "success",
                "--duration-seconds",
                "-1",
            ],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                status, result = self._main(argv)
                self.assertEqual(status, 1)
                self.assertEqual(
                    result["error"], "coding_agent_router_cli_failed_closed"
                )
                self.assertFalse(result["automatic_execution_authorized"])
                self.assertFalse(self.state.exists())

    def test_set_quota_rejects_unknown_pool_and_invalid_values_without_state(self) -> None:
        cases = [
            ["set-quota", "--pool", "unknown", "--status", "available"],
            [
                "set-quota",
                "--pool",
                "claude-pro",
                "--status",
                "available",
                "--remaining-ratio",
                "1.1",
            ],
            [
                "set-quota",
                "--pool",
                "claude-pro",
                "--status",
                "available",
                "--active-sessions",
                "-1",
            ],
            [
                "set-quota",
                "--pool",
                "claude-pro",
                "--status",
                "cooldown",
                "--cooldown-until",
                "not-a-time",
            ],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                status, result = self._main(argv)
                self.assertEqual(status, 1)
                self.assertEqual(
                    result["error"], "coding_agent_router_cli_failed_closed"
                )
                self.assertFalse(self.state.exists())

    def test_rate_limit_observation_updates_bound_pool_and_preserves_history(self) -> None:
        catalog, validation = router._load_catalog()
        initial = {
            "schema_version": 2,
            "updated_at": cli._iso_now(),
            "catalog_sha256": validation["catalog_sha256"],
            "catalog": {},
            "pools": {},
            "routes": {},
            "history": {"marker": {"value": 1}},
        }
        self.state.write_text(json.dumps(initial), encoding="utf-8")
        os.chmod(self.state, 0o600)
        route_id = "claude-fable-5-review-high"
        status, result = self._main(
            [
                "observe",
                "--route",
                route_id,
                "--outcome",
                "rate_limit",
                "--remaining-ratio",
                "0.2",
                "--duration-seconds",
                "12.5",
            ]
        )
        self.assertEqual(status, 0)
        self.assertTrue(result["recorded"])
        stored = json.loads(self.state.read_text(encoding="utf-8"))
        self.assertEqual(stored["history"], initial["history"])
        self.assertNotIn("runs", stored["routes"][route_id])
        self.assertNotIn("failures", stored["routes"][route_id])
        self.assertNotIn("by_task_class", stored["routes"][route_id])
        self.assertEqual(stored["routes"][route_id]["last_outcome"], "rate_limit")
        self.assertEqual(
            stored["routes"][route_id]["last_duration_seconds"], 12.5
        )
        self.assertFalse(result["quality_recorded"])
        route = router._route_map(catalog)[route_id]
        for pool_id in route["quota_pools"]:
            pool = stored["pools"][pool_id]
            self.assertEqual(pool["status"], "cooldown")
            self.assertEqual(pool["remaining_ratio"], 0.2)
            self.assertIsNotNone(router._parse_time(pool["cooldown_until"]))

    def test_quality_observation_is_scoped_to_task_class(self) -> None:
        route_id = "claude-sonnet-5-high"
        status, result = self._main(
            [
                "observe",
                "--route",
                route_id,
                "--task-class",
                "long-agent",
                "--outcome",
                "success",
                "--duration-seconds",
                "42",
                "--rework-minutes",
                "3",
            ]
        )
        self.assertEqual(status, 0)
        self.assertTrue(result["quality_recorded"])
        self.assertEqual(result["task_class"], "long-agent")
        stored = json.loads(self.state.read_text(encoding="utf-8"))
        route_state = stored["routes"][route_id]
        self.assertNotIn("runs", route_state)
        scoped = route_state["by_task_class"]["long-agent"]
        self.assertEqual(scoped["runs"], 1)
        self.assertEqual(scoped["successes"], 1)
        self.assertEqual(scoped["failures"], 0)
        self.assertEqual(scoped["average_rework_minutes"], 3.0)
        self.assertEqual(scoped["last_duration_seconds"], 42.0)

    def test_quality_observation_requires_supported_task_class(self) -> None:
        cases = [
            [
                "observe",
                "--route",
                "claude-sonnet-5-high",
                "--outcome",
                "success",
            ],
            [
                "observe",
                "--route",
                "claude-sonnet-5-high",
                "--task-class",
                "triage",
                "--outcome",
                "quality_failure",
            ],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                status, result = self._main(argv)
                self.assertEqual(status, 1)
                self.assertEqual(result["error"], "coding_agent_router_cli_failed_closed")
                self.assertFalse(self.state.exists())

    def test_infrastructure_observation_rejects_rework_quality_metric(self) -> None:
        status, result = self._main(
            [
                "observe",
                "--route",
                "claude-sonnet-5-high",
                "--outcome",
                "transient",
                "--rework-minutes",
                "2",
            ]
        )
        self.assertEqual(status, 1)
        self.assertEqual(result["error"], "coding_agent_router_cli_failed_closed")
        self.assertFalse(self.state.exists())

    def test_probe_binds_only_explicitly_verified_pool_timestamps(self) -> None:
        _, validation = router._load_catalog()
        observed_at = cli._iso_now()
        initial = {
            "schema_version": 2,
            "updated_at": observed_at,
            "catalog_sha256": validation["catalog_sha256"],
            "catalog": {},
            "pools": {
                "grok-com": {
                    "status": "available",
                    "verified_at": "2026-07-19T00:00:00Z",
                },
                "claude-pro": {"status": "unknown"},
                "jules-account": {
                    "status": "unknown",
                    "verified_at": "2026-07-19T00:00:00Z",
                },
                "opencode-free": {"status": "unknown"},
                "openhands-account": {"status": "unknown"},
            },
            "routes": {"route": {"runs": 2}},
            "history": {"marker": 1},
        }
        self.state.write_text(json.dumps(initial), encoding="utf-8")
        os.chmod(self.state, 0o600)
        probe = {
            "schema_version": 2,
            "observed_at": observed_at,
            "harnesses": {},
            "providers": {},
            "verified_quota_pools": ["opencode-free", "openhands-account"],
            "api_key_environment_scrubbed": [],
            "model_invocations": 0,
            "paid_api_requests_authorized": 0,
        }
        probe["catalog_probe_sha256"] = cli._probe_digest(probe)
        cli._write_probe(probe, validation)
        stored = json.loads(self.state.read_text(encoding="utf-8"))
        self.assertEqual(stored["history"], initial["history"])
        self.assertEqual(stored["routes"], initial["routes"])
        self.assertNotIn("verified_at", stored["pools"]["grok-com"])
        self.assertNotIn("verified_at", stored["pools"]["jules-account"])
        self.assertEqual(
            stored["pools"]["opencode-free"]["verified_at"], observed_at
        )
        self.assertEqual(
            stored["pools"]["openhands-account"]["verified_at"], observed_at
        )
        self.assertNotIn("verified_at", stored["pools"]["claude-pro"])

    def test_probe_rejects_unknown_verified_pool_without_rewrite(self) -> None:
        _, validation = router._load_catalog()
        initial = {
            "schema_version": 2,
            "updated_at": cli._iso_now(),
            "catalog_sha256": validation["catalog_sha256"],
            "catalog": {},
            "pools": {},
            "routes": {},
            "history": {"marker": 1},
        }
        self.state.write_text(json.dumps(initial), encoding="utf-8")
        os.chmod(self.state, 0o600)
        probe = {
            "schema_version": 2,
            "observed_at": cli._iso_now(),
            "harnesses": {},
            "providers": {},
            "verified_quota_pools": ["unknown-pool"],
            "api_key_environment_scrubbed": [],
            "model_invocations": 0,
            "paid_api_requests_authorized": 0,
        }
        probe["catalog_probe_sha256"] = cli._probe_digest(probe)
        with self.assertRaisesRegex(
            cli.CodingAgentRouterCliError, "verified_quota_pools"
        ):
            cli._write_probe(probe, validation)
        self.assertEqual(
            json.loads(self.state.read_text(encoding="utf-8")), initial
        )

    def test_observe_rejects_malformed_existing_counters_without_rewrite(self) -> None:
        _, validation = router._load_catalog()
        route_id = "claude-fable-5-review-high"
        initial = {
            "schema_version": 2,
            "updated_at": cli._iso_now(),
            "catalog_sha256": validation["catalog_sha256"],
            "catalog": {},
            "pools": {},
            "routes": {
                route_id: {
                    "by_task_class": {
                        "independent-review": {"runs": True}
                    }
                }
            },
            "history": {},
        }
        self.state.write_text(json.dumps(initial), encoding="utf-8")
        os.chmod(self.state, 0o600)
        before = self.state.read_bytes()
        status, result = self._main(
            [
                "observe",
                "--route",
                route_id,
                "--task-class",
                "independent-review",
                "--outcome",
                "success",
            ]
        )
        self.assertEqual(status, 1)
        self.assertEqual(result["error_type"], "CodingAgentRouterCliError")
        self.assertEqual(self.state.read_bytes(), before)

    def test_observe_averages_rework_and_success_clears_stale_pool_blockers(self) -> None:
        catalog, validation = router._load_catalog()
        route_id = "claude-fable-5-review-high"
        initial = {
            "schema_version": 2,
            "updated_at": cli._iso_now(),
            "catalog_sha256": validation["catalog_sha256"],
            "catalog": {},
            "pools": {
                pool_id: {
                    "status": "blocked",
                    "blocked_reason": "old",
                    "cooldown_until": "2099-01-01T00:00:00Z",
                    "reset_at": "2099-01-02T00:00:00Z",
                }
                for pool_id in router._route_map(catalog)[route_id]["quota_pools"]
            },
            "routes": {
                route_id: {
                    "by_task_class": {
                        "independent-review": {
                            "runs": 1,
                            "successes": 1,
                            "failures": 0,
                            "average_rework_minutes": 10.0,
                            "rework_observations": 1,
                        }
                    }
                }
            },
            "history": {},
        }
        self.state.write_text(json.dumps(initial), encoding="utf-8")
        os.chmod(self.state, 0o600)
        status, _ = self._main(
            [
                "observe",
                "--route",
                route_id,
                "--task-class",
                "independent-review",
                "--outcome",
                "success",
                "--rework-minutes",
                "20",
            ]
        )
        self.assertEqual(status, 0)
        stored = json.loads(self.state.read_text(encoding="utf-8"))
        record = stored["routes"][route_id]["by_task_class"]["independent-review"]
        self.assertEqual(record["average_rework_minutes"], 15.0)
        self.assertEqual(record["rework_observations"], 2)
        for pool_id in router._route_map(catalog)[route_id]["quota_pools"]:
            pool = stored["pools"][pool_id]
            self.assertEqual(pool["status"], "available")
            self.assertNotIn("blocked_reason", pool)
            self.assertNotIn("cooldown_until", pool)
            self.assertNotIn("reset_at", pool)

    def test_set_quota_cannot_reanimate_retired_ox_preview_pool(self) -> None:
        status, _ = self._main(
            [
                "set-quota",
                "--pool",
                "openrouter-ox-alpha-preview",
                "--status",
                "available",
            ]
        )
        self.assertEqual(status, 0)
        pool_state = json.loads(self.state.read_text(encoding="utf-8"))["pools"][
            "openrouter-ox-alpha-preview"
        ]
        catalog = router._load_catalog()[0]
        pool_contract = catalog["quota_pools"]["openrouter-ox-alpha-preview"]
        self.assertEqual(pool_state["status"], "available")
        self.assertEqual(pool_contract["max_concurrency"], 0)
        self.assertIsNone(pool_contract["marginal_cost_usd"])
        allowed, reasons, _, execution = router._pool_gate(
            "openrouter-ox-alpha-preview",
            catalog,
            {"pools": {"openrouter-ox-alpha-preview": pool_state}},
            critical=False,
        )
        self.assertFalse(allowed)
        self.assertFalse(execution)
        self.assertTrue(reasons)

    def test_set_quota_available_clears_stale_status_fields(self) -> None:
        _, validation = router._load_catalog()
        initial = {
            "schema_version": 2,
            "updated_at": cli._iso_now(),
            "catalog_sha256": validation["catalog_sha256"],
            "catalog": {},
            "pools": {
                "claude-pro": {
                    "status": "blocked",
                    "blocked_reason": "old",
                    "cooldown_until": "2099-01-01T00:00:00Z",
                    "reset_at": "2099-01-02T00:00:00Z",
                    "remaining_ratio": 0.1,
                }
            },
            "routes": {},
            "history": {},
        }
        self.state.write_text(json.dumps(initial), encoding="utf-8")
        os.chmod(self.state, 0o600)
        status, _ = self._main(
            ["set-quota", "--pool", "claude-pro", "--status", "available"]
        )
        self.assertEqual(status, 0)
        pool = json.loads(self.state.read_text(encoding="utf-8"))["pools"][
            "claude-pro"
        ]
        self.assertEqual(pool["status"], "available")
        for field in (
            "blocked_reason",
            "cooldown_until",
            "remaining_ratio",
            "reset_at",
        ):
            self.assertNotIn(field, pool)

    def test_binary_versions_execute_resolved_absolute_path(self) -> None:
        catalog, _ = router._load_catalog()

        def resolve(binary: object) -> str | None:
            return "/opt/tools/codex" if binary == "codex" else None

        with (
            mock.patch.object(cli.sandbox, "resolve_antigravity_executable", side_effect=FileNotFoundError),
            mock.patch.dict(os.environ, {"GRABOWSKI_CODEX_BIN": ""}),
            mock.patch.object(cli, "_resolve_executable", side_effect=resolve),
            mock.patch.object(
                cli,
                "_run_metadata",
                return_value={"ok": True, "stdout": "codex 1", "stderr": ""},
            ) as run,
        ):
            versions = cli._binary_versions(catalog)
        self.assertTrue(versions["codex"]["version_ok"])
        run.assert_called_once_with(["/opt/tools/codex", "--version"], catalog)
        override = "/opt/pinned/reviewer"
        with (
            mock.patch.object(cli.sandbox, "resolve_antigravity_executable", side_effect=FileNotFoundError),
            mock.patch.dict(os.environ, {"GRABOWSKI_CODEX_BIN": override}),
            mock.patch.object(cli, "_resolve_executable", side_effect=lambda b: b if b == override else None),
            mock.patch.object(cli, "_run_metadata", return_value={"ok": True, "stdout": "codex 2"}) as run,
        ):
            versions = cli._binary_versions(catalog)
        run.assert_called_once_with([override, "--version"], catalog)
        self.assertEqual(versions["codex"]["binary"], override)

    def test_probe_digest_binds_scrub_claim(self) -> None:
        probe = {
            "schema_version": 2,
            "observed_at": cli._iso_now(),
            "harnesses": {},
            "providers": {},
            "verified_quota_pools": [],
            "api_key_environment_scrubbed": ["OPENAI_API_KEY"],
            "model_invocations": 0,
            "paid_api_requests_authorized": 0,
        }
        digest = cli._probe_digest(probe)
        probe["api_key_environment_scrubbed"] = []
        self.assertNotEqual(digest, cli._probe_digest(probe))

    def test_metadata_output_limit_is_enforced_while_child_is_running(self) -> None:
        catalog, _ = router._load_catalog()
        with mock.patch.object(cli, "MAX_COMMAND_OUTPUT_BYTES", 1024):
            result = cli._run_metadata(
                [sys.executable, "-c", "import sys; sys.stdout.write('x' * 1000000)"],
                catalog,
                timeout=5,
            )
        self.assertFalse(result["ok"])
        self.assertEqual(result["error_type"], "output_limit")

    def test_metadata_rejects_non_absolute_executable(self) -> None:
        catalog, _ = router._load_catalog()
        self.assertEqual(
            cli._run_metadata(["codex", "--version"], catalog),
            {"ok": False, "error_type": "non_absolute_executable"},
        )

    def test_state_payload_size_limit_is_fail_closed(self) -> None:
        with mock.patch.object(router, "MAX_STATE_BYTES", 8):
            with self.assertRaisesRegex(
                cli.CodingAgentRouterCliError, "exceeds the size limit"
            ):
                cli._atomic_write_private_json(
                    self.state, {"schema_version": 2, "value": "too-large"}
                )
        self.assertFalse(self.state.exists())

    def test_state_parent_symlink_is_rejected(self) -> None:
        real = self.root / "real"
        real.mkdir()
        linked = self.root / "linked"
        linked.symlink_to(real, target_is_directory=True)
        with self.assertRaisesRegex(
            cli.CodingAgentRouterCliError, "private user-owned directory"
        ):
            cli._atomic_write_private_json(linked / "state.json", {"schema_version": 2})

    def test_non_private_state_parent_is_rejected_without_chmod(self) -> None:
        parent = self.root / "shared"
        parent.mkdir(mode=0o755)
        os.chmod(parent, 0o755)
        with self.assertRaisesRegex(
            cli.CodingAgentRouterCliError, "private user-owned directory"
        ):
            cli._atomic_write_private_json(parent / "state.json", {"schema_version": 2})
        self.assertEqual(parent.stat().st_mode & 0o777, 0o755)
        self.assertFalse((parent / "state.json").exists())


    def test_openhands_auth_probe_is_secret_free_and_validates_storage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            auth = home / ".openhands" / "auth"
            auth.mkdir(parents=True, mode=0o700)
            auth.chmod(0o700)
            path = auth / "openai_oauth.json"
            path.write_text(json.dumps({
                "type": "oauth",
                "vendor": "openai",
                "access_token": "not-returned",
                "refresh_token": "not-returned",
                "expires_at": 2_000_000,
            }), encoding="utf-8")
            path.chmod(0o600)
            with mock.patch.object(Path, "read_text", side_effect=AssertionError("path read forbidden")):
                status = cli._openhands_subscription_auth_status(home=home, now_ms=1_000_000)
            self.assertEqual(status, {
                "authenticated": True,
                "provider": "openai",
                "status": "valid",
                "storage_mode_ok": True,
            })
            self.assertNotIn("token", json.dumps(status).lower())

    def test_openhands_auth_probe_rejects_expired_or_unsafe_storage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            auth = home / ".openhands" / "auth"
            auth.mkdir(parents=True, mode=0o700)
            path = auth / "openai_oauth.json"
            path.write_text(json.dumps({
                "type": "oauth",
                "vendor": "openai",
                "access_token": "x",
                "refresh_token": "y",
                "expires_at": 1_000_000,
            }), encoding="utf-8")
            path.chmod(0o600)
            expired = cli._openhands_subscription_auth_status(home=home, now_ms=1_000_000)
            self.assertEqual(expired["status"], "expired")
            path.chmod(0o644)
            unsafe = cli._openhands_subscription_auth_status(home=home, now_ms=0)
            self.assertEqual(unsafe["status"], "unsafe-storage")


    def test_openhands_auth_probe_rejects_symlink_and_oversized_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            auth = home / ".openhands" / "auth"
            auth.mkdir(parents=True, mode=0o700)
            target = auth / "target.json"
            target.write_text("{}", encoding="utf-8")
            target.chmod(0o600)
            (auth / "openai_oauth.json").symlink_to(target.name)
            linked = cli._openhands_subscription_auth_status(home=home, now_ms=0)
            self.assertFalse(linked["authenticated"])
            self.assertIn(linked["status"], {"unreadable", "unsafe-storage"})

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            auth = home / ".openhands" / "auth"
            auth.mkdir(parents=True, mode=0o700)
            path = auth / "openai_oauth.json"
            path.write_bytes(b"x" * (64 * 1024 + 1))
            path.chmod(0o600)
            oversized = cli._openhands_subscription_auth_status(home=home, now_ms=0)
            self.assertFalse(oversized["authenticated"])
            self.assertIn(oversized["status"], {"invalid", "unsafe-storage"})


class ClaudeProviderEventRecordTests(unittest.TestCase):
    setUp = CodingAgentRouterCliTests.setUp
    tearDown = CodingAgentRouterCliTests.tearDown
    _main = CodingAgentRouterCliTests._main
    BINDING = "d" * 64

    def _info(self) -> dict:
        now = int(datetime.now(timezone.utc).timestamp())
        return {
            "status": "allowed", "rateLimitType": "five_hour", "resetsAt": now + 9000,
            "overageStatus": "rejected", "isUsingOverage": False,
            "unifiedWindows": {
                "five_hour": {"utilization": 0.2, "resetsAt": now + 9000},
                "seven_day": {"utilization": 0.4, "resetsAt": now + 90000},
            },
        }

    def _seed(self, pool: dict | None = None) -> None:
        catalog, validation = router._load_catalog()
        now = datetime.now(timezone.utc).isoformat()
        state = cli._default_state(str(validation["catalog_sha256"]))
        state["catalog"] = {"providers": {"claude": {"review_model_inventory": {
            "status": "observed", "account_binding_sha256": self.BINDING,
            "inventory_observed_at": now, "inventory_reused": False,
            "models": {"claude-opus-5-5": ["high"]},
        }}}}
        if pool is not None:
            state["pools"]["claude-pro"] = pool
        cli._atomic_write_private_json(self.state, state)

    def _record(self, info: object = ..., **changes: object) -> dict:
        return cli.record_claude_provider_event(
            self._info() if info is ... else info, **{
                "surface": "claude-code", "model": "claude-opus-5-5", "session_id": "s-1",
                "observed_at": datetime.now(timezone.utc).isoformat(),
                "execution_verified": True, "account_binding_sha256": self.BINDING, **changes,
            })

    def _pool(self, name: str = "claude-pro") -> dict | None:
        return json.loads(self.state.read_text(encoding="utf-8"))["pools"].get(name)

    def test_catalog_reset_rejects_late_available_after_reprobe(self):
        self._seed()
        now = datetime.now(timezone.utc)
        self._record({**self._info(), "status": "rejected"}, observed_at=now.isoformat())
        state = router._load_state()
        self.assertEqual(state["pools"]["claude-pro"]["status"], "exhausted")
        reset = cli._load_mutable_state("f"*64, value=state)
        # Simulate the first fresh picker for the same login, then a late event.
        reset["catalog"] = state["catalog"]
        reset["catalog_sha256"] = state["catalog_sha256"]
        cli._atomic_write_private_json(self.state, reset)
        result = self._record(observed_at=(now - timedelta(seconds=5)).isoformat())
        self.assertEqual(result["reason"], "not_newer")
        self.assertEqual(self._pool()["status"], "exhausted")
        self.assertEqual(self._pool()["verified_at"], now.isoformat())

    def test_intermediate_writer_keeps_gap_without_carrying_picker_or_login(self):
        self._seed()
        old = router._load_state()
        old["catalog_sha256"] = "0"*64
        gap = {"model": "claude-opus-5-6", "since": "2026-12-25T00:00:00Z",
               "reason": "qualification_required", "initial_reason": "qualification_required"}
        old["catalog"]["providers"]["claude"]["model_freshness"] = {"gaps": {"opus": gap}}
        cli._atomic_write_private_json(self.state, old)
        self._record()
        current = router._load_state()["catalog"]
        self.assertEqual(current, {"providers": {"claude": {"model_freshness": {"gaps": {"opus": gap}}}}})

    def test_bound_event_is_stored_and_replaced_by_newer_evidence(self) -> None:
        self._seed()
        self.assertTrue(self._record()["recorded"])
        pool = self._pool()
        self.assertEqual(("available", 0.6), (pool["status"], pool["remaining_ratio"]))
        older = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        self.assertEqual("not_newer", self._record(observed_at=older)["reason"])
        self.assertEqual(pool, self._pool())
        # A later run without a usable event has consumed unmeasured quota.
        self.assertEqual("provider_event_missing", self._record(None)["reason"])
        self.assertEqual("unknown", self._pool()["status"])
        self.assertNotIn("remaining_ratio", self._pool())

    def test_event_from_another_login_clears_the_older_measurement(self) -> None:
        for binding in (None, "e" * 64):
            self._seed()
            self._record()
            with self.subTest(binding=binding):
                self.assertEqual(
                    "login_not_bound", self._record(account_binding_sha256=binding)["reason"])
                self.assertEqual("unknown", self._pool()["status"])
                self.assertNotIn("remaining_ratio", self._pool())

    def test_missing_router_state_is_left_missing(self) -> None:
        self.state = self.state.parent / "absent" / "state.json"
        with mock.patch.object(router, "_state_path", return_value=self.state):
            self.assertEqual("no_router_state", self._record(None)["reason"])
        self.assertFalse(self.state.parent.exists())

    def test_running_refusal_is_lifted_only_by_a_new_measurement(self) -> None:
        self._seed()
        self._record({**self._info(), "status": "rejected"})
        refused = self._pool()
        self.assertEqual("exhausted", refused["status"])
        self.assertEqual("refusal_retained", self._record(None)["reason"])
        self.assertEqual(refused, self._pool())
        self.assertTrue(self._record()["recorded"])
        self.assertEqual("available", self._pool()["status"])

    def _overage_warning(self) -> str | None:
        state = json.loads(self.state.read_text(encoding="utf-8"))
        if not router._paid_overage_possible("claude-pro", state):
            return None
        return state["provider_paid_overage"]["claude-pro"]["observed_at"]

    def test_overage_warning_holds_until_a_newer_event_excludes_it(self) -> None:
        warning = {**self._info(), "overageStatus": "allowed"}
        self._seed()
        self._record(warning)
        self.assertIsNotNone(self._overage_warning())
        # Neither silence nor another login proves that nothing can be billed.
        self._record(None)
        self._record({**self._info(), "overageStatus": None})
        self._record(account_binding_sha256="e" * 64)
        self.assertIsNotNone(self._overage_warning())
        _, validation = router._load_catalog()
        moved = cli._load_mutable_state("0" * 64)
        self.assertNotEqual("0" * 64, validation["catalog_sha256"])
        self.assertIn("claude-pro", moved["provider_paid_overage"])
        self._record()
        self.assertIsNone(self._overage_warning())
        # A retained block or refusal keeps its state and still stores the warning.
        for pool in ({"status": "blocked", "blocked_reason": "operator"},
                     {"status": "exhausted"}):
            self._seed(pool)
            self.assertFalse(self._record(warning)["recorded"])
            self.assertEqual(pool, self._pool())
            self.assertIsNotNone(self._overage_warning())
        # The owner can clear it after switching usage credits off.
        self.assertEqual(0, self._main(
            ["set-quota", "--pool", "claude-pro", "--status", "unknown"])[0])
        self.assertIsNone(self._overage_warning())

    def test_overage_warning_is_ordered_by_event_time(self) -> None:
        warning = {**self._info(), "overageStatus": "allowed"}
        now = datetime.now(timezone.utc)
        early, middle, late = (
            (now - timedelta(minutes=minutes)).isoformat() for minutes in (9, 6, 3))
        # The retained refusal stores no observation, so only the warning knows its time.
        self._seed({"status": "exhausted"})
        self.assertEqual("refusal_retained",
                         self._record({**warning, "unifiedWindows": None},
                                      observed_at=middle)["reason"])
        stored = self._overage_warning()
        self.assertIsNotNone(stored)
        self._record(observed_at=early)
        self.assertEqual(stored, self._overage_warning())
        self._record(observed_at=late)
        self.assertIsNone(self._overage_warning())
        # A late warning does not undo a newer exclusion, but does count after silence.
        self._record(warning, observed_at=middle)
        self.assertIsNone(self._overage_warning())
        self._seed()
        self._record(None, observed_at=late)
        self.assertEqual("not_newer", self._record(warning, observed_at=middle)["reason"])
        self.assertIsNotNone(self._overage_warning())

    def test_newer_exclusion_outlasts_silence_and_a_retained_block(self) -> None:
        warning = {**self._info(), "overageStatus": "allowed"}
        now = datetime.now(timezone.utc)
        early, middle, late = (
            (now - timedelta(minutes=minutes)).isoformat() for minutes in (9, 6, 3))
        self._seed()
        self.assertEqual("provider_event_measured", self._record(observed_at=middle)["reason"])
        self.assertEqual("provider_event_missing", self._record(None, observed_at=late)["reason"])
        self.assertEqual("not_newer", self._record(warning, observed_at=early)["reason"])
        self.assertIsNone(self._overage_warning())
        for pool in ({"status": "blocked", "blocked_reason": "operator"},
                     {"status": "exhausted"}):
            with self.subTest(pool=pool):
                self._seed(pool)
                exclusion = {**self._info(), "unifiedWindows": None}
                self.assertFalse(self._record(exclusion, observed_at=middle)["recorded"])
                self.assertFalse(self._record(warning, observed_at=early)["recorded"])
                self.assertIsNone(self._overage_warning())
                # The same moment is decided for the warning, in either order.
                self._record(warning, observed_at=middle)
                self._record(exclusion, observed_at=middle)
                self.assertIsNotNone(self._overage_warning())

    def test_owner_reset_outlasts_a_delayed_warning(self) -> None:
        warning = {**self._info(), "overageStatus": "allowed"}
        older = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        reset = ["set-quota", "--pool", "claude-pro", "--status", "unknown"]
        self._seed()
        # A reset without a warning says nothing about cost.
        self.assertEqual(0, self._main(reset)[0])
        self._record(warning, observed_at=older)
        self.assertIsNotNone(self._overage_warning())
        self.assertEqual(0, self._main(reset)[0])
        self._record(warning, observed_at=older)
        self.assertIsNone(self._overage_warning())
        self._record(warning)
        self.assertIsNotNone(self._overage_warning())

    def test_credits_off_confirmation_covers_one_account_only(self) -> None:
        account = "00000000-0000-4000-8000-000000000001"
        digest = hashlib.sha256(
            b"grabowski-claude-account-v1\0" + account.encode()).hexdigest()
        catalog = {"quota_pools": {"claude-pro": {
            "usage_credits_off": {"account_sha256": digest}}}}
        self.assertTrue(cli._claude_credits_off_confirmed({"orgId": account}, catalog))
        for value, changed in (
            ({"orgId": account[:-1] + "2"}, catalog), ({}, catalog), ({"orgId": None}, catalog),
            ({"orgId": account}, {"quota_pools": {"claude-pro": {}}}),
            ({"orgId": account}, {"quota_pools": {}}),
        ):
            with self.subTest(value=value):
                self.assertIs(False, cli._claude_credits_off_confirmed(value, changed))

    def test_current_auth_follows_the_login_and_the_execution_profile(self) -> None:
        catalog, validation = router._load_catalog()
        catalog = json.loads(json.dumps(catalog))
        catalog["quota_pools"]["claude-pro"]["usage_credits_off"] = {
            "account_sha256": hashlib.sha256(b"grabowski-claude-account-v1\0org-a").hexdigest()}

        def status(ok: bool = True, **changes: object) -> dict:
            return {"ok": ok, "returncode": 0 if ok else 1, "stdout": json.dumps({
                "loggedIn": True, "authMethod": "claude.ai", "subscriptionType": "pro",
                "orgId": "org-a", **changes})}

        with (
            mock.patch.object(router, "_load_catalog", return_value=(catalog, validation)),
            mock.patch.object(cli, "_resolve_executable", return_value="/fixture/claude"),
            mock.patch.object(cli, "_run_metadata", return_value=status()) as home,
            mock.patch.object(cli, "_claude_auth_metadata",
                              return_value=status(orgId="org-b")) as sandbox,
        ):
            self.assertIs(True, cli.claude_current_auth(review=False)["usage_credits_off_confirmed"])
            home.assert_called_once_with(["/fixture/claude", "auth", "status"], catalog)
            sandbox.assert_not_called()
            self.assertIs(False, cli.claude_current_auth(review=True)["usage_credits_off_confirmed"])
            sandbox.assert_called_once()
            home.return_value = status(orgId="org-b")
            self.assertIs(False, cli.claude_current_auth(review=False)["usage_credits_off_confirmed"])
            home.return_value = status(ok=False, loggedIn=False)
            self.assertIs(False, cli.claude_current_auth(review=False)["logged_in"])
            for broken in (status(ok=False), {"ok": True, "stdout": "no json"},
                           {"ok": False, "error_type": "TimeoutExpired"}):
                home.return_value = broken
                self.assertEqual({}, cli.claude_current_auth(review=False))

    def test_login_is_read_without_overrides_a_run_would_not_get(self) -> None:
        catalog, _ = router._load_catalog()
        with mock.patch.dict(os.environ, {
            "CLAUDE_CONFIG_DIR": "/fixture", "ANTHROPIC_BASE_URL": "x", "FIXTURE_KEPT": "1",
        }):
            environment = cli._clean_environment(catalog)
        self.assertEqual("1", environment["FIXTURE_KEPT"])
        self.assertIsNone(router._claude_billing_override(environment))

    def test_stale_and_future_events_are_refused(self) -> None:
        self._seed()
        now = datetime.now(timezone.utc)
        for changes in (
            {"observed_at": (now - timedelta(hours=2)).isoformat()},
            {"observed_at": (now + timedelta(minutes=2)).isoformat()},
            {"observed_at": "yesterday"}, {"surface": "desktop"},
        ):
            with self.subTest(changes=changes), self.assertRaises(cli.CodingAgentRouterCliError):
                self._record(**changes)
        self.assertIsNone(self._pool())

    def test_operator_block_and_running_cooldown_are_retained(self) -> None:
        later = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        earlier = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        for pool in ({"status": "blocked", "blocked_reason": "operator"},
                     {"status": "cooldown", "cooldown_until": later}):
            self._seed(pool)
            with self.subTest(pool=pool):
                self.assertEqual("pool_block_retained", self._record()["reason"])
                self.assertEqual(pool, self._pool())
        self._seed({"status": "cooldown", "cooldown_until": earlier})
        self.assertTrue(self._record()["recorded"])

    def test_cloud_relay_is_stored_as_advice_without_touching_a_pool(self) -> None:
        self._seed()
        argv = ["record-claude-cloud-event", "--event-json", json.dumps(self._info()),
                "--observed-at", datetime.now(timezone.utc).isoformat(),
                "--session-id", "session-x", "--model", "claude-opus-5-6"]
        status, output = self._main(argv)
        self.assertEqual(0, status)
        self.assertEqual("executor-relay", output["observation"]["provenance"])
        self.assertNotIn("session-x", self.state.read_text(encoding="utf-8"))
        self.assertIsNone(self._pool())
        self.assertIsNone(self._pool("claude-code-cloud"))
        self.assertEqual(("unknown", False, 0.6), (
            output["observation"]["status"], output["observation"]["execution_verified"],
            output["observation"]["advisory"]["remaining_ratio"]))
        argv[2] = "{"
        self.assertEqual(1, self._main(argv)[0])
        argv[2] = json.dumps({"x": "y" * cli.MAX_CLAUDE_EVENT_BYTES})
        self.assertEqual(1, self._main(argv)[0])

    def test_busy_state_is_given_up_after_the_bounded_wait(self) -> None:
        self._seed()
        with cli._exclusive_state_write_lock(self.state):
            with self.assertRaisesRegex(cli.CodingAgentRouterCliError, "busy"):
                self._record(wait_seconds=0)


class DedicatedClaudeOwnerCostTests(unittest.TestCase):
    def test_only_dedicated_binding_survives_device_renumbering(self):
        import grabowski_agent_sandbox as sandbox
        source = mock.Mock()
        fields = dict(st_ino=12, st_size=34, st_mtime_ns=56, st_ctime_ns=78)
        def identity(dev, **changes):
            source.lstat.return_value = mock.Mock(
                st_mode=0o100600, st_uid=os.getuid(), st_dev=dev, **{**fields, **changes})
            return cli._claude_review_binding("/opt/claude")
        for dedicated in (True, False):
            name = "settings.json" if dedicated else ".credentials.json"
            target = Path("/tmp/.claude") / name
            prepared = mock.Mock(profile="dedicated" if dedicated else "standard",
                                 extra_read_only=((source, target),))
            with mock.patch.object(sandbox, "claude_headless_settings_path",
                                   return_value=source if dedicated else None), \
                    mock.patch.object(sandbox, "prepare_external_agent_command", return_value=prepared):
                original = identity(52)
                self.assertIsNotNone(original)
                self.assertEqual(original == identity(53), dedicated)
                for key in fields:
                    self.assertNotEqual(original, identity(52, **{key: fields[key] + 1}))

    def test_owner_attestation_exact_generation_expiry_and_permissions(self):
        import grabowski_agent_sandbox as sandbox
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            auth = home / ".local/state/grabowski/claude-auth"
            auth.mkdir(parents=True, mode=0o700)
            settings = auth / "settings.json"
            settings.write_text('{"env":{"CLAUDE_CODE_OAUTH_TOKEN":"synthetic-fixture"}}')
            settings.chmod(0o600)
            now = datetime.now(timezone.utc)
            record = {"schema_version": 1, "kind": "claude-dedicated-owner-cost-attestation-v1",
                      "binding_sha256": "a" * 64, "account_sha256": "b" * 64,
                      "subscription_type": "pro", "usage_credits_off": True,
                      "confirmed_at": now.isoformat(),
                      "expires_at": (now + timedelta(days=30)).isoformat(),
                      "owner_evidence_ref": "sha256:" + "c" * 64}
            import grabowski_chronik as chronik
            event = dict(event_id=record["owner_evidence_ref"], ts=record["confirmed_at"],
                         subject={"component": "claude-review-auth"}, statement="a" * 64,
                         knowledge_type="decision", epistemic_status="decided")
            record["owner_evidence_sha256"] = chronik._sha256_bytes(chronik._canonical_bytes(event))
            root = home / "grabowski/chronik-outbox/knowledge"
            root.mkdir(parents=True)
            source = root / ("c" * 64 + ".json")
            attestation = auth / "owner-cost-attestation.json"
            attestation.write_text(json.dumps(record))
            attestation.chmod(0o600)
            with mock.patch.object(Path, "home", return_value=home), mock.patch.dict(os.environ, {}, clear=True):
                state = mock.patch.object(chronik, "state_root", return_value=home)
                state.start()
                self.addCleanup(state.stop)
                fn = sandbox.claude_headless_owner_cost_attestation
                self.assertFalse(fn("a" * 64, "b" * 64, now=now))
                source.write_text(json.dumps({**event, "statement": "d" * 64}))
                source.chmod(0o600)
                self.assertFalse(fn("a" * 64, "b" * 64, now=now))
                source.write_text(json.dumps(event))
                self.assertTrue(fn("a" * 64, "b" * 64, now=now))
                self.assertFalse(fn("d" * 64, "b" * 64, now=now))
                self.assertFalse(fn("a" * 64, "d" * 64, now=now))
                self.assertFalse(fn("a" * 64, "b" * 64, now=now + timedelta(days=31)))
                attestation.chmod(0o644)
                self.assertFalse(fn("a" * 64, "b" * 64, now=now))
                attestation.chmod(0o600)
                record["usage_credits_off"] = False
                attestation.write_text(json.dumps(record))
                self.assertFalse(fn("a" * 64, "b" * 64, now=now))

    def test_dedicated_sealed_launcher_checks_generation_before_exec(self):
        import subprocess
        import grabowski_agent_sandbox as sandbox
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.json"
            fixture = b'{"env":{"CLAUDE_CODE_OAUTH_TOKEN":"synthetic-fixture"}}'
            path.write_bytes(fixture)
            path.chmod(0o600)
            st = path.stat()
            fields = ["/tmp/.claude/settings.json", st.st_dev, st.st_ino,
                      st.st_size, st.st_mtime_ns, st.st_ctime_ns]
            stamp = json.dumps(fields[1:])
            # Fake receiving process validates sealed data through the inherited fd.
            # It is not a Claude process and never emits the fixture.
            receiver = (
                "import os,sys,fcntl; args=sys.argv;"
                "fd=int(args[args.index('--ro-bind-data')+1]);"
                "assert os.read(fd,16385)=="
                + repr(fixture) +
                ";assert fcntl.fcntl(fd,fcntl.F_GET_SEALS)&fcntl.F_SEAL_WRITE;"
                "print('sealed synthetic settings')"
            )
            argv = [sys.executable, "-I", "-S", "-c",
                    sandbox._CLAUDE_HEADLESS_SETTINGS_LAUNCH_SOURCE, "3", stamp,
                    sys.executable, "-c", receiver, "--ro-bind", str(path),
                    "/tmp/.claude/settings.json"]
            wrong_device = list(argv)
            wrong_device[6] = json.dumps([st.st_dev + 1, *fields[2:]])
            denied = subprocess.run(wrong_device, capture_output=True, text=True)
            self.assertNotEqual(denied.returncode, 0)
            self.assertEqual(denied.stdout, "")
            result = subprocess.run(argv, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "sealed synthetic settings")
            path.write_bytes(fixture + b" ")
            denied = subprocess.run(argv, capture_output=True, text=True)
            self.assertNotEqual(denied.returncode, 0)
            self.assertEqual(denied.stdout, "")

    def test_only_unique_sealed_dedicated_mount_and_exact_metadata(self):
        import grabowski_agent_sandbox as sandbox
        with tempfile.TemporaryDirectory() as td, \
                mock.patch.object(Path, "home", return_value=Path(td)), \
                mock.patch.object(sandbox, "require_bwrap", return_value=Path("/bin/bwrap")), \
                mock.patch.object(cli, "claude_executable", return_value=str(Path(sys.executable).resolve())), \
                mock.patch.object(cli, "claude_dedicated_cost_binding", return_value="a" * 64) as proof:
            path = Path(td) / ".local/state/grabowski/claude-auth/settings.json"
            path.parent.mkdir(mode=0o700, parents=True)
            path.write_text('{"env":{"CLAUDE_CODE_OAUTH_TOKEN":"synthetic-fixture"}}')
            path.chmod(0o600)
            workspace = Path(td) / "repo"
            workspace.mkdir()
            common = workspace / ".git"
            common.mkdir()
            target = str(sandbox.CLAUDE_HEADLESS_SETTINGS)
            exe = str(sandbox.CLAUDE_SANDBOX_EXECUTABLE)
            mount = ["--ro-bind", str(path), target]
            plan = [exe, "-p", "--permission-mode", "plan", "--safe-mode", "--tools=", "--json-schema", "{}"]
            prepared = sandbox.prepare_external_agent_command(["claude", "auth", "status"],
                                                               claude_executable=cli.claude_executable())

            def build(inner, git=None):
                return sandbox.minimal_sandbox_argv(
                    workspace=workspace, command=inner, workspace_writable=False, git_common_dir=git,
                    extra_read_only=prepared.extra_read_only, extra_directories=prepared.extra_directories)

            discovery = build([sys.executable, "-I", "-S", "-c", "pass", exe], common)
            self.assertNotIn(str(path), discovery)
            self.assertNotIn(target, discovery)
            for args in (build(plan, common), build([exe, "auth", "status"])):
                result = sandbox.runtime_sandbox_argv(args)
                self.assertIn(sandbox._CLAUDE_HEADLESS_SETTINGS_LAUNCH_SOURCE, result)
                self.assertNotIn("a" * 64, result)
            inbox = Path(td) / "inbox.json"
            inbox.write_text("{}")
            inbox_target = workspace / ".adler" / "inbox.json"
            adler = (((inbox, inbox_target),), (inbox_target.parent,))
            import subprocess
            linked = Path(td) / "primary" / "metadata"
            linked.parent.mkdir()
            separate = Path(td) / "separate"
            subprocess.run(["git", "init", "-q", "--separate-git-dir", str(linked),
                            str(separate)], check=True)
            original = workspace
            workspace = separate
            with mock.patch.object(sandbox, "_adler_inbox_sandbox_binding", return_value=adler):
                with self.assertRaises(sandbox.AgentSandboxError):
                    sandbox.runtime_sandbox_argv(build(plan, linked.parent))
                for git in (linked, None):
                    args = build(plan, git)
                    self.assertIn(str(inbox_target), args)
                    self.assertIn(sandbox._CLAUDE_HEADLESS_SETTINGS_LAUNCH_SOURCE,
                                  sandbox.runtime_sandbox_argv(args))
                    tampered = args.copy()
                    tampered[tampered.index(str(inbox))] = str(path)
                    with self.assertRaises(sandbox.AgentSandboxError):
                        sandbox.runtime_sandbox_argv(tampered)
            workspace = original
            full = build(plan, common)
            split = full.index("--")
            for invalid in (["bwrap", *mount, "--", *plan], [*full[:1], *mount, *full[1:]],
                            [*full[:split], "--setenv", "EXTRA", "x", *full[split:]],
                            build([exe, "task"]), build([exe, "auth", "login"]),
                            build([exe, "-p", "--permission-mode", "default"])):
                with self.assertRaises(sandbox.AgentSandboxError):
                    sandbox.runtime_sandbox_argv(invalid)
            inventory = build([exe, "-p", "--safe-mode", "--strict-mcp-config", "--tools=",
                               "--permission-mode", "plan", "--no-session-persistence", "--model", "opus",
                               "--input-format", "stream-json", "--output-format", "stream-json", "--verbose"])
            proof.return_value = None
            with self.assertRaises(sandbox.AgentSandboxError):
                sandbox.runtime_sandbox_argv(inventory, claude_metadata_only=True)
            proof.return_value = "a" * 64
            for state in ({"pools": {"claude-pro": {"status": "blocked"}}},
                          {"provider_paid_overage": {"claude-pro": {"status": "possible"}}}):
                with mock.patch.object(router, "_load_state", return_value=state), \
                        self.assertRaises(sandbox.AgentSandboxError):
                    sandbox.runtime_sandbox_argv(inventory, claude_metadata_only=True)
            with mock.patch.object(router, "_load_state", return_value={}):
                self.assertIn(sandbox._CLAUDE_HEADLESS_SETTINGS_LAUNCH_SOURCE,
                              sandbox.runtime_sandbox_argv(inventory, claude_metadata_only=True))

    def test_metadata_only_exception_is_fixed_initialize_command(self):
        import grabowski_agent_sandbox as sandbox
        expected = [str(sandbox.CLAUDE_SANDBOX_EXECUTABLE), "-p", "--safe-mode",
                    "--strict-mcp-config", "--tools=", "--permission-mode", "plan",
                    "--no-session-persistence", "--model", "opus", "--input-format",
                    "stream-json", "--output-format", "stream-json", "--verbose"]
        with mock.patch.object(sandbox, "require_bwrap", return_value=Path("/bin/bwrap")), \
                mock.patch.object(sandbox, "claude_headless_settings_path", return_value=None):
            args = ["/bin/bwrap", "--", *expected]
            self.assertEqual(sandbox.runtime_sandbox_argv(args, claude_metadata_only=True), args)
            with self.assertRaises(sandbox.AgentSandboxError):
                sandbox.runtime_sandbox_argv(args + ["unexpected prompt"], claude_metadata_only=True)

    def test_only_first_party_status_and_exact_review_binding_project_owner_evidence(self):
        catalog = {"quota_pools": {"claude-pro": {"usage_credits_off": {"account_sha256": "b" * 64}}}}
        native = {"loggedIn": True, "authMethod": "oauth_token", "apiProvider": "firstParty"}
        def observe(value, binding="a" * 64):
            return cli._claude_observed_auth({"ok": True, "stdout": json.dumps(value)},
                                             catalog, review_binding=binding)
        with mock.patch.object(cli, "claude_dedicated_cost_binding", return_value="a" * 64):
            result = observe(native)
            self.assertEqual(result["dedicated_owner_cost_binding_sha256"], "a" * 64)
            self.assertIsNone(result["subscription_type"])
            self.assertFalse(result["usage_credits_off_confirmed"])
            for other, binding in ((native, None), (native, "c" * 64),
                                   ({**native, "apiProvider": "bedrock"}, "a" * 64),
                                   ({**native, "orgId": "different"}, "a" * 64),
                                   ({**native, "subscriptionType": "team"}, "a" * 64)):
                self.assertNotIn("dedicated_owner_cost_binding_sha256", observe(other, binding))



if __name__ == "__main__":
    unittest.main()
