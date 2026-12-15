"""Synthetic app-server regression tests: no real credentials or provider calls."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import pathlib
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import grabowski_codex_preflight as preflight


FAKE_APP_SERVER = r"""
import json
import sys
import time
mode = sys.argv[1]
methods = []
for line in sys.stdin:
    try:
        request = json.loads(line)
    except ValueError:
        sys.exit(3)
    method = request["method"]
    if "id" not in request:
        if method != "initialized":
            sys.exit(4)
        continue
    methods.append(method)
    if method not in {"initialize", "account/read", "account/rateLimits/read", "model/list"}:
        sys.exit(5)
    if mode == "timeout" and method == "account/read":
        time.sleep(5)
    if mode == "partial" and method == "account/read":
        sys.stdout.write('{"jsonrpc":')
        sys.stdout.flush()
        time.sleep(5)
    if mode == "abort" and method == "account/read":
        sys.exit(2)
    if mode in {"remote_notification", "semantic_notification", "config_warning"} and method == "initialize":
        event = {
            "remote_notification": "remoteControl/status/changed",
            "semantic_notification": "item/reasoning/textDelta",
            "config_warning": "configWarning",
        }[mode]
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "method": event, "params": {}}, separators=(",", ":")) + "\n")
        sys.stdout.flush()
    if mode == "malformed_notification" and method == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "method": {}, "params": {}}) + "\n")
        sys.stdout.flush()
    if mode == "mixed" and method == "initialize":
        sys.stdout.write("unexpected provider text\n")
        sys.stdout.flush()
    if mode == "large" and method == "initialize":
        sys.stdout.write("x" * 140000 + "\n")
        sys.stdout.flush()
    if mode == "refresh_forbidden" and method == "account/read" and request["params"].get("refreshToken") is not False:
        response = {"jsonrpc": "2.0", "id": request["id"], "error": {"code": 409, "message": "forced token refresh forbidden"}}
    elif mode == "revoked" and method == "account/read":
        response = {"jsonrpc": "2.0", "id": request["id"], "error": {"code": 401, "message": "token_revoked"}}
    elif mode in {"transient", "cached_model"} and method == "account/rateLimits/read":
        response = {"jsonrpc": "2.0", "id": request["id"], "error": {"code": -32000, "message": "network failed"}}
    elif mode == "model_error" and method == "model/list":
        response = {"jsonrpc": "2.0", "id": request["id"], "error": {"code": -32600, "message": "provider no longer allowed"}}
    elif method == "initialize":
        response = {"jsonrpc": "2.0", "id": request["id"], "result": {"userAgent": "codex-test", "serverInfo": {"version": "test"}}}
    elif method == "account/read":
        account = {"type": "apiKey"} if mode == "wrong_auth" else {"type": "chatgpt"}
        routing = {"chatgptAccountId": "changed-account" if mode == "changed_account" else "expected-account"}
        if mode == "no_workspace":
            routing = None
        response = {"jsonrpc": "2.0", "id": request["id"], "result": {
            "account": account, "requiresOpenaiAuth": True, "workspaceRouting": routing,
        }}
    elif method == "account/rateLimits/read":
        response = {"jsonrpc": "2.0", "id": request["id"], "result": {
            "accountId": "other-account" if mode == "wrong_credential" else ("changed-account" if mode == "changed_account" else "expected-account"),
            "ordinaryUsageAllowed": False if mode in {"quota_denied", "quota_exhausted", "wrong_workspace_exhausted", "malformed_quota", "stale_quota"} else True,
            "rateLimits": {},
        }}
        usage = response["result"]
        if mode == "usage_missing":
            usage.pop("ordinaryUsageAllowed")
        elif mode == "usage_wrong_type":
            usage["ordinaryUsageAllowed"] = 1
        elif mode == "limits_wrong_type":
            usage["rateLimits"] = []
        elif mode in {"quota_exhausted", "wrong_workspace_exhausted", "malformed_quota", "stale_quota"}:
            limit = {"limitId": "codex", "primary": {"usedPercent": 0, "resetsAt": int(time.time())+600,
                "windowDurationMins": 300}, "secondary": {"usedPercent": 100, "resetsAt": int(time.time())+3600,
                "windowDurationMins": 10080}}
            if mode == "wrong_workspace_exhausted":
                usage["accountId"] = "other-account"
            elif mode == "malformed_quota":
                limit["secondary"]["usedPercent"] = "100"
            elif mode == "stale_quota":
                limit["secondary"]["resetsAt"] = 1
            usage["rateLimits"] = limit
            usage["rateLimitsByLimitId"] = {"codex": limit}
    elif method == "model/list":
        item = {"id": "gpt-5.6-sol", "model": "gpt-5.6-sol", "hidden": False,
            "supportedReasoningEfforts": [{"reasoningEffort": "high"}]}
        if mode == "wrong_model":
            item["model"] = "gpt-5.6-luna"
        if mode == "hidden":
            item["hidden"] = True
        if mode == "wrong_effort":
            item["supportedReasoningEfforts"] = [{"reasoningEffort": "low"}]
        if mode in {"spark_visible", "spark_hidden", "spark_duplicate"}:
            if request["params"].get("includeHidden") is not True:
                sys.exit(7)
            item = {"id": "gpt-5.3-codex-spark", "model": "gpt-5.3-codex-spark",
                    "displayName": "GPT-5.3-Codex-Spark",
                    "hidden": mode == "spark_hidden",
                    "supportedReasoningEfforts": [{"reasoningEffort": "low"}]}
            data = [item, dict(item, hidden=True)] if mode == "spark_duplicate" else [item]
        elif mode == "no_model":
            data = []
        elif mode == "duplicate_model":
            data = [item, item]
        else:
            data = [item]
        response = {"jsonrpc": "2.0", "id": request["id"], "result": {
            "data": data, "nextCursor": None,
        }}
    else:
        sys.exit(6)
    if mode == "boolean_rpc_id" and method == "initialize":
        response["id"] = True
    if mode == "float_rpc_id" and method == "model/list":
        response["id"] = float(request["id"])
    if mode == "unversioned":
        response.pop("jsonrpc", None)
    if mode == "trailing_semantic" and method == "model/list":
        tail = json.dumps({"jsonrpc": "2.0", "method": "item/reasoning/textDelta", "params": {}})
        sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n" + tail + "\n")
        sys.stdout.flush()
        continue
    sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    if method == "model/list" and mode in {"trailing_delayed", "trailing_allowed_delayed"}:
        time.sleep(0.06)
        event = "item/reasoning/textDelta" if mode == "trailing_delayed" else "remoteControl/status/changed"
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "method": event, "params": {}}) + "\n")
        sys.stdout.flush()
    if method == "account/read" and mode == "account_changed_after_auth":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "method": "account/updated", "params": {}}) + "\n")
        sys.stdout.flush()
    if method == "model/list" and mode == "account_changed_after_model":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "method": "account/updated", "params": {}}) + "\n")
        sys.stdout.flush()
    if method == "model/list" and mode == "exit_nonzero_after_reply":
        sys.exit(2)
    if method == "model/list" and mode == "hold_open_after_reply":
        time.sleep(5)
"""


class CodexPreflightProtocolTests(unittest.TestCase):
    def probe(self, mode="valid", timeout=3):
        return preflight._check_protocol(
            [sys.executable, "-u", "-c", FAKE_APP_SERVER, mode],
            model="gpt-5.6-sol",
            effort="high",
            deadline_seconds=timeout,
        )

    def assert_denied(self, mode, expected=None, timeout=3):
        with self.assertRaises(preflight.CodexPreflightDenied) as caught:
            self.probe(mode, timeout)
        if expected is not None:
            self.assertEqual(expected, caught.exception.code)

    def test_metadata_happy_path_never_invokes_model_thread(self):
        result = self.probe()
        self.assertEqual("metadata_accepted", result["status"])
        self.assertEqual("gpt-5.6-sol", result["model"])
        self.assertTrue(result["no_thread_request_sent"])
        self.assertIn("later_remote_model_inference_success", result["does_not_establish"])

    def inventory(self, mode="valid", cache=None):
        return preflight._check_protocol(
            [sys.executable, "-u", "-c", FAKE_APP_SERVER, mode],
            model=None, effort=None, deadline_seconds=3, cached_inventory=cache,
        )

    def test_routine_inventory_reuses_only_authenticated_same_workspace_and_original_time(self):
        first = self.inventory()
        self.assertFalse(first["inventory_reused"])
        self.assertEqual(preflight.codex_account_binding("expected-account"),
                         first["account_binding_sha256"])
        # The fake server rejects model/list. Success therefore requires that
        # only account and remote usage were checked again.
        cached = self.inventory("model_error", first)
        self.assertTrue(cached["inventory_reused"])
        self.assertEqual(first["inventory_observed_at"], cached["inventory_observed_at"])
        self.assertEqual(first["models"], cached["models"])
        self.assertTrue(cached["remote_usage_authenticated"])
        changed = self.inventory("changed_account", cached)
        self.assertFalse(changed["inventory_reused"])
        self.assertNotEqual(first["account_binding_sha256"], changed["account_binding_sha256"])
        for mode in ("revoked", "wrong_credential", "quota_denied", "cached_model"):
            with self.subTest(mode=mode), self.assertRaises(preflight.CodexPreflightDenied):
                self.inventory(mode, first)

    def test_routine_spark_inventory_never_authorizes_hidden_or_duplicate_models(self):
        visible = self.inventory("spark_visible")
        self.assertTrue(visible["spark_model_verified"])
        self.assertEqual(["low"], visible["models"]["gpt-5.3-codex-spark"])
        hidden = self.inventory("spark_hidden")
        self.assertFalse(hidden["spark_model_verified"])
        self.assertNotIn("gpt-5.3-codex-spark", hidden["models"])
        duplicate = self.inventory("spark_duplicate")
        self.assertFalse(duplicate["spark_model_verified"])

    def test_exhausted_main_quota_preserves_only_authenticated_metadata(self):
        first = self.inventory("spark_visible")
        with self.assertRaises(preflight.CodexPreflightDenied) as caught:
            self.inventory("quota_exhausted", first)
        denial = caught.exception
        self.assertEqual("remote_quota_exhausted", denial.code)
        self.assertEqual("usage", denial.phase)
        self.assertEqual(first["inventory_observed_at"], denial.inventory_observation["inventory_observed_at"])
        self.assertTrue(denial.inventory_observation["inventory_reused"])
        self.assertTrue(denial.inventory_observation["spark_model_verified"])
        with self.assertRaises(preflight.CodexPreflightDenied) as caught:
            self.inventory("quota_exhausted")
        self.assertEqual("remote_quota_exhausted", caught.exception.code)
        self.assertFalse(caught.exception.inventory_observation["inventory_reused"])
        for mode in ("wrong_workspace_exhausted", "malformed_quota", "stale_quota", "quota_denied"):
            with self.subTest(mode=mode), self.assertRaises(preflight.CodexPreflightDenied) as caught:
                self.inventory(mode, first)
            self.assertIsNone(caught.exception.inventory_observation)
        with self.assertRaises(preflight.CodexPreflightDenied) as caught:
            preflight._check_protocol(
                [sys.executable, "-u", "-c", FAKE_APP_SERVER, "quota_exhausted"],
                model="gpt-5.6-sol", effort="high", deadline_seconds=3,
                cached_inventory=first,
            )
        self.assertEqual("remote_quota_exhausted", caught.exception.code)
        self.assertIsNone(caught.exception.inventory_observation)

    def test_inventory_expires_and_exact_execution_never_uses_cached_model_identity(self):
        first = self.inventory()
        old = dict(first, inventory_observed_at=(
            datetime.now(timezone.utc) - timedelta(hours=12)
        ).isoformat())
        with self.assertRaises(preflight.CodexPreflightDenied):
            self.inventory("model_error", old)
        with self.assertRaises(preflight.CodexPreflightDenied):
            preflight._check_protocol(
                [sys.executable, "-u", "-c", FAKE_APP_SERVER, "model_error"],
                model="gpt-5.6-sol", effort="high", deadline_seconds=3,
                cached_inventory=first,
            )

    def test_inventory_cadence_uses_original_observation_not_poll_time(self):
        start = datetime(2026, 12, 14, tzinfo=timezone.utc)
        binding = preflight.codex_account_binding("expected-account")
        cache = {}
        observations = []
        for tick in range(48):
            now = start + timedelta(minutes=30 * tick)
            if not preflight.reusable_model_inventory(cache, binding, now=now):
                observations.append(tick)
                cache = {
                    "status": "observed", "models": {"gpt-5.6-sol": ["high"]},
                    "account_binding_sha256": binding,
                    "inventory_observed_at": now.isoformat(),
                }
        self.assertEqual([0, 24], observations)
        self.assertFalse(preflight.reusable_model_inventory(cache, binding, now=start))
        self.assertFalse(preflight.reusable_model_inventory(
            dict(cache, models={"gpt-5.6-sol": ["bogus"]}), binding,
            now=start + timedelta(hours=12),
        ))

    def test_inventory_defers_when_existing_reviewer_auth_lock_is_held(self):
        import fcntl
        import tempfile
        from types import SimpleNamespace
        from grabowski_agent_sandbox import CODEX_SANDBOX_CONFIG_DIR

        with tempfile.TemporaryDirectory() as directory:
            auth = pathlib.Path(directory) / "auth.json"
            auth.touch(mode=0o600)
            prepared = SimpleNamespace(extra_read_write=((auth, CODEX_SANDBOX_CONFIG_DIR / "auth.json"),))
            self.assertFalse(preflight._inventory_auth_lock_busy(prepared))
            with (auth.parent / ".auth.lock").open("rb+") as held:
                fcntl.flock(held, fcntl.LOCK_EX)
                self.assertTrue(preflight._inventory_auth_lock_busy(prepared))
                with mock.patch("grabowski_agent_sandbox.prepare_external_agent_command",
                                return_value=prepared), mock.patch.object(
                                    preflight, "_check_protocol"
                                ) as rpc:
                    with self.assertRaises(preflight.CodexPreflightDenied) as caught:
                        preflight.observe_codex_model_inventory()
                    self.assertEqual("reviewer_auth_busy", caught.exception.code)
                    rpc.assert_not_called()
            self.assertFalse(preflight._inventory_auth_lock_busy(prepared))

    def test_inventory_contains_exact_visible_model_and_efforts_without_inference(self):
        result = self.inventory()
        self.assertEqual("metadata_accepted", result["status"])
        self.assertEqual({"gpt-5.6-sol": ["high"]}, result["models"])
        self.assertTrue(result["remote_usage_authenticated"])
        self.assertTrue(result["no_thread_request_sent"])
        self.assertEqual({"gpt-5.6-sol": ["low"]}, self.inventory("wrong_effort")["models"])
        for mode in ("hidden", "wrong_model", "no_model"):
            self.assertEqual({}, self.inventory(mode)["models"])

    def test_inventory_does_not_accept_cached_or_incomplete_provider_evidence(self):
        for mode in ("revoked", "cached_model", "wrong_credential", "quota_denied",
                     "duplicate_model", "account_changed_after_model", "trailing_semantic"):
            with self.subTest(mode=mode), self.assertRaises(preflight.CodexPreflightDenied):
                self.inventory(mode)

    def test_authoritative_unversioned_json_rpc_reply(self):
        self.assertEqual("metadata_accepted", self.probe("unversioned")["status"])

    def test_json_rpc_reply_id_requires_integer_type_not_boolean_or_float(self):
        self.assert_denied("boolean_rpc_id", "invalid_rpc_reply")
        self.assert_denied("float_rpc_id", "invalid_rpc_reply")

    def test_real_app_server_remote_control_status_notification_is_nonsemantic(self):
        self.assertEqual("metadata_accepted", self.probe("remote_notification")["status"])

    def test_codex_config_warning_is_nonsemantic_metadata_notification(self):
        self.assertEqual("metadata_accepted", self.probe("config_warning")["status"])

    def test_unsolicited_semantic_notification_remains_forbidden(self):
        self.assert_denied("semantic_notification", "unexpected_notification")

    def test_unhashable_notification_method_denied_not_exception(self):
        self.assert_denied("malformed_notification", "unexpected_notification")

    def test_trailing_semantic_output_after_model_list_denied(self):
        self.assert_denied("trailing_semantic", "unexpected_trailing_output")

    def test_delayed_trailing_semantic_event_is_denied_before_metadata_acceptance(self):
        self.assert_denied("trailing_delayed", "unexpected_trailing_output")

    def test_appserver_that_never_closes_after_stdin_eof_is_denied(self):
        self.assert_denied("hold_open_after_reply", "timeout", timeout=1)

    def test_late_allowed_status_notification_is_drained_before_acceptance(self):
        self.assertEqual("metadata_accepted", self.probe("trailing_allowed_delayed")["status"])

    def test_exit_nonzero_after_complete_model_list_fails_closed(self):
        self.assert_denied("exit_nonzero_after_reply", "transport_closed")

    def test_account_update_after_identity_snapshot_rejects_admission(self):
        self.assert_denied("account_changed_after_auth", "unexpected_notification")
        self.assert_denied("account_changed_after_model", "unexpected_trailing_output")

    def test_successful_preflight_does_not_kill_reaped_process_group(self):
        with mock.patch.object(
            preflight.os, "killpg",
            side_effect=AssertionError("reaped PGID must never be targeted"),
        ) as signal_group:
            self.assertEqual("metadata_accepted", self.probe()["status"])
        signal_group.assert_not_called()

    def test_killpg_permission_failure_does_not_skip_cleanup(self):
        # Trigger an actual preflight timeout, where the leader still exists,
        # rather than a success path that must never signal a reaped PGID.
        with mock.patch.object(
            preflight.os, "killpg", side_effect=PermissionError("synthetic deny"),
        ) as blocked:
            self.assert_denied("timeout", "timeout", timeout=1)
        blocked.assert_called_once()

    def test_preflight_never_forces_shared_auth_refresh(self):
        self.assertEqual("metadata_accepted", self.probe("refresh_forbidden")["status"])

    def test_revoked_token_blocks(self):
        for operation in (self.probe, self.inventory):
            with self.subTest(operation=operation.__name__), self.assertRaises(preflight.CodexPreflightDenied) as caught:
                operation("revoked")
            self.assertEqual("invalid_rpc_reply", caught.exception.code)
            self.assertEqual("account", caught.exception.phase)
            self.assertEqual(401, caught.exception.rpc_error_code)
            self.assertEqual("credential_rejected", caught.exception.rpc_error_kind)
            self.assertNotIn("token_revoked", str(caught.exception))

    def test_rpc_error_projection_does_not_conflate_workspace_and_auth_failures(self):
        for message, code, expected in (
            ("failed to load workspace requirements: sensitive-marker", -32603, "workspace_requirements_failed"),
            ("workspace routing discovery failed", -32603, "workspace_routing_failed"),
            ("workspace routing discovery timed out", -32603, "workspace_routing_timeout"),
            ("duplicate workspace in routing discovery", -32603, "workspace_routing_ambiguous"),
            ("unknown internal error", -32603, "unclassified"),
            ("unknown", 401, "provider_auth_rejected"),
            ("unknown", 429, "provider_rate_limited"),
        ):
            with self.subTest(expected=expected):
                self.assertEqual(expected, preflight._rpc_error_kind({"message": message, "code": code}))

    def test_transient_refresh_or_usage_failures_block(self):
        self.assert_denied("transient", "invalid_rpc_reply")

    def test_cached_model_cannot_override_failed_remote_usage(self):
        self.assert_denied("cached_model", "invalid_rpc_reply")

    def test_provider_no_longer_allows_model(self):
        self.assert_denied("model_error", "invalid_rpc_reply")

    def test_wrong_auth_and_workspace_identity_fail_closed(self):
        self.assert_denied("wrong_auth", "chatgpt_auth_unavailable")
        self.assert_denied("no_workspace", "workspace_identity_unavailable")
        self.assert_denied("wrong_credential", "credential_workspace_mismatch")

    def test_quota_denial_blocks(self):
        for mode, expected in (
            ("quota_denied", "remote_usage_denied"),
            ("quota_exhausted", "remote_quota_exhausted"),
            ("wrong_workspace_exhausted", "credential_workspace_mismatch"),
            ("malformed_quota", "remote_usage_denied"),
            ("stale_quota", "remote_usage_denied"),
            ("usage_missing", "remote_usage_unavailable"),
            ("usage_wrong_type", "remote_usage_unavailable"),
            ("limits_wrong_type", "remote_usage_unavailable"),
        ):
            with self.subTest(mode=mode), mock.patch.object(
                preflight._Rpc, "call", autospec=True, side_effect=preflight._Rpc.call
            ) as calls:
                with self.assertRaises(preflight.CodexPreflightDenied) as caught:
                    self.probe(mode)
                self.assertEqual(expected, caught.exception.code)
                self.assertEqual("usage", caught.exception.phase)
                self.assertEqual(["initialize", "account/read", "account/rateLimits/read"],
                                 [call.args[2] for call in calls.call_args_list])
                diagnostic = caught.exception.quota_diagnostic
                if mode == "quota_exhausted":
                    self.assertEqual(100, diagnostic["used_percent"])
                    self.assertEqual(10080, diagnostic["window_minutes"])
                    self.assertGreater(diagnostic["reset_at_unix"], 0)
                    self.assertEqual({"used_percent", "window_minutes", "reset_at_unix"}, set(diagnostic))
                else:
                    self.assertIsNone(diagnostic)

    def test_exact_model_and_effort_match_or_block(self):
        self.assert_denied("wrong_model", "model_identity_mismatch")
        self.assert_denied("hidden", "model_identity_mismatch")
        self.assert_denied("wrong_effort", "model_effort_unavailable")
        self.assert_denied("no_model", "exact_model_unavailable")
        self.assert_denied("duplicate_model", "model_identity_mismatch")

    def test_malformed_mixed_output_denied(self):
        self.assert_denied("mixed", "malformed_output")
        self.assert_denied("large", "oversized_or_mixed_output")

    def test_timeout_partial_and_aborted_preflight(self):
        self.assert_denied("timeout", "timeout", timeout=1)
        self.assert_denied("partial", "timeout", timeout=1)
        self.assert_denied("abort", "transport_closed")

    def test_unapproved_rpc_method_denied_locally(self):
        process = mock.Mock()
        with self.assertRaises(preflight.CodexPreflightDenied) as caught:
            preflight._Rpc(process, 12345.0).call(1, "thread/start", {})
        self.assertEqual("unapproved_method", caught.exception.code)


class CodexPreflightBindingTests(unittest.TestCase):
    command = [
        "codex", "--model", "gpt-5.6-sol", "-c",
        'model_reasoning_effort="high"', "--sandbox", "read-only",
        "--ask-for-approval", "never", "Read-only review",
    ]
    route = {
        "provider_family": "openai",
        "model": "gpt-5.6-sol",
        "argv_prefix_sha256": hashlib.sha256(json.dumps(
            command[:-1], ensure_ascii=False, sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")).hexdigest(),
    }

    def test_non_codex_provider_skipped(self):
        self.assertIsNone(preflight.require_codex_review_preflight(
            ["claude", "review"], {"provider_family": "anthropic", "model": "claude-opus-5.5"}
        ))
        # A path-qualified Codex must not skip the preflight when the
        # advertised provider-family is inconsistent with that executable.
        with self.assertRaises(preflight.CodexPreflightDenied) as caught:
            preflight.require_codex_review_preflight(
                ["/usr/local/bin/codex", *self.command[1:]],
                {"provider_family": "anthropic", "model": "claude-opus-5.5"},
            )
        self.assertEqual("not_codex", caught.exception.code)

    def test_codex_bound_route_cannot_skip_preflight_via_renamed_executable(self):
        with self.assertRaises(preflight.CodexPreflightDenied) as caught:
            preflight.require_codex_review_preflight(["/usr/bin/custom-codex-wrapper", "review"], self.route)
        self.assertEqual("not_codex", caught.exception.code)

    def test_catalogue_model_provider_and_effort_exact(self):
        self.assertEqual(("gpt-5.6-sol", "high"), preflight._exact_reviewer_model(self.command, self.route))
        for command, route, expected in (
            (self.command, {"provider_family": "other", "model": "gpt-5.6-sol"}, "provider_mismatch"),
            (self.command, {"provider_family": "openai", "model": "gpt-6-astra"}, "model_identity_mismatch"),
            (["/tmp/rogue/codex", *self.command[1:]], self.route, "not_codex"),
            (["codex", "--model", "gpt-5.6-sol", "Read-only review"], self.route, "effort_identity_unavailable"),
            (["codex", "--model", "gpt-5.6-sol", "--model", "other", "-c",
              'model_reasoning_effort="high"', "review"], self.route, "model_identity_unavailable"),
        ):
            with self.subTest(expected=expected):
                with self.assertRaises(preflight.CodexPreflightDenied) as caught:
                    preflight._exact_reviewer_model(command, route)
                self.assertEqual(expected, caught.exception.code)

    def test_alternate_config_and_profile_overrides_are_denied(self):
        variants = [
            ["--config", "model_provider=evil"],
            ["--config=model_provider=evil"],
            ["-cmodel_reasoning_effort=low"],
            ["--profile", "other"],
            ["--profile=other"],
            ["-p", "other"],
            ["--oss"],
            ["-m", "gpt-5.6-luna"],
            ["-mgpt-5.6-luna"],
            ["-pevil"],
            ["--local-provider", "ollama"],
            ["--local-provider=ollama"],
            ["--model=gpt-5.6-luna"],
            ["-c", "model_provider=evil"],
        ]
        for extra in variants:
            with self.subTest(extra=extra):
                command = [*self.command[:-1], *extra, self.command[-1]]
                with self.assertRaises(preflight.CodexPreflightDenied) as caught:
                    preflight._exact_reviewer_model(command, self.route)
                self.assertEqual("unsupported_reviewer_config", caught.exception.code)

    def test_codex_subcommands_cannot_masquerade_as_review_prompt(self):
        for command in ("logout", "login", "exec", "app-server", "mcp-server",
                        "resume", "apply", "cloud", "sandbox"):
            with self.subTest(command=command):
                with self.assertRaises(preflight.CodexPreflightDenied) as caught:
                    preflight._exact_reviewer_model(
                        [*self.command[:-1], command], self.route,
                    )
                self.assertEqual("unsupported_reviewer_config", caught.exception.code)

    def test_override_as_trailing_argv_is_denied_not_treated_as_prompt(self):
        for option in ("--oss", "--profile=evil", "--config=model_provider=evil",
                       "-cmodel_provider=evil", "--model=other", "-pevil", "-mfoo"):
            with self.subTest(option=option):
                with self.assertRaises(preflight.CodexPreflightDenied) as caught:
                    preflight._exact_reviewer_model([*self.command, option], self.route)
                self.assertEqual("unsupported_reviewer_config", caught.exception.code)

    def test_missing_or_different_catalogue_prefix_is_denied(self):
        changed = [*self.command[:-1], "--sandbox", "workspace-write", self.command[-1]]
        with self.assertRaises(preflight.CodexPreflightDenied) as caught:
            preflight._exact_reviewer_model(changed, self.route)
        self.assertEqual("route_identity_mismatch", caught.exception.code)
        with self.assertRaises(preflight.CodexPreflightDenied) as caught:
            preflight._exact_reviewer_model(self.command, {"provider_family": "openai", "model": "gpt-5.6-sol"})
        self.assertEqual("route_identity_unavailable", caught.exception.code)

    def test_effort_key_whitespace_is_normalized_and_revalidated(self):
        original = list(self.command)
        pos = original.index("model_reasoning_effort=\"high\"")
        original[pos] = 'model_reasoning_effort = "low"'
        # Whitespace-normalized effort may never masquerade as catalogue high.
        with self.assertRaises(preflight.CodexPreflightDenied) as caught:
            preflight._exact_reviewer_model(original, self.route)
        self.assertEqual("route_identity_mismatch", caught.exception.code)

    def test_owner_dedicated_sandbox_binding_and_no_direct_provider_argv(self):
        from grabowski_agent_sandbox import PreparedSandboxCommand, BWRAP
        fake = PreparedSandboxCommand(
            command=("authenticated-launch", "app-server"),
            extra_read_only=((pathlib.Path("/usr/bin/true"), pathlib.Path("/opt/codex")),),
            extra_read_write=((pathlib.Path("/tmp/auth"), pathlib.Path("/tmp/.codex/auth.json")),),
            extra_directories=(pathlib.Path("/tmp/.codex"),),
        )
        with mock.patch("grabowski_agent_sandbox.prepare_external_agent_command", return_value=fake) as prepare, \
             mock.patch("grabowski_agent_sandbox.minimal_sandbox_argv", return_value=[
                 str(BWRAP), "--unshare-pid", "--die-with-parent",
                 "--", "authenticated-launch",
             ]) as sandbox, \
             mock.patch("grabowski_agent_sandbox.runtime_sandbox_argv", side_effect=lambda x: x), \
             mock.patch.object(preflight, "_check_protocol", return_value={"status": "metadata_accepted"}) as rpc:
            self.assertEqual(
                {"status": "metadata_accepted"},
                preflight.require_codex_review_preflight(self.command, self.route),
            )
        self.assertEqual(["codex", "--model", "gpt-5.6-sol", "app-server"], prepare.call_args.args[0])
        self.assertFalse(sandbox.call_args.kwargs["workspace_writable"])
        self.assertEqual(fake.extra_read_write, sandbox.call_args.kwargs["extra_read_write"])
        self.assertEqual(
            [str(BWRAP), "--unshare-pid", "--die-with-parent",
             "--", "authenticated-launch"],
            rpc.call_args.args[0],
        )

    def test_missing_pid_namespace_refuses_preflight_before_provider_start(self):
        from grabowski_agent_sandbox import PreparedSandboxCommand, BWRAP
        fake = PreparedSandboxCommand(
            command=("authenticated-launch", "app-server"),
            extra_read_only=(), extra_read_write=(), extra_directories=(),
        )
        with mock.patch(
            "grabowski_agent_sandbox.prepare_external_agent_command",
            return_value=fake,
        ), mock.patch(
            "grabowski_agent_sandbox.minimal_sandbox_argv",
            return_value=[str(BWRAP), "--die-with-parent", "--", "authenticated-launch"],
        ), mock.patch(
            "grabowski_agent_sandbox.runtime_sandbox_argv",
            side_effect=lambda x: x,
        ), mock.patch.object(preflight, "_check_protocol") as called:
            with self.assertRaises(preflight.CodexPreflightDenied) as caught:
                preflight.require_codex_review_preflight(self.command, self.route)
        self.assertEqual("sandbox_unavailable", caught.exception.code)
        called.assert_not_called()

    def test_pid_flags_after_sandbox_separator_or_non_bwrap_wrapper_are_denied(self):
        from grabowski_agent_sandbox import PreparedSandboxCommand, BWRAP
        fake = PreparedSandboxCommand(
            command=("authenticated-launch", "app-server"),
            extra_read_only=(), extra_read_write=(), extra_directories=(),
        )
        variants = (
            [str(BWRAP), "--", "authenticated-launch",
             "--unshare-pid", "--die-with-parent"],
            ["/tmp/not-bwrap", "--unshare-pid", "--die-with-parent",
             "--", "authenticated-launch"],
        )
        for fake_argv in variants:
            with self.subTest(fake_argv=fake_argv):
                with mock.patch(
                    "grabowski_agent_sandbox.prepare_external_agent_command",
                    return_value=fake,
                ), mock.patch(
                    "grabowski_agent_sandbox.minimal_sandbox_argv",
                    return_value=fake_argv,
                ), mock.patch(
                    "grabowski_agent_sandbox.runtime_sandbox_argv",
                    side_effect=lambda x: x,
                ), mock.patch.object(preflight, "_check_protocol") as called:
                    with self.assertRaises(preflight.CodexPreflightDenied) as caught:
                        preflight.require_codex_review_preflight(self.command, self.route)
                self.assertEqual("sandbox_unavailable", caught.exception.code)
                called.assert_not_called()

    def test_missing_private_auth_fails_closed_without_host_login(self):
        from grabowski_agent_sandbox import AgentSandboxError
        with mock.patch("grabowski_agent_sandbox.prepare_external_agent_command", side_effect=AgentSandboxError("private auth missing")):
            with self.assertRaises(preflight.CodexPreflightDenied) as caught:
                preflight.require_codex_review_preflight(self.command, self.route)
        self.assertEqual("sandbox_unavailable", caught.exception.code)

    def test_unexpected_sandbox_api_type_error_is_still_auditable_denial(self):
        with mock.patch("grabowski_agent_sandbox.prepare_external_agent_command", side_effect=TypeError("untrusted output")):
            with self.assertRaises(preflight.CodexPreflightDenied) as caught:
                preflight.require_codex_review_preflight(self.command, self.route)
        self.assertEqual("sandbox_unavailable", caught.exception.code)


class CodexPreflightAdmissionTests(unittest.TestCase):
    """A failed credential/model preflight never registers an immutable review job."""

    def test_denial_is_audited_without_creating_job_directory(self):
        import tempfile
        from test_operator_contract import _load_operator_module
        operator = _load_operator_module()
        binding = {
            "schema_version": 1, "kind": "grabowski_decision_review_binding",
            "repo": "heimgewebe/grabowski", "pr": 1590,
            "head_sha": "a" * 40, "base_sha": "b" * 40,
            "diff_sha256": "c" * 64, "slot": "independent-codex",
        }
        args = ["python", "-I", "-m", "grabowski_agent_role",
                "--role", "review", "--", *CodexPreflightBindingTests.command]
        with tempfile.TemporaryDirectory() as temporary:
            jobs = pathlib.Path(temporary) / "jobs"
            jobs.mkdir()
            with mock.patch.object(operator, "_jobs_root", return_value=jobs), \
                 mock.patch.object(operator, "_validate_argv", return_value=args), \
                 mock.patch.object(operator, "_cleanup_stale_job_metadata_temps", return_value=[]), \
                 mock.patch.object(operator, "_job_directory", side_effect=AssertionError("job registered")) as created, \
                 mock.patch.object(operator, "_append_effect_audit", return_value="d"*64) as audit, \
                 mock.patch.object(operator.decision_reviews, "bind_job_review_role_argv", return_value=args), \
                 mock.patch.object(operator.decision_reviews, "review_role_provenance", return_value={"review_route": CodexPreflightBindingTests.route}), \
                 mock.patch.object(operator.decision_reviews, "normalize_binding", return_value=binding), \
                 mock.patch.object(preflight, "require_codex_review_preflight",
                                   side_effect=preflight.CodexPreflightDenied("invalid_rpc_reply")):
                with self.assertRaisesRegex(ValueError, "prelaunch admission denied: invalid_rpc_reply"):
                    operator._start_job(args, cwd=temporary, runtime_seconds=60,
                                        decision_review_binding=binding)
            created.assert_not_called()
            self.assertFalse(list(jobs.iterdir()))
            receipt = audit.call_args.args[0]
            self.assertEqual("refused", receipt["decision"])
            self.assertFalse(receipt["job_directory_created"])
            self.assertFalse(receipt["provider_thread_request_sent"])
            self.assertEqual("invalid_rpc_reply", receipt["failure_classification"])


    def test_openai_bound_role_non_codex_argv_rejected_before_job_directory(self):
        import tempfile
        from test_operator_contract import _load_operator_module
        operator = _load_operator_module()
        binding = {
            "schema_version": 1, "kind": "grabowski_decision_review_binding",
            "repo": "heimgewebe/grabowski", "pr": 1616,
            "head_sha": "a" * 40, "base_sha": "b" * 40,
            "diff_sha256": "c" * 64, "slot": "independent-codex",
        }
        args = ["python", "-I", "-m", "grabowski_agent_role",
                "--role", "review", "--", "renamed-openai-client"]
        with tempfile.TemporaryDirectory() as directory:
            jobs = pathlib.Path(directory) / "jobs"
            jobs.mkdir()
            with mock.patch.object(operator, "_jobs_root", return_value=jobs), \
                 mock.patch.object(operator, "_validate_argv", return_value=args), \
                 mock.patch.object(operator, "_cleanup_stale_job_metadata_temps", return_value=[]), \
                 mock.patch.object(operator, "_job_directory", side_effect=AssertionError("registered")) as created, \
                 mock.patch.object(operator, "_append_effect_audit", return_value="d"*64) as audit, \
                 mock.patch.object(operator.decision_reviews, "bind_job_review_role_argv", return_value=args), \
                 mock.patch.object(operator.decision_reviews, "review_role_provenance", return_value={
                     "review_route": {"provider_family": "openai", "model": "gpt-5.6-sol"}
                 }), \
                 mock.patch.object(operator.decision_reviews, "normalize_binding", return_value=binding):
                with self.assertRaisesRegex(ValueError, "prelaunch admission denied: not_codex"):
                    operator._start_job(args, cwd=directory, runtime_seconds=60,
                                        decision_review_binding=binding)
            created.assert_not_called()
            self.assertEqual([], list(jobs.iterdir()))
            self.assertEqual("not_codex", audit.call_args.args[0]["failure_classification"])

    def test_head_or_workspace_drift_after_metadata_blocks_job(self):
        import tempfile
        from test_operator_contract import _load_operator_module
        operator = _load_operator_module()
        binding = {"schema_version": 1, "kind": "grabowski_decision_review_binding",
                   "repo": "heimgewebe/grabowski", "pr": 1590,
                   "head_sha": "a"*40, "base_sha": "b"*40,
                   "diff_sha256": "c"*64, "slot": "independent-codex"}
        args = ["python", "-I", "-m", "grabowski_agent_role",
                "--role", "review", "--", *CodexPreflightBindingTests.command]
        with tempfile.TemporaryDirectory() as temporary:
            jobs = pathlib.Path(temporary) / "jobs"
            jobs.mkdir()
            with mock.patch.object(operator, "_jobs_root", return_value=jobs), \
                 mock.patch.object(operator, "_validate_argv", return_value=args), \
                 mock.patch.object(operator, "_cleanup_stale_job_metadata_temps", return_value=[]), \
                 mock.patch.object(operator, "_job_directory", side_effect=AssertionError("registered")) as created, \
                 mock.patch.object(operator, "_append_effect_audit", return_value="d"*64) as audit, \
                 mock.patch.object(operator.decision_reviews, "bind_job_review_role_argv",
                                   side_effect=[args, ValueError("workspace SHA mismatch")]), \
                 mock.patch.object(operator.decision_reviews, "review_role_provenance", return_value={"review_route": CodexPreflightBindingTests.route}), \
                 mock.patch.object(operator.decision_reviews, "normalize_binding", return_value=binding), \
                 mock.patch.object(preflight, "require_codex_review_preflight",
                                   return_value={"status": "metadata_accepted", "model": "gpt-5.6-sol"}):
                with self.assertRaisesRegex(ValueError, "prelaunch admission denied: workspace_identity_drift"):
                    operator._start_job(args, cwd=temporary, runtime_seconds=60,
                                        decision_review_binding=binding)
            created.assert_not_called()
            self.assertFalse(list(jobs.iterdir()))
            self.assertEqual("workspace_identity_drift", audit.call_args.args[0]["failure_classification"])


    def test_codex_argv_cannot_skip_preflight_on_non_openai_route(self):
        import tempfile
        from test_operator_contract import _load_operator_module
        operator = _load_operator_module()
        binding = {
            "schema_version": 1, "kind": "grabowski_decision_review_binding",
            "repo": "heimgewebe/grabowski", "pr": 1616,
            "head_sha": "a" * 40, "base_sha": "b" * 40,
            "diff_sha256": "c" * 64, "slot": "independent-codex",
        }
        args = ["python", "-I", "-m", "grabowski_agent_role",
                "--role", "review", "--", *CodexPreflightBindingTests.command]
        with tempfile.TemporaryDirectory() as directory:
            jobs = pathlib.Path(directory) / "jobs"
            jobs.mkdir()
            with mock.patch.object(operator, "_jobs_root", return_value=jobs), \
                 mock.patch.object(operator, "_validate_argv", return_value=args), \
                 mock.patch.object(operator, "_cleanup_stale_job_metadata_temps", return_value=[]), \
                 mock.patch.object(operator, "_job_directory", side_effect=AssertionError("registered")) as created, \
                 mock.patch.object(operator, "_append_effect_audit", return_value="d" * 64) as audit, \
                 mock.patch.object(operator.decision_reviews, "bind_job_review_role_argv", return_value=args), \
                 mock.patch.object(operator.decision_reviews, "review_role_provenance", return_value={
                     "review_route": {"provider_family": "anthropic", "model": "gpt-5.6-sol"}
                 }), \
                 mock.patch.object(operator.decision_reviews, "normalize_binding", return_value=binding):
                with self.assertRaisesRegex(ValueError, "prelaunch admission denied: provider_mismatch"):
                    operator._start_job(
                        args, cwd=directory, runtime_seconds=60,
                        decision_review_binding=binding,
                    )
            created.assert_not_called()
            self.assertEqual([], list(jobs.iterdir()))
            self.assertEqual("provider_mismatch", audit.call_args.args[0]["failure_classification"])

class CodexPreflightRealBindingTests(unittest.TestCase):
    def test_real_catalogue_role_binding_is_idempotent_without_provider_call(self):
        import subprocess
        import tempfile
        import grabowski_agent_role as role
        import grabowski_decision_reviews as reviews

        with tempfile.TemporaryDirectory() as directory:
            repo = pathlib.Path(directory) / "repo"
            repo.mkdir()
            def git(*args):
                return subprocess.check_output(
                    ["git", "-C", str(repo), *args], timeout=15,
                    stderr=subprocess.STDOUT,
                ).decode().strip()
            git("init", "-q")
            (repo / "tracked.txt").write_text("before\n", encoding="utf-8")
            git("add", "tracked.txt")
            git("-c", "user.name=Tests", "-c", "user.email=tests@example.invalid",
                "commit", "-qm", "base")
            base = git("rev-parse", "HEAD")
            (repo / "tracked.txt").write_text("after\n", encoding="utf-8")
            git("add", "tracked.txt")
            git("-c", "user.name=Tests", "-c", "user.email=tests@example.invalid",
                "commit", "-qm", "candidate")
            head, fingerprint, dirty = role.current_binding(repo, base)
            self.assertFalse(dirty)
            jobs = pathlib.Path(directory) / "jobs"
            attempt = jobs / "grabowski-job-0123456789ab"
            attempt.mkdir(parents=True)
            binding = {
                "schema_version": 1,
                "kind": "grabowski_decision_bound_review",
                "repo": "heimgewebe/grabowski", "pr": 1616,
                "head_sha": head, "base_sha": base,
                "diff_sha256": "c" * 64,
                "slot": "independent-codex",
            }
            command = [
                *reviews.REVIEW_ROLE_LAUNCHER_PREFIX,
                "--role", "review",
                "--repository", str(repo),
                "--expected-head", head,
                "--expected-base-head", base,
                "--expected-diff-sha256", fingerprint,
                "--expected-dirty", "false",
                "--output", str(jobs / "temporary-result.json"),
                "--",
                *CodexPreflightBindingTests.command,
            ]
            first = reviews.bind_job_review_role_argv(
                command, binding, cwd=repo, attempt_directory=attempt,
            )
            second = reviews.bind_job_review_role_argv(
                first, binding, cwd=repo, attempt_directory=attempt,
            )
            self.assertEqual(first, second)
            self.assertEqual(
                str(attempt / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME),
                first[first.index("--output") + 1],
            )
            provenance = reviews.review_role_provenance(
                second, binding, cwd=repo, attempt_directory=attempt,
            )
            self.assertEqual("openai", provenance["review_route"]["provider_family"])
            # Independent positive evidence: the advertised prefix SHA came
            # from the immutable catalogue, not the caller's parsed argv.
            import grabowski_coding_agent_catalog_data as catalogue
            routes = json.loads(catalogue.CATALOG_JSON)["routes"]
            canon = next(row["argv_prefix"] for row in routes
                         if row.get("id") == "codex-sol-review-high")
            self.assertEqual(
                reviews.sha256_json(canon),
                provenance["review_route"]["argv_prefix_sha256"],
            )
            self.assertEqual(
                ("gpt-5.6-sol", "high"),
                preflight._exact_reviewer_model(
                    second[second.index("--") + 1:], provenance["review_route"],
                ),
            )
            command = CodexPreflightBindingTests.command
            changed = [*command[:-1], "--sandbox",
                       "workspace-write", command[-1]]
            with self.assertRaises(preflight.CodexPreflightDenied) as caught:
                preflight._exact_reviewer_model(changed, provenance["review_route"])
            self.assertEqual("route_identity_mismatch", caught.exception.code)
            # A real canonical role cannot be paired with a different CLI
            # executable or provider slot. No mocked provenance is involved.
            sep = second.index("--")
            for bad in (
                ["env", "codex", *command[1:]],
                ["codex-x86_64-unknown-linux-musl", *command[1:]],
                ["node", "/tmp/codex.js", *command[1:]],
                ["/usr/local/bin/codex", *command[1:]],
                ["cdx", *command[1:]],
            ):
                with self.subTest(bad=bad):
                    spoofed = [*second[:sep + 1], *bad]
                    self.assertIsNone(reviews.review_role_provenance(
                        spoofed, binding, cwd=repo, attempt_directory=attempt,
                    ))
                    with self.assertRaises(ValueError):
                        reviews.bind_job_review_role_argv(
                            spoofed, binding, cwd=repo, attempt_directory=attempt,
                        )
            wrong_provider = {**binding, "slot": "independent-claude"}
            with self.assertRaises(ValueError):
                reviews.bind_job_review_role_argv(
                    second, wrong_provider, cwd=repo, attempt_directory=attempt,
                )

if __name__ == "__main__":
    unittest.main()
