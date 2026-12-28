from __future__ import annotations

import asyncio
import json
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

import grabowski_coding_agent_router as router
import grabowski_coding_agent_router_cli as router_cli
import grabowski_grips as grips
import grabowski_mcp
import grabowski_session_delivery as delivery


RUN = "BUR-RUN-20261226T153255Z-222aeff453"
WORKER = "claude-cloud-worker"
SESSION = "session_01SQoZkYa9MmmiqQjK81wqDN"
OTHER = "session_" + "9" * 24
CLOUD = "claude-code-cloud"
BINDING = {"run_id": RUN, "worker_id": WORKER, "session_id": SESSION}
SENT = json.dumps({"ok": True, "session_id": SESSION, "url": "https://claude.ai/code/x"})
PROJECT_SESSION = "session_" + "a" * 24
REVIEW_SESSION = "session_" + "b" * 24
PROJECT = {"repo": "heimgewebe/manabrew", "role": "project-agent", "provider": CLOUD}
VALID_UNTIL = "2026-12-29T00:00:00Z"


class SessionDeliveryTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "state" / "session-delivery"
        self.now = "2026-12-28T13:00:00Z"
        self.run_state = {
            "run_id": RUN, "worker_id": WORKER, "state": "assigned", "task_id": "TASK-1",
        }
        self.cli = mock.Mock(return_value=subprocess.CompletedProcess([], 0, SENT, ""))
        self.audit: list[dict] = []
        self.cost = mock.Mock(return_value=None)
        for patcher in (
            mock.patch.object(delivery, "STATE_ROOT", self.root),
            mock.patch.object(delivery, "_now", side_effect=lambda: self.now),
            mock.patch.object(delivery.subprocess, "run", self.cli),
            mock.patch.object(delivery.operator.base, "_append_audit", self.audit.append),
            mock.patch.object(delivery.operator, "_safe_environment", return_value={}),
            mock.patch.object(router, "claude_message_cost_defect", self.cost),
            mock.patch.object(router_cli, "claude_executable", return_value="/opt/claude"),
            mock.patch(
                "grabowski_bureau_pickup.grabowski_bureau_pickup_status",
                side_effect=lambda run_id: {"coordination": {"run": dict(self.run_state)}},
            ),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def bind(self, connector: str = "primary", **changes: str) -> dict:
        request = {"action": "bind", **BINDING, "authorization": "Alex, 26.12."}
        return delivery.perform({**request, **changes}, connector_id=connector)

    def send(self, connector: str = "primary", **changes: str) -> dict:
        request = {"action": "send", **BINDING, "delivery_id": "d1", "message": "Weiter mit #327."}
        return delivery.perform({**request, **changes}, connector_id=connector)

    def sent_text(self) -> str:
        return self.cli.call_args.kwargs["input"]

    def confirmation(self) -> dict:
        return json.loads(self.sent_text().split("parameters=", 1)[1])

    def bind_project(self, session_id: str = PROJECT_SESSION, **project_changes: str) -> dict:
        return delivery.perform(
            {
                "action": "bind",
                "session_id": session_id,
                "authorization": "Owner instruction for ManaBrew FYI",
                "project": {**PROJECT, "valid_until": VALID_UNTIL, **project_changes},
            },
            connector_id="primary",
        )

    def resolve(self, connector_id: str = "primary", **changes: str) -> dict:
        return delivery.perform({"action": "resolve", **PROJECT, **changes}, connector_id=connector_id)

    def project_fyi(self, resolved: dict, **changes: str) -> dict:
        return {
            "action": "send",
            "session_id": resolved["session_id"],
            "binding_sha256": resolved["binding_sha256"],
            "delivery_id": "manabrew-fyi",
            "message": "FYI zu ManaBrew #418.",
            **changes,
        }

    def accept_cli_session(self, session_id: str) -> None:
        answer = json.dumps({"ok": True, "session_id": session_id})
        self.cli.return_value = subprocess.CompletedProcess([], 0, answer, "")

    def test_message_reaches_the_bound_session_once_and_is_confirmed(self) -> None:
        self.assertEqual("bound", self.bind()["state"])
        sent = self.send()

        self.assertEqual("sent", sent["state"])
        self.assertEqual(
            ["/opt/claude", "-p", "--cloud", SESSION, "--output-format", "json"],
            self.cli.call_args.args[0],
        )
        self.assertTrue(self.sent_text().startswith("Weiter mit #327."))
        self.assertIn("keine Freigabe des Nutzers", self.sent_text())

        confirmed = delivery.perform(
            {**self.confirmation(), "note": "Angekommen, beginne."}, connector_id=CLOUD,
        )
        self.assertEqual("confirmed", confirmed["state"])
        status = delivery.perform(
            {"action": "status", **BINDING, "delivery_id": "d1"}, connector_id="primary",
        )
        self.assertEqual(("confirmed", "Angekommen, beginne."), (status["state"], status["note"]))
        self.assertEqual(1, self.cli.call_count)

    def test_repeated_send_returns_the_record_without_a_second_message(self) -> None:
        self.bind()
        first = self.send()
        second = self.send()

        self.assertEqual((False, True), (first["replayed"], second["replayed"]))
        self.assertEqual(first["message_sha256"], second["message_sha256"])
        self.assertEqual(1, self.cli.call_count)
        for connector, change in (("primary", {"message": "Anderes"}), ("claude-code", {})):
            with self.assertRaisesRegex(delivery.SessionDeliveryError, "another message"):
                self.send(connector, **change)
        self.assertEqual(1, self.cli.call_count)

    def test_concurrent_sends_post_one_message(self) -> None:
        self.bind()
        barrier = threading.Barrier(4)
        results: list[dict] = []
        busy: list[str] = []

        def attempt(environment: dict) -> None:
            barrier.wait(5)

        self.cost.side_effect = attempt

        def run() -> None:
            try:
                results.append(self.send())
            except delivery.SessionDeliveryError as exc:
                busy.append(str(exc))

        threads = [threading.Thread(target=run) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)

        self.assertEqual(4, len(results) + len(busy))
        self.assertTrue(all("is running" in item for item in busy), busy)
        self.assertEqual(1, self.cli.call_count)
        self.assertEqual(1, sum(not item["replayed"] for item in results))
        self.cost.side_effect = None
        self.assertTrue(self.send()["replayed"])

    def test_timeout_stays_unknown_is_never_resent_and_can_still_be_confirmed(self) -> None:
        self.bind()
        self.cli.side_effect = subprocess.TimeoutExpired("claude", 30)

        self.assertEqual("outcome_unknown", self.send()["state"])
        self.assertEqual("outcome_unknown", self.send()["state"])
        self.assertEqual(1, self.cli.call_count)
        self.assertEqual(
            "confirmed", delivery.perform(self.confirmation(), connector_id=CLOUD)["state"]
        )

    def test_interrupted_send_stays_unknown_and_is_not_resent(self) -> None:
        self.bind()
        self.cli.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.send()
        self.cli.side_effect = None

        self.assertEqual("outcome_unknown", self.send()["state"])
        self.assertEqual(1, self.cli.call_count)

    def test_only_documented_refusals_prove_that_nothing_was_sent(self) -> None:
        self.bind()
        cases = (
            ("not_sent", 1, {"ok": False, "error": f"Session not found: {SESSION}"}),
            ("not_sent", 1, {"ok": False, "error":
                f"cloud session {SESSION} is archived and cannot accept new messages"}),
            ("outcome_unknown", 1, {"ok": False, "error": "connection reset"}),
            ("outcome_unknown", 0, {"ok": True, "session_id": OTHER}),
            ("outcome_unknown", 1, {"ok": True, "session_id": SESSION}),
            ("outcome_unknown", 0, None),
        )
        for index, (expected, code, answer) in enumerate(cases):
            with self.subTest(answer=answer):
                stdout = "no json" if answer is None else json.dumps(answer)
                self.cli.return_value = subprocess.CompletedProcess([], code, stdout, "")
                self.assertEqual(expected, self.send(delivery_id=f"case{index}")["state"])

    def test_the_shared_cloud_connector_cannot_choose_a_target(self) -> None:
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "operator connector"):
            self.bind(CLOUD)
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "not bound"):
            self.send()
        self.assertEqual("bound", self.bind()["state"])
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "operator connector"):
            delivery.perform({"action": "unbind", **BINDING}, connector_id=CLOUD)
        self.assertEqual("sent", self.send()["state"])

    def test_session_must_match_the_one_bureau_names(self) -> None:
        for system, identity, expected in (
            ("claude-code-cloud", OTHER, "another session"),
            ("cloud", f"cse_{OTHER[8:]}", "another session"),
            ("claude-code-cloud", None, "no readable session"),
            ("claude-code-cloud", "unknown", "no readable session"),
        ):
            with self.subTest(identity=identity):
                self.run_state.update(external_system=system, external_id=identity)
                with self.assertRaisesRegex(delivery.SessionDeliveryError, expected):
                    self.bind()
        for system, identity in (
            ("claude-code-cloud", SESSION), ("claude-code-cloud", f"cse_{SESSION[8:]}"),
            ("github-pr", "heimgewebe/grabowski#2138"),
        ):
            with self.subTest(identity=identity):
                self.run_state.update(external_system=system, external_id=identity)
                self.assertEqual("bound", self.bind()["state"])
        self.run_state.update(external_system="claude-code-cloud", external_id=OTHER)
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "another session"):
            self.send()
        self.cli.assert_not_called()

    def test_wrong_target_can_be_withdrawn_and_corrected(self) -> None:
        self.bind(session_id=OTHER)
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "do not match"):
            self.bind()
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "do not match"):
            self.send()
        delivery.perform(
            {"action": "unbind", **BINDING, "session_id": OTHER}, connector_id="primary"
        )
        self.assertEqual("bound", self.bind()["state"])
        self.assertEqual("sent", self.send()["state"])
        self.assertEqual(1, len(list(self.root.rglob("binding.withdrawn-*.json"))))

    def test_withdrawal_during_the_checks_stops_the_message(self) -> None:
        self.bind()
        unbind = {"action": "unbind", **BINDING}
        self.cost.side_effect = lambda environment: (
            delivery.perform(unbind, connector_id="primary"), None
        )[1]
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "not bound"):
            self.send()
        self.cli.assert_not_called()

    def test_run_that_ends_during_the_cost_check_stops_the_message(self) -> None:
        self.bind()
        self.cost.side_effect = lambda environment: self.run_state.update(state="succeeded")
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "no longer open"):
            self.send()
        self.cli.assert_not_called()

    def test_target_cannot_change_while_the_message_leaves(self) -> None:
        self.bind()
        refused: list[str] = []

        def leave(*args: object, **kwargs: object) -> subprocess.CompletedProcess:
            for request in (
                {"action": "unbind", **BINDING},
                {"action": "bind", **BINDING, "authorization": "neu"},
            ):
                with self.assertRaisesRegex(delivery.SessionDeliveryError, "is running"):
                    delivery.perform(request, connector_id="primary")
                refused.append(request["action"])
            return subprocess.CompletedProcess([], 0, SENT, "")

        self.cli.side_effect = leave
        self.assertEqual("sent", self.send()["state"])
        self.assertEqual(["unbind", "bind"], refused)
        delivery.perform({"action": "unbind", **BINDING}, connector_id="primary")

    def test_delivery_stays_readable_but_not_repeatable_after_withdrawal(self) -> None:
        self.bind()
        self.send()
        delivery.perform({"action": "unbind", **BINDING}, connector_id="primary")
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "not bound"):
            self.send()
        self.assertEqual(
            "confirmed", delivery.perform(self.confirmation(), connector_id=CLOUD)["state"]
        )
        self.bind(session_id=OTHER)
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "another message"):
            self.send(session_id=OTHER)
        self.assertEqual(1, self.cli.call_count)

    def test_project_session_without_a_bureau_run_is_reached(self) -> None:
        target = {"session_id": SESSION}
        send = {"action": "send", **target, "delivery_id": "d1", "message": "Bitte #69 fortsetzen."}
        with mock.patch(
            "grabowski_bureau_pickup.grabowski_bureau_pickup_status",
            side_effect=AssertionError("no run is involved"),
        ):
            with self.assertRaisesRegex(delivery.SessionDeliveryError, "not bound"):
                delivery.perform(send, connector_id="primary")
            delivery.perform(
                {"action": "bind", **target, "authorization": "Familiengewebe #69"},
                connector_id="primary",
            )
            self.assertEqual("sent", delivery.perform(send, connector_id="primary")["state"])
        self.assertIn("Kein Bureau-Auftrag gebunden", self.sent_text())
        self.assertEqual({"action", "session_id", "delivery_id", "token"}, set(self.confirmation()))
        self.assertEqual(
            "confirmed", delivery.perform(self.confirmation(), connector_id=CLOUD)["state"]
        )
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "not bound"):
            delivery.perform({**send, "session_id": OTHER}, connector_id="primary")

    def test_mcp_resolve_prefers_authorized_project_role_over_newer_review_pr_quote(self) -> None:
        self.bind_project()
        resolved = self.resolve()
        self.accept_cli_session(PROJECT_SESSION)
        first = self.project_fyi(resolved)
        self.assertEqual("sent", delivery.perform(first, connector_id="primary")["state"])
        delivery.perform({**self.confirmation(), "note": "ManaBrew FYI angekommen."}, connector_id=CLOUD)

        self.now = "2026-12-28T14:00:00Z"
        review = {"session_id": REVIEW_SESSION, "delivery_id": "review"}
        delivery.perform(
            {"action": "bind", "session_id": REVIEW_SESSION, "authorization": "Read-only PR review"},
            connector_id="primary",
        )
        self.accept_cli_session(REVIEW_SESSION)
        delivery.perform(
            {"action": "send", **review, "message": "Review verweist auf ManaBrew #418."},
            connector_id="primary",
        )
        delivery.perform({**self.confirmation(), "note": "Zitat aus #418."}, connector_id=CLOUD)
        before = {path: path.read_bytes() for path in self.root.rglob("*") if path.is_file()}
        audit_count = len(self.audit)
        with mock.patch.object(
            grabowski_mcp, "_require_mutations_enabled", side_effect=AssertionError("mutation gate called")
        ), mock.patch.object(
            grabowski_mcp, "_transport_connector_identity", side_effect=["primary", CLOUD, "primary"]
        ):
            receipt = asyncio.run(grabowski_mcp._grip_run_mcp(
                "agent-session-message", {"action": "resolve", **PROJECT}
            ))
            foreign = asyncio.run(grabowski_mcp._grip_run_mcp(
                "agent-session-message", {"action": "resolve", **PROJECT}
            ))
            send_without_permission = asyncio.run(grabowski_mcp._grip_run_mcp(
                "agent-session-message", first
            ))
        self.assertEqual("passed", receipt["status"], receipt["output"])
        self.assertEqual(grips.READ_ONLY, receipt["receipt"]["grip"]["effect"])
        self.assertEqual(resolved, receipt["output"])
        self.assertEqual(PROJECT_SESSION, receipt["output"]["session_id"])
        self.assertEqual("fyi", receipt["output"]["purpose"])
        self.assertNotIn("authorization", receipt["output"])
        self.assertEqual("blocked", foreign["status"])
        self.assertEqual("blocked", send_without_permission["status"])
        self.assertTrue(send_without_permission["output"]["requires_allow_mutation"])
        self.assertEqual(
            before, {path: path.read_bytes() for path in self.root.rglob("*") if path.is_file()}
        )
        self.assertEqual(audit_count, len(self.audit))
        replay = delivery.perform(first, connector_id="primary")
        self.assertEqual(("confirmed", True), (replay["state"], replay["replayed"]))
        self.assertEqual((2, 2), (self.cli.call_count, self.cost.call_count))

    def test_project_resolve_refuses_unknown_selectors_and_pr_or_receipt_inputs(self) -> None:
        with self.assertRaises(delivery.SessionDeliveryError):
            self.resolve()
        self.assertFalse(self.root.exists())
        self.bind_project()
        for change, error in (
            ({"repo": "heimgewebe/another-project"}, "no current authorized project session"),
            ({"role": "reviewer"}, "no current authorized project session"),
            ({"provider": "foreign-provider"}, "provider must be"),
            ({"pr": "heimgewebe/manabrew#415"}, "unknown"),
            ({"pr_head": "0" * 40}, "unknown"),
            ({"delivery_id": "manabrew-fyi"}, "unknown"),
            ({"session_id": REVIEW_SESSION}, "unknown"),
        ):
            with self.subTest(change=change), self.assertRaisesRegex(delivery.SessionDeliveryError, error):
                self.resolve(**change)
        self.cli.assert_not_called()
        self.cost.assert_not_called()

    def test_project_resolve_refuses_expired_and_withdrawn_bindings(self) -> None:
        self.bind_project()
        request = self.project_fyi(self.resolve())
        self.now = VALID_UNTIL
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "expired"):
            self.resolve()
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "expired"):
            delivery.perform(request, connector_id="primary")
        delivery.perform({"action": "unbind", "session_id": PROJECT_SESSION}, connector_id="primary")
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "no current authorized project session"):
            self.resolve()
        self.cli.assert_not_called()
        self.cost.assert_not_called()

    def test_project_resolve_refuses_archived_session_using_its_existing_delivery_result(self) -> None:
        self.bind_project()
        request = self.project_fyi(self.resolve())
        error = f"cloud session {PROJECT_SESSION} is archived and cannot accept new messages"
        self.cli.return_value = subprocess.CompletedProcess([], 1, json.dumps({"ok": False, "error": error}), "")
        self.assertEqual("not_sent", delivery.perform(request, connector_id="primary")["state"])
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "missing or archived"):
            self.resolve()
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "missing or archived"):
            delivery.perform({**request, "delivery_id": "fresh-fyi"}, connector_id="primary")
        self.assertTrue(delivery.perform(request, connector_id="primary")["replayed"])
        self.assertEqual((1, 1), (self.cli.call_count, self.cost.call_count))

    def test_project_resolution_refuses_equal_authority_even_if_one_binding_is_newer(self) -> None:
        self.bind_project()
        request = self.project_fyi(self.resolve())
        self.now = "2026-12-28T14:00:00Z"
        self.bind_project(REVIEW_SESSION)
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "multiple current"):
            self.resolve()
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "multiple current"):
            delivery.perform(request, connector_id="primary")
        self.cli.assert_not_called()
        self.cost.assert_not_called()

    def test_project_send_refuses_same_session_rebound_during_the_cost_check(self) -> None:
        self.bind_project()
        resolved = self.resolve()

        def rebind(environment: dict) -> None:
            delivery.perform({"action": "unbind", "session_id": PROJECT_SESSION}, connector_id="primary")
            self.bind_project()

        self.cost.side_effect = rebind
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "revision .* changed"):
            delivery.perform(self.project_fyi(resolved), connector_id="primary")
        self.assertNotEqual(resolved["binding_sha256"], self.resolve()["binding_sha256"])
        self.assertFalse(list(self.root.rglob("*.intent.json")))
        self.cli.assert_not_called()

    def test_project_send_refuses_new_equal_binding_during_the_cost_check(self) -> None:
        self.bind_project()
        request = self.project_fyi(self.resolve())

        def bind_another_session(environment: dict) -> None:
            self.bind_project(REVIEW_SESSION)

        self.cost.side_effect = bind_another_session
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "multiple current"):
            delivery.perform(request, connector_id="primary")
        self.assertFalse(list(self.root.rglob("*.intent.json")))
        self.cli.assert_not_called()

    def test_project_fyi_needs_its_revision_and_cannot_supply_a_work_binding(self) -> None:
        self.bind_project()
        resolved = self.resolve()
        request = self.project_fyi(resolved)
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "revision"):
            delivery.perform(
                {key: value for key, value in request.items() if key != "binding_sha256"},
                connector_id="primary",
            )
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "revision"):
            delivery.perform({**request, "binding_sha256": "0" * 64}, connector_id="primary")
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "without a Bureau run"):
            self.bind(project={**PROJECT, "valid_until": VALID_UNTIL})
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "unknown"):
            self.resolve(run_id=RUN, worker_id=WORKER)
        self.bind()
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "requires a project FYI binding"):
            delivery.perform({**request, **BINDING}, connector_id="primary")
        self.cli.assert_not_called()
        self.cost.assert_not_called()

    def test_a_legacy_exact_binding_does_not_gain_project_authority_on_bind_replay(self) -> None:
        delivery.perform(
            {"action": "bind", "session_id": PROJECT_SESSION, "authorization": "Legacy exact session"},
            connector_id="primary",
        )
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "withdraw the existing binding"):
            self.bind_project()
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "no current authorized project session"):
            self.resolve()
        self.cli.assert_not_called()

    def test_project_fyi_preserves_cost_fence_and_does_not_resend_after_timeout(self) -> None:
        self.bind_project()
        request = self.project_fyi(self.resolve())
        self.cost.return_value = "subscription usage credits not confirmed off"
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "could cost extra"):
            delivery.perform(request, connector_id="primary")
        self.cli.assert_not_called()
        self.assertFalse(list(self.root.rglob("*.intent.json")))
        self.cost.return_value = None
        self.cli.side_effect = subprocess.TimeoutExpired("claude", 30)
        first = delivery.perform(request, connector_id="primary")
        replay = delivery.perform(request, connector_id="primary")
        self.assertEqual(("outcome_unknown", False), (first["state"], first["replayed"]))
        self.assertEqual(("outcome_unknown", True), (replay["state"], replay["replayed"]))
        self.assertEqual((1, 2), (self.cli.call_count, self.cost.call_count))

    def test_foreign_worker_session_and_connector_are_refused(self) -> None:
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "does not own"):
            self.bind(worker_id="someone-else")
        self.bind()
        self.assertTrue(self.bind()["replayed"])
        for change in ({"session_id": OTHER}, {"worker_id": "someone-else"}):
            with self.assertRaisesRegex(delivery.SessionDeliveryError, "do not match"):
                self.send(**change)
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "cannot send"):
            self.send("nabu")
        self.cli.assert_not_called()

    def test_unobservable_run_sends_nothing(self) -> None:
        self.bind()
        for status in ({}, {"coordination": {"run": None}}, RuntimeError("busy")):
            with self.subTest(status=status), mock.patch(
                "grabowski_bureau_pickup.grabowski_bureau_pickup_status", side_effect=[status],
            ), self.assertRaises(delivery.SessionDeliveryError):
                self.send()
        self.cli.assert_not_called()

    def test_only_the_recipient_with_the_token_can_confirm(self) -> None:
        self.bind()
        sent = self.send()
        confirmation = self.confirmation()
        self.assertNotIn(confirmation["token"], json.dumps([sent, self.audit]))
        stored = "".join(path.read_text() for path in self.root.rglob("*.json"))
        self.assertNotIn(confirmation["token"], stored)
        self.assertNotIn("Weiter mit #327.", stored + json.dumps(self.audit))

        with self.assertRaisesRegex(delivery.SessionDeliveryError, "can confirm"):
            delivery.perform(confirmation, connector_id="primary")
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "token does not belong"):
            delivery.perform({**confirmation, "token": "0" * 32}, connector_id=CLOUD)
        delivery.perform(confirmation, connector_id=CLOUD)
        self.assertTrue(delivery.perform(confirmation, connector_id=CLOUD)["replayed"])
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "another note"):
            delivery.perform({**confirmation, "note": "neu"}, connector_id=CLOUD)

    def test_closed_run_paid_account_and_credentials_send_nothing(self) -> None:
        self.bind()
        self.run_state["state"] = "succeeded"
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "no longer open"):
            self.send()
        self.run_state["state"] = "verifying"
        self.cost.return_value = "usage credits are not confirmed off for this account"
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "could cost extra"):
            self.send()
        self.cost.return_value = None
        for message in ("", "a\x00b", "x" * (delivery.MAX_MESSAGE_BYTES + 1), "\ud800",
                        "ghp_" + "a" * 36):
            with self.subTest(message=message[:8]), self.assertRaises(
                delivery.SessionDeliveryError
            ):
                self.send(message=message)
        self.cli.assert_not_called()
        self.assertEqual("sent", self.send()["state"])

    def test_invalid_requests_are_refused(self) -> None:
        for change in (
            {"action": "delete"}, {"run_id": "../x"}, {"session_id": "https://claude.ai/code/x"},
            {"delivery_id": "../binding"}, {"extra": "x"}, {"action": ["send"]},
            {"action": "bind"},
        ):
            with self.subTest(change=change), self.assertRaises(delivery.SessionDeliveryError):
                self.send(**change)
        for field in ("run_id", "worker_id"):
            with self.assertRaisesRegex(delivery.SessionDeliveryError, "belong together"):
                delivery.perform(
                    {"action": "status", "session_id": SESSION, "delivery_id": "d1",
                     field: BINDING[field]}, connector_id="primary",
                )
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "authorization"):
            self.bind(authorization=" ")

    def test_shared_state_directory_is_refused(self) -> None:
        self.bind()
        (self.root / RUN).chmod(0o755)
        with self.assertRaisesRegex(delivery.SessionDeliveryError, "not private"):
            self.send()

    def test_grip_uses_only_the_connector_the_server_authenticated(self) -> None:
        name = "agent-session-message"
        request = {"action": "bind", **BINDING, "authorization": "Alex, 26.12."}
        missing = grips.run_grip(name, request, allow_mutation=True)
        self.assertEqual("blocked", missing["status"])
        with mock.patch.object(
            grabowski_mcp, "_require_mutations_enabled"
        ), mock.patch.object(
            grabowski_mcp, "_session_grip_policy_decision", return_value={"allowed": True}
        ), mock.patch.object(
            grabowski_mcp, "_transport_connector_identity", side_effect=["primary", CLOUD, "primary"]
        ):
            forged = grabowski_mcp.grip_run(
                name, {**request, "_server_connector_id": "primary"}, allow_mutation=True
            )
            bound = grabowski_mcp.grip_run(name, request, allow_mutation=True)
            self_claimed = grabowski_mcp.grip_run(name, request, allow_mutation=True)
            self.cli.side_effect = subprocess.TimeoutExpired("claude", 30)
            unknown = grabowski_mcp.grip_run(
                name, {"action": "send", **BINDING, "delivery_id": "d1", "message": "Hallo"},
                allow_mutation=True,
            )
        self.assertEqual("blocked", forged["status"])
        self.assertEqual("passed", bound["status"])
        self.assertEqual("blocked", self_claimed["status"])
        self.assertEqual(("failed", "outcome_unknown"),
                         (unknown["status"], unknown["output"]["state"]))


class MessageCostTests(unittest.TestCase):
    AUTH = {
        "logged_in": True, "auth_method": "claude.ai", "subscription_type": "pro",
        "usage_credits_off_confirmed": True,
    }

    def defect(self, *, auth: dict | None = None, state: dict | None = None,
               environment: dict | None = None, settings: str | None = None) -> str | None:
        with mock.patch.object(router, "_load_state", return_value=state or {}), mock.patch.object(
            router, "_claude_config_cost_defect", return_value=settings
        ), mock.patch.object(
            router_cli, "claude_current_auth", return_value={**self.AUTH, **(auth or {})}
        ):
            return router.claude_message_cost_defect(environment or {})

    def test_only_the_plan_login_without_extra_billing_is_free(self) -> None:
        self.assertIsNone(self.defect())
        for change in (
            {"auth": {"auth_method": "oauth_token"}},
            {"auth": {"usage_credits_off_confirmed": False}},
            {"auth": {"subscription_type": "enterprise"}},
            {"environment": {"ANTHROPIC_API_KEY": "x"}},
            {"settings": "fast mode bills usage credits"},
            {"state": {"provider_paid_overage": {"claude-pro": {"status": "possible"}}}},
        ):
            with self.subTest(change=change):
                self.assertIsNotNone(self.defect(**change))


if __name__ == "__main__":
    unittest.main()
