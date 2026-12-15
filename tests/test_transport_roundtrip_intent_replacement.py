from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest import mock

import grabowski_transport_roundtrip as roundtrip


BINDING = {
    "release_id": "release-1",
    "repo_head": "a" * 40,
    "registered_names_sha256": "b" * 64,
    "agent_instructions_sha256": "c" * 64,
}
META_SCOPE = {"kind": "client_declared_meta", "label": "mcp-client-1"}
FIRST_INTENT = {
    "tool_name": "first-write",
    "arguments_sha256": "d" * 64,
}
SECOND_INTENT = {
    "tool_name": "second-write",
    "arguments_sha256": "e" * 64,
}


class IntentReplacementRoundtripTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name) / "state"
        self.state_root_patch = mock.patch.object(roundtrip, "STATE_ROOT", root)
        self.lock_path_patch = mock.patch.object(
            roundtrip,
            "LOCK_PATH",
            root / ".lock",
        )
        self.state_root_patch.start()
        self.lock_path_patch.start()
        self.addCleanup(self.state_root_patch.stop)
        self.addCleanup(self.lock_path_patch.stop)

    def begin(
        self,
        intent: dict[str, str] | None,
        *,
        now: int,
    ) -> dict[str, object]:
        return roundtrip.begin(
            client_scope=META_SCOPE,
            runtime_binding=BINDING,
            mutation_intent=intent,
            now_unix=now,
        )

    def acknowledge(
        self,
        challenge_receipt_sha256: str,
        *,
        now: int,
    ) -> dict[str, object]:
        return roundtrip.acknowledge(
            client_scope=META_SCOPE,
            challenge_receipt_sha256=challenge_receipt_sha256,
            runtime_binding=BINDING,
            now_unix=now,
        )

    def consume(
        self,
        intent: dict[str, str],
        *,
        now: int,
    ) -> dict[str, object]:
        return roundtrip.consume_verified(
            client_scope=META_SCOPE,
            runtime_binding=BINDING,
            tool_name=intent["tool_name"],
            arguments_sha256=intent["arguments_sha256"],
            now_unix=now,
        )

    def test_pending_replacement_is_idempotent_and_consumable(self) -> None:
        # A handshake for another exact target is the only kind that can be
        # displaced; an unbound one can no longer be created at all.
        original = self.begin(SECOND_INTENT, now=100)
        replacement = self.begin(FIRST_INTENT, now=101)
        replay = self.begin(FIRST_INTENT, now=102)

        self.assertFalse(replacement["replayed"])
        self.assertTrue(replay["replayed"])
        self.assertEqual(
            replay["challenge_receipt_sha256"],
            replacement["challenge_receipt_sha256"],
        )
        self.assertEqual(replacement["pending_challenge_count"], 1)
        self.assertEqual(replacement["verified_receipt_count"], 0)

        with self.assertRaisesRegex(roundtrip.TransportRoundtripError, "missing"):
            self.acknowledge(
                str(original["challenge_receipt_sha256"]),
                now=103,
            )

        verified = self.acknowledge(
            str(replacement["challenge_receipt_sha256"]),
            now=104,
        )
        consumed = self.consume(FIRST_INTENT, now=105)

        self.assertEqual(consumed["state"], "consumed")
        self.assertTrue(consumed["verification_was_intent_bound"])
        self.assertEqual(
            consumed["verification_receipt_sha256"],
            verified["verification_receipt_sha256"],
        )

    def test_exact_verified_intent_is_replayed_and_consumable(self) -> None:
        pending = self.begin(FIRST_INTENT, now=100)
        verified = self.acknowledge(
            str(pending["challenge_receipt_sha256"]),
            now=101,
        )
        replay = self.begin(FIRST_INTENT, now=102)

        self.assertTrue(replay["replayed"])
        self.assertEqual(replay["state"], "verified")
        self.assertEqual(replay["pending_challenge_count"], 0)
        self.assertEqual(replay["verified_receipt_count"], 1)
        self.assertEqual(
            replay["verification_receipt_sha256"],
            verified["verification_receipt_sha256"],
        )

        consumed = self.consume(FIRST_INTENT, now=103)
        self.assertEqual(
            consumed["verification_receipt_sha256"],
            verified["verification_receipt_sha256"],
        )

    def test_verified_replacement_invalidates_only_the_old_intent(self) -> None:
        first = self.begin(FIRST_INTENT, now=100)
        first_verified = self.acknowledge(
            str(first["challenge_receipt_sha256"]),
            now=101,
        )
        replacement = self.begin(SECOND_INTENT, now=102)

        self.assertEqual(replacement["state"], "challenge_pending")
        self.assertEqual(replacement["verified_receipt_count"], 0)
        with self.assertRaisesRegex(
            roundtrip.TransportRoundtripRequired,
            "fresh single-use transport verification",
        ):
            self.consume(FIRST_INTENT, now=103)

        second_verified = self.acknowledge(
            str(replacement["challenge_receipt_sha256"]),
            now=104,
        )
        consumed = self.consume(SECOND_INTENT, now=105)

        self.assertNotEqual(
            first_verified["verification_receipt_sha256"],
            second_verified["verification_receipt_sha256"],
        )
        self.assertEqual(
            consumed["verification_receipt_sha256"],
            second_verified["verification_receipt_sha256"],
        )
        self.assertEqual(consumed["tool_name"], SECOND_INTENT["tool_name"])
        self.assertEqual(
            consumed["arguments_sha256"],
            SECOND_INTENT["arguments_sha256"],
        )


class LocalCallerIdentityTests(unittest.TestCase):
    def test_unregistered_mutation_denied_before_dispatch(self):
        import grabowski_mcp as server
        with mock.patch.object(server, "_transport_connector_identity", return_value=None), \
             mock.patch.object(server, "_transport_connector_identity_required", return_value=True):
            with self.assertRaisesRegex(RuntimeError, "identity is required"):
                server._transport_authorize_connector_tool(None, "grabowski_task_start", {})
            with self.assertRaisesRegex(RuntimeError, "identity is required"):
                server._transport_authorize_connector_tool(None, "grip_run", {
                    "name": "transport-roundtrip", "allow_mutation": True,
                })

    def test_nabu_limits_both_carrier_and_actual_target(self):
        import hashlib
        import grabowski_connector_policy as rules
        import grabowski_mcp as server
        objective, desc = "Ein konkreter lokaler Auftrag", "Ein messbares Ergebnis"
        oid = "goo-nabu-" + hashlib.sha256((objective + "\n" + desc).encode()).hexdigest()[:20]
        op = {"name": "operator-obligation-open", "allow_mutation": True,
              "parameters": {"obligation_id": oid, "objective": objective,
                             "acceptance": [{"id": "result", "description": desc}]}}
        p = {"action": "begin", "target_tool_name": "grip_run", "target_arguments": op}
        outer = {"name": "transport-roundtrip", "parameters": p, "allow_mutation": True}
        policy = {"mode": "allowlist", "allowed_tools": ["grip_run", "grabowski_status",
                  "grabowski_task_start"], "enforced": True}
        with mock.patch.object(server, "_transport_connector_identity", return_value="nabu"), \
             mock.patch.object(server, "_transport_registered_tool_names", return_value=set()), \
             mock.patch.object(rules, "load_policy", return_value=policy):
            def check(name, args):
                return server._transport_authorize_connector_tool(None, name, args)
            self.assertTrue(check("grabowski_status", {"view": "minimal"}))
            self.assertTrue(check("grip_run", op))
            self.assertTrue(check("grip_run", outer))
            p.update(action="execute", challenge_receipt_sha256="b" * 64)
            self.assertTrue(check("grip_run", outer))
            for bad in [dict(op, name="branch-publish"), dict(op, profile="operator"),
                        dict(op, parameters=dict(op["parameters"], objective="Anderer Auftrag")),
                        dict(op, name="operator-obligation-close",
                             parameters={"obligation_id": "goo-foreign-abcdef"}),
                        dict(outer, parameters=dict(p))]:
                p["target_arguments"] = bad
                with self.assertRaisesRegex(RuntimeError, "not authorized"):
                    check("grip_run", outer)
            p.update(target_tool_name="grabowski_task_start", target_arguments={"argv": ["sh"]})
            with self.assertRaisesRegex(RuntimeError, "not authorized"):
                check("grip_run", outer)
            with self.assertRaisesRegex(RuntimeError, "not authorized"):
                check("grabowski_task_start", p["target_arguments"])


if __name__ == "__main__":
    unittest.main()
