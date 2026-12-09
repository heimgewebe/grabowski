from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
import json
import os
import shutil
from pathlib import Path
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "grabowski_transport_assertion_filter_test_module",
    ROOT / "src/grabowski_transport_assertion.py",
)
assert SPEC is not None and SPEC.loader is not None
assertion = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(assertion)

SECRET = "A" * 43
SCOPE = "1" * 64
RUNTIME = "2" * 64
ARGS = assertion.canonical_arguments_sha256({"argv": ["true"]})


def _evidence(index: int, *, now: int = 100) -> dict[str, object]:
    request_id = f"{index + 1:032x}"
    body = hashlib.sha256(f"body-{index}".encode()).hexdigest()
    mac = assertion.assertion_mac(
        secret=SECRET,
        request_id=request_id,
        issued_at_unix=now,
        audience=assertion.ASSERTION_AUDIENCE,
        tool_name="grabowski_terminal_run",
        arguments_sha256=ARGS,
        body_sha256=body,
        runtime_binding_sha256=RUNTIME,
    )
    return {
        "secret": SECRET,
        "client_scope_sha256": SCOPE,
        "runtime_binding_sha256": RUNTIME,
        "asserted_runtime_binding_sha256": RUNTIME,
        "request_id": request_id,
        "issued_at_unix": now,
        "audience": assertion.ASSERTION_AUDIENCE,
        "tool_name": "grabowski_terminal_run",
        "arguments_sha256": ARGS,
        "body_sha256": body,
        "mac_sha256": mac,
    }


def _task_start_evidence(
    *,
    now: int,
    session_id: str,
    secret: str = SECRET,
    runtime: str = RUNTIME,
    rpc_request_id: str = "task-start-rpc",
    body: str | None = None,
    tool_name: str = "grabowski_task_start",
    arguments: dict[str, object] | None = None,
) -> dict[str, object]:
    args_hash = ARGS if arguments is None else assertion.canonical_arguments_sha256(arguments)
    body_sha256 = (
        hashlib.sha256(b"task-start-body").hexdigest()
        if body is None
        else body
    )
    request_id = assertion.derive_request_id(
        secret=secret,
        session_id=session_id,
        rpc_request_id=rpc_request_id,
        body_sha256=body_sha256,
    )
    mac = assertion.assertion_mac(
        secret=secret,
        request_id=request_id,
        issued_at_unix=now,
        audience=assertion.ASSERTION_AUDIENCE,
        tool_name=tool_name,
        arguments_sha256=args_hash,
        body_sha256=body_sha256,
        runtime_binding_sha256=runtime,
    )
    return {
        "secret": secret,
        "client_scope_sha256": SCOPE,
        "runtime_binding_sha256": runtime,
        "asserted_runtime_binding_sha256": runtime,
        "request_id": request_id,
        "issued_at_unix": now,
        "audience": assertion.ASSERTION_AUDIENCE,
        "tool_name": tool_name,
        "arguments_sha256": args_hash,
        "body_sha256": body_sha256,
        "mac_sha256": mac,
        **({"arguments": arguments} if arguments is not None else {}),
    }


class ReplayFilterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name) / "state"
        assertion.STATE_ROOT = root
        assertion.LOCK_PATH = root / ".lock"

    def _checkout_packet(self, index, arguments, *, body="a" * 64):
        packet = _evidence(index)
        packet.update(
            tool_name="grabowski_checkout_cleanup",
            arguments_sha256=assertion.canonical_arguments_sha256(arguments),
            body_sha256=body,
            arguments=arguments,
        )
        packet["mac_sha256"] = assertion.assertion_mac(
            secret=SECRET, request_id=packet["request_id"],
            issued_at_unix=packet["issued_at_unix"],
            audience=packet["audience"], tool_name=packet["tool_name"],
            arguments_sha256=packet["arguments_sha256"], body_sha256=body,
            runtime_binding_sha256=RUNTIME,
        )
        return packet

    def test_checkout_fresh_dry_run_reaches_domain_exact_replay_does_not(self):
        arguments = {
            "repo": "/home/alex/repos/test", "checkout_path": "/tmp/checkout",
            "owner_id": "operator:cleanup", "dry_run": True,
        }
        first = self._checkout_packet(11, arguments)
        fresh = self._checkout_packet(12, arguments)
        self.assertEqual("domain_delegated", assertion.consume_assertion(
            **first, now_unix=101
        )["replay_policy"])
        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(**first, now_unix=101)
        self.assertEqual("domain_delegated", assertion.consume_assertion(
            **fresh, now_unix=101
        )["replay_policy"])
        self.assertFalse((assertion.STATE_ROOT / assertion.REPLAY_FILTER_FILENAME).exists())

    def test_checkout_apply_and_unknown_modes_remain_opaque(self):
        ordinary = {
            "repo": "/home/alex/repos/test", "checkout_path": "/tmp/checkout",
            "owner_id": "operator:cleanup",
        }
        self.assertEqual("domain_delegated", assertion._replay_policy_for_call(
            "grabowski_checkout_cleanup", ordinary
        ))
        for fields in (
            {"dry_run": False}, {"dry_run": "true"}, {"dry_run": 1},
            {"dry_run": None}, {"plan_id": "x"}, {"confirmation": "remove-linked-checkout"},
            {"expected_plan_sha256": "a" * 64}, {"unknown": True},
        ):
            with self.subTest(fields=fields):
                self.assertEqual("durable_transport_replay", assertion._replay_policy_for_call(
                    "grabowski_checkout_cleanup", {**ordinary, **fields}
                ))
        self.assertEqual("durable_transport_replay", assertion._replay_policy_for_call(
            "grabowski_checkout_cleanup", None
        ))
        apply = {**ordinary, "dry_run": False, "confirmation": "remove-linked-checkout"}
        self.assertEqual("durable_transport_replay", assertion.consume_assertion(
            **self._checkout_packet(13, apply), now_unix=101
        )["replay_policy"])
        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(**self._checkout_packet(14, apply), now_unix=101)

    def test_checkout_replay_policy_cannot_be_rebound_to_other_signed_arguments(self):
        ordinary = {
            "repo": "/home/alex/repos/test", "checkout_path": "/tmp/checkout",
            "owner_id": "operator:cleanup",
        }
        packet = self._checkout_packet(15, {**ordinary, "dry_run": False})
        packet["arguments"] = ordinary
        with self.assertRaisesRegex(assertion.TransportAssertionError, "arguments digest mismatch"):
            assertion.consume_assertion(**packet, now_unix=101)
        self.assertFalse((assertion.STATE_ROOT / assertion.REPLAY_FILTER_FILENAME).exists())
        self.assertFalse(assertion._exact_replay_root().exists())

    def test_fixed_size_bounded_files_and_replay(self) -> None:
        for index in range(256):
            assertion.consume_assertion(**_evidence(index), now_unix=101)
        path = assertion.STATE_ROOT / assertion.REPLAY_FILTER_FILENAME
        self.assertEqual(path.stat().st_size, assertion.REPLAY_FILTER_TOTAL_BYTES)
        self.assertEqual(
            sorted(item.name for item in assertion.STATE_ROOT.iterdir()),
            [
                ".lock",
                assertion.REPLAY_FILTER_INTEGRITY_MARKER_FILENAME,
                assertion.REPLAY_FILTER_FILENAME,
                assertion.REPLAY_FILTER_INTEGRITY_FILENAME,
                assertion.REPLAY_FILTER_INTEGRITY_ROOT_FILENAME,
            ],
        )
        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(**_evidence(17, now=5000), now_unix=5001)

    def test_replay_filter_survives_client_scope_restart(self) -> None:
        first = _evidence(4)
        assertion.consume_assertion(**first, now_unix=101)
        restarted = dict(first)
        restarted["client_scope_sha256"] = "3" * 64
        restarted["issued_at_unix"] = 5000
        restarted["mac_sha256"] = assertion.assertion_mac(
            secret=SECRET,
            request_id=str(restarted["request_id"]),
            issued_at_unix=5000,
            audience=assertion.ASSERTION_AUDIENCE,
            tool_name="grabowski_terminal_run",
            arguments_sha256=ARGS,
            body_sha256=str(restarted["body_sha256"]),
            runtime_binding_sha256=RUNTIME,
        )
        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(**restarted, now_unix=5001)

    def test_task_start_exact_request_is_single_use_while_fresh_retry_is_delegated(
        self,
    ) -> None:
        session_id = "task-start-session-a"
        item = _task_start_evidence(now=100, session_id=session_id)

        first = assertion.consume_assertion(
            **item,
            session_id=session_id,
            now_unix=100,
        )
        self.assertEqual(first["state"], "consumed")
        self.assertTrue(first["single_use"])
        self.assertEqual(first["replay_policy"], "domain_delegated")
        self.assertRegex(
            str(first["consumption_receipt_sha256"]),
            r"^[0-9a-f]{64}$",
        )

        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(
                **item,
                session_id=session_id,
                now_unix=101,
            )

        fresh_session = "task-start-session-b"
        fresh = _task_start_evidence(
            now=101,
            session_id=fresh_session,
            body=str(item["body_sha256"]),
        )
        self.assertNotEqual(item["request_id"], fresh["request_id"])
        retried = assertion.consume_assertion(
            **fresh,
            session_id=fresh_session,
            now_unix=101,
        )
        self.assertEqual(retried["state"], "consumed")
        self.assertTrue(retried["single_use"])
        self.assertEqual(retried["replay_policy"], "domain_delegated")

    def test_task_start_replay_state_contains_only_exact_request_identity(self) -> None:
        session_id = "task-start-exact-only-session"
        item = _task_start_evidence(now=100, session_id=session_id)
        assertion.consume_assertion(
            **item,
            session_id=session_id,
            now_unix=100,
        )

        self.assertFalse(assertion._replay_filter_path().exists())
        state = assertion._read_exact_replay_state(assertion._exact_replay_root())
        key = assertion._sha256_json({
            "scope": assertion._replay_scope_sha256(SECRET),
            "runtime": RUNTIME,
            "request_id": item["request_id"],
        })
        self.assertEqual(state["requests"], {key: 190})

    def test_exact_request_expiry_and_clock_rollback(self) -> None:
        item = _task_start_evidence(now=100, session_id="expiry")
        assertion.consume_assertion(**item, now_unix=100)
        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(**item, now_unix=190)
        later = _task_start_evidence(now=191, session_id="new")
        assertion.consume_assertion(**later, now_unix=191)
        state = assertion._read_exact_replay_state(assertion._exact_replay_root())
        self.assertEqual(len(state["requests"]), 1)
        self.assertEqual(state["highwater"], 191)
        with self.assertRaisesRegex(assertion.TransportAssertionError, "stale"):
            assertion.consume_assertion(**item, now_unix=100)
        # A newly signed request with the same logical ID reaches task semantics.
        fresh = _task_start_evidence(now=192, session_id="expiry")
        self.assertEqual(fresh["request_id"], item["request_id"])
        self.assertEqual(
            assertion.consume_assertion(**fresh, now_unix=192)["state"], "consumed"
        )

    def test_exact_state_corruption_and_missing_state_fail_closed(self) -> None:
        item = _task_start_evidence(now=100, session_id="corrupt")
        assertion.consume_assertion(**item, now_unix=100)
        state_file = assertion._exact_replay_root() / assertion.EXACT_REPLAY_STATE_NAME
        state_file.write_text("{}", encoding="utf-8")
        fresh = _task_start_evidence(now=101, session_id="fresh")
        with self.assertRaises(assertion.TransportAssertionError):
            assertion.consume_assertion(**fresh, now_unix=101)
        state_file.unlink()
        with self.assertRaisesRegex(assertion.TransportAssertionError, "missing"):
            assertion.consume_assertion(**fresh, now_unix=101)

    def test_exact_initialized_root_loss_is_not_first_use(self) -> None:
        item = _task_start_evidence(now=100, session_id="lost-root")
        assertion.consume_assertion(**item, now_unix=100)
        shutil.rmtree(assertion._exact_replay_root())
        for packet in (item, _task_start_evidence(now=101, session_id="fresh")):
            with self.assertRaisesRegex(assertion.TransportAssertionError, "initialized exact replay state missing"):
                assertion.consume_assertion(**packet, now_unix=101)
        self.assertFalse(assertion._exact_replay_root().exists())

    def test_exact_lock_anchor_adopts_verified_preexisting_state(self) -> None:
        item = _task_start_evidence(now=100, session_id="old-exact")
        assertion.consume_assertion(**item, now_unix=100)
        # A previous exact-state implementation used an empty lock.
        assertion.LOCK_PATH.write_bytes(b"")
        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(**item, now_unix=101)
        self.assertEqual(assertion.LOCK_PATH.read_bytes(), assertion.EXACT_REPLAY_LOCK_ANCHOR)
        shutil.rmtree(assertion._exact_replay_root())
        with self.assertRaisesRegex(assertion.TransportAssertionError, "initialized exact replay state missing"):
            assertion.consume_assertion(**item, now_unix=101)

    def test_exact_invalid_lock_anchor_fails_closed(self) -> None:
        item = _task_start_evidence(now=100, session_id="anchor-corrupt")
        assertion.consume_assertion(**item, now_unix=100)
        assertion.LOCK_PATH.write_bytes(b"partial")
        fresh = _task_start_evidence(now=101, session_id="fresh")
        with self.assertRaisesRegex(assertion.TransportAssertionError, "exact replay lock anchor"):
            assertion.consume_assertion(**fresh, now_unix=101)

    def test_exact_anchor_failure_before_receipt_keeps_state(self) -> None:
        item = _task_start_evidence(now=100, session_id="anchor-crash")
        with mock.patch.object(assertion, "_install_exact_replay_anchor", side_effect=OSError("fault")):
            with self.assertRaises(OSError):
                assertion.consume_assertion(**item, now_unix=100)
        # State was durable before anchor failure; no receipt was returned.
        self.assertTrue(assertion._exact_replay_root().is_dir())
        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(**item, now_unix=101)
        self.assertEqual(assertion.LOCK_PATH.read_bytes(), assertion.EXACT_REPLAY_LOCK_ANCHOR)

    def test_exact_request_runtime_generation_isolation(self) -> None:
        old = _task_start_evidence(now=100, session_id="generation")
        assertion.consume_assertion(**old, now_unix=100)
        new_runtime = "3" * 64
        new = _task_start_evidence(
            now=101, session_id="generation", runtime=new_runtime
        )
        self.assertEqual(old["request_id"], new["request_id"])
        self.assertEqual(
            assertion.consume_assertion(**new, now_unix=101)["state"], "consumed"
        )
        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(**new, now_unix=102)
        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(**old, now_unix=102)

    def test_exact_packet_remains_consumed_after_connector_identity_reassignment(self):
        item = _task_start_evidence(now=100, session_id="scope-reassignment")
        assertion.consume_assertion(**item, now_unix=100)
        # The signed material and credential are unchanged. Only the server
        # enrollment label has changed; that must not revive the same packet.
        reassigned = {**item, "client_scope_sha256": "f" * 64}
        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(**reassigned, now_unix=101)

    def test_exact_concurrent_replay_admits_only_one_consumer(self) -> None:
        item = _task_start_evidence(now=100, session_id="parallel")

        def consume(_: int) -> str:
            try:
                assertion.consume_assertion(**item, now_unix=100)
                return "consumed"
            except assertion.TransportAssertionReplay:
                return "replayed"

        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(consume, range(16)))
        self.assertEqual(outcomes.count("consumed"), 1)
        self.assertEqual(outcomes.count("replayed"), 15)

    def test_exact_failed_replace_preserves_preimage(self) -> None:
        first = _task_start_evidence(now=100, session_id="first")
        assertion.consume_assertion(**first, now_unix=100)
        fresh = _task_start_evidence(now=101, session_id="second")
        with mock.patch.object(assertion.os, "replace", side_effect=OSError("fault")):
            with self.assertRaises(OSError):
                assertion.consume_assertion(**fresh, now_unix=101)
        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(**first, now_unix=101)
        self.assertEqual(
            assertion.consume_assertion(**fresh, now_unix=101)["state"], "consumed"
        )

    def test_candidate_record_and_close_fresh_signed_reentry(self) -> None:
        # The transport authenticates the raw arguments digest. The domain
        # validates the candidate record/close schema, idempotency key and CAS.
        for index, operation in enumerate(("record", "close")):
            arguments = {"request": {"operation": operation, "idempotency_key": operation}}
            args_hash = assertion.canonical_arguments_sha256(arguments)
            body = hashlib.sha256(operation.encode()).hexdigest()

            def evidence(rpc: str, now: int) -> dict[str, object]:
                item = _task_start_evidence(
                    now=now, session_id="candidate", rpc_request_id=rpc, body=body
                )
                item["tool_name"] = "grabowski_bureau_candidate_record"
                item["arguments_sha256"] = args_hash
                item["mac_sha256"] = assertion.assertion_mac(
                    secret=SECRET,
                    request_id=str(item["request_id"]),
                    issued_at_unix=now,
                    audience=assertion.ASSERTION_AUDIENCE,
                    tool_name=str(item["tool_name"]),
                    arguments_sha256=args_hash,
                    body_sha256=body,
                    runtime_binding_sha256=RUNTIME,
                )
                return item

            now = 100 + index * 10
            first = evidence("first", now)
            fresh = evidence("fresh", now + 1)
            assertion.STATE_ROOT.mkdir(mode=0o700, exist_ok=True)
            assertion._consume_replay_filter(
                ((SCOPE, assertion._stable_scope_replay_id(body, session_id="candidate")),)
            )
            with mock.patch.object(
                assertion, "_open_replay_filter", side_effect=AssertionError("legacy filter opened")
            ):
                self.assertEqual(
                    assertion.consume_assertion(
                        **first, session_id="candidate", now_unix=now
                    )["replay_policy"], "domain_delegated"
                )
                with self.assertRaises(assertion.TransportAssertionReplay):
                    assertion.consume_assertion(
                        **first, session_id="candidate", now_unix=now + 1
                    )
                self.assertEqual(
                    assertion.consume_assertion(
                        **fresh, session_id="candidate", now_unix=now + 1
                    )["replay_policy"], "domain_delegated"
                )

    def test_task_observation_historical_body_quarantine_is_not_domain_authority(self):
        old_policy = assertion.DOMAIN_REPLAY_DELEGATED_TO_SEMANTICS - {
            "grabowski_task_status", "grabowski_task_logs",
        }
        old_runtime = assertion.runtime_binding_sha256({
            "release_id": "previous", "repo_head": "1" * 40,
        })
        new_runtime = assertion.runtime_binding_sha256({
            "release_id": "current", "repo_head": "2" * 40,
        })
        for tool_name in ("grabowski_task_status", "grabowski_task_logs"):
            with self.subTest(tool_name=tool_name):
                assertion.STATE_ROOT = Path(self.temporary.name) / tool_name
                assertion.LOCK_PATH = assertion.STATE_ROOT / ".lock"
                arguments = {"task_id": "a" * 24}
                body = hashlib.sha256(tool_name.encode()).hexdigest()

                def packet(runtime, rpc, now):
                    return _task_start_evidence(
                        now=now, session_id=tool_name, runtime=runtime,
                        rpc_request_id=rpc, body=body, tool_name=tool_name,
                        arguments=arguments,
                    )

                old = packet(old_runtime, "original", 100)
                with mock.patch.object(assertion, "DOMAIN_REPLAY_DELEGATED_TO_SEMANTICS", old_policy):
                    self.assertEqual("durable_transport_replay", assertion.consume_assertion(
                        **old, session_id=tool_name, now_unix=100)["replay_policy"])
                legacy = assertion._replay_filter_path().read_bytes()

                # The exact old packet cannot cross an immutable release
                # boundary, even though its request/body IDs remain equal.
                with self.assertRaisesRegex(assertion.TransportAssertionError, "runtime binding mismatch"):
                    assertion.consume_assertion(
                        **{**old, "runtime_binding_sha256": new_runtime},
                        session_id=tool_name, now_unix=101,
                    )
                first = packet(new_runtime, "original", 101)
                fresh = packet(new_runtime, "fresh", 102)
                self.assertEqual(old["request_id"], first["request_id"])
                with mock.patch.object(assertion, "_open_replay_filter",
                                       side_effect=AssertionError("legacy filter opened")):
                    self.assertEqual("domain_delegated", assertion.consume_assertion(
                        **first, session_id=tool_name, now_unix=101)["replay_policy"])

                    # A newly loaded module uses the same durable state, not
                    # any in-process record of the first observation.
                    reloaded = importlib.util.module_from_spec(SPEC)
                    SPEC.loader.exec_module(reloaded)
                    reloaded.STATE_ROOT = assertion.STATE_ROOT
                    reloaded.LOCK_PATH = assertion.LOCK_PATH
                    with self.assertRaises(reloaded.TransportAssertionReplay):
                        reloaded.consume_assertion(
                            **first, session_id=tool_name, now_unix=102)
                    self.assertEqual("domain_delegated", reloaded.consume_assertion(
                        **fresh, session_id=tool_name, now_unix=102)["replay_policy"])

                # Rollback leaves the original opaque packet consumed and
                # rejects the new-generation signature; re-upgrade preserves
                # the exact state from the candidate generation.
                with mock.patch.object(assertion, "DOMAIN_REPLAY_DELEGATED_TO_SEMANTICS", old_policy):
                    with self.assertRaises(assertion.TransportAssertionReplay):
                        assertion.consume_assertion(**old, session_id=tool_name, now_unix=103)
                    with self.assertRaisesRegex(assertion.TransportAssertionError, "runtime binding mismatch"):
                        assertion.consume_assertion(
                            **{**fresh, "runtime_binding_sha256": old_runtime},
                            session_id=tool_name, now_unix=103,
                        )
                with self.assertRaises(assertion.TransportAssertionReplay):
                    assertion.consume_assertion(**fresh, session_id=tool_name, now_unix=103)
                self.assertEqual(assertion._replay_filter_path().read_bytes(), legacy)

                # Reuse the initialized-root anchor/corruption contract for
                # the newly delegated tools. No fresh or repeated packet may
                # repair a lost initialized store by consuming it anew.
                exact_root = assertion._exact_replay_root()
                (exact_root / assertion.EXACT_REPLAY_STATE_NAME).write_text("{}")
                with self.assertRaises(assertion.TransportAssertionError):
                    assertion.consume_assertion(**first, session_id=tool_name, now_unix=104)
                shutil.rmtree(exact_root)
                for item in (first, packet(new_runtime, "after-loss", 104)):
                    with self.assertRaisesRegex(assertion.TransportAssertionError,
                                                "initialized exact replay state missing"):
                        assertion.consume_assertion(**item, session_id=tool_name, now_unix=104)
                self.assertFalse(exact_root.exists())
                self.assertEqual(assertion._replay_filter_path().read_bytes(), legacy)

        for tool_name in ("grabowski_task_cancel", "grabowski_task_resume",
                          "grabowski_task_reconcile_resume", "grabowski_job_start"):
            self.assertEqual("durable_transport_replay", assertion._replay_policy_for_call(
                tool_name, {"task_id": "a" * 24}))

    def test_domain_delegated_request_does_not_open_legacy_filter(self) -> None:
        item = _task_start_evidence(now=100, session_id="no-bloom")
        with mock.patch.object(
            assertion, "_open_replay_filter", side_effect=AssertionError("legacy filter opened")
        ):
            self.assertEqual(
                assertion.consume_assertion(**item, now_unix=100)["state"], "consumed"
            )
            with self.assertRaises(assertion.TransportAssertionReplay):
                assertion.consume_assertion(**item, now_unix=101)

    def test_task_start_ignores_historical_body_quarantine_for_fresh_request(
        self,
    ) -> None:
        session_id = "task-start-migration-session"
        item = _task_start_evidence(now=100, session_id=session_id)
        assertion.STATE_ROOT.mkdir(mode=0o700)
        assertion._consume_replay_filter(
            (
                (
                    SCOPE,
                    assertion._stable_scope_replay_id(
                        str(item["body_sha256"]),
                        session_id=session_id,
                    ),
                ),
            )
        )

        evidence = assertion.consume_assertion(
            **item,
            session_id=session_id,
            now_unix=100,
        )
        self.assertEqual(evidence["state"], "consumed")
        self.assertTrue(evidence["single_use"])
        self.assertEqual(evidence["replay_policy"], "domain_delegated")

    def test_sessionless_task_start_exact_request_is_single_use(self) -> None:
        item = _task_start_evidence(now=100, session_id="")
        first = assertion.consume_assertion(**item, now_unix=100)
        self.assertEqual(first["state"], "consumed")
        self.assertTrue(first["single_use"])

        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(**item, now_unix=101)

        fresh = _task_start_evidence(
            now=101,
            session_id="",
            rpc_request_id="task-start-rpc-fresh",
            body=str(item["body_sha256"]),
        )
        self.assertNotEqual(item["request_id"], fresh["request_id"])
        retried = assertion.consume_assertion(**fresh, now_unix=101)
        self.assertEqual(retried["state"], "consumed")
        self.assertTrue(retried["single_use"])
        self.assertEqual(retried["replay_policy"], "domain_delegated")

    def test_non_task_mutation_replay_remains_durable_after_time(self) -> None:
        first = _evidence(44, now=100)
        assertion.consume_assertion(**first, now_unix=100)
        later = _evidence(44, now=5000)
        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(**later, now_unix=5000)

    def test_same_body_is_independent_across_mcp_sessions(self) -> None:
        body = hashlib.sha256(b"same-logical-tool-body").hexdigest()

        def evidence_for(session_id: str) -> dict[str, object]:
            item = _evidence(30)
            item["body_sha256"] = body
            item["request_id"] = assertion.derive_request_id(
                secret=SECRET,
                session_id=session_id,
                rpc_request_id="1",
                body_sha256=body,
            )
            item["mac_sha256"] = assertion.assertion_mac(
                secret=SECRET,
                request_id=str(item["request_id"]),
                issued_at_unix=int(item["issued_at_unix"]),
                audience=assertion.ASSERTION_AUDIENCE,
                tool_name=str(item["tool_name"]),
                arguments_sha256=str(item["arguments_sha256"]),
                body_sha256=body,
                runtime_binding_sha256=RUNTIME,
            )
            return item

        first = evidence_for("mcp-session-a")
        second = evidence_for("mcp-session-b")
        self.assertNotEqual(first["request_id"], second["request_id"])
        assertion.consume_assertion(
            **first, session_id="mcp-session-a", now_unix=101
        )
        consumed = assertion.consume_assertion(
            **second, session_id="mcp-session-b", now_unix=101
        )
        self.assertEqual(consumed["state"], "consumed")

    def test_long_mcp_session_id_preserves_replay_semantics(self) -> None:
        body = hashlib.sha256(b"long-mcp-session-replay").hexdigest()
        session_id = "session-" + "x" * 600

        first = _evidence(33)
        first["body_sha256"] = body
        first["request_id"] = assertion.derive_request_id(
            secret=SECRET,
            session_id=session_id,
            rpc_request_id="1",
            body_sha256=body,
        )
        first["mac_sha256"] = assertion.assertion_mac(
            secret=SECRET,
            request_id=str(first["request_id"]),
            issued_at_unix=int(first["issued_at_unix"]),
            audience=assertion.ASSERTION_AUDIENCE,
            tool_name=str(first["tool_name"]),
            arguments_sha256=str(first["arguments_sha256"]),
            body_sha256=body,
            runtime_binding_sha256=RUNTIME,
        )
        consumed = assertion.consume_assertion(
            **first, session_id=session_id, now_unix=101
        )
        self.assertEqual(consumed["state"], "consumed")

        replay = dict(first)
        replay["request_id"] = assertion.derive_request_id(
            secret=SECRET,
            session_id=session_id,
            rpc_request_id="2",
            body_sha256=body,
        )
        replay["mac_sha256"] = assertion.assertion_mac(
            secret=SECRET,
            request_id=str(replay["request_id"]),
            issued_at_unix=int(replay["issued_at_unix"]),
            audience=assertion.ASSERTION_AUDIENCE,
            tool_name=str(replay["tool_name"]),
            arguments_sha256=str(replay["arguments_sha256"]),
            body_sha256=body,
            runtime_binding_sha256=RUNTIME,
        )
        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(
                **replay, session_id=session_id, now_unix=101
            )

    def test_same_session_replay_survives_secret_rotation(self) -> None:
        body = hashlib.sha256(b"same-session-rotated-secret").hexdigest()
        session_id = "stable-mcp-session"

        first = _evidence(31)
        first["body_sha256"] = body
        first["request_id"] = assertion.derive_request_id(
            secret=SECRET,
            session_id=session_id,
            rpc_request_id="1",
            body_sha256=body,
        )
        first["mac_sha256"] = assertion.assertion_mac(
            secret=SECRET,
            request_id=str(first["request_id"]),
            issued_at_unix=int(first["issued_at_unix"]),
            audience=assertion.ASSERTION_AUDIENCE,
            tool_name=str(first["tool_name"]),
            arguments_sha256=str(first["arguments_sha256"]),
            body_sha256=body,
            runtime_binding_sha256=RUNTIME,
        )
        assertion.consume_assertion(
            **first, session_id=session_id, now_unix=101
        )

        rotated = dict(first)
        rotated_secret = "B" * 43
        rotated["secret"] = rotated_secret
        rotated["request_id"] = assertion.derive_request_id(
            secret=rotated_secret,
            session_id=session_id,
            rpc_request_id="1",
            body_sha256=body,
        )
        self.assertNotEqual(first["request_id"], rotated["request_id"])
        rotated["mac_sha256"] = assertion.assertion_mac(
            secret=rotated_secret,
            request_id=str(rotated["request_id"]),
            issued_at_unix=int(rotated["issued_at_unix"]),
            audience=assertion.ASSERTION_AUDIENCE,
            tool_name=str(rotated["tool_name"]),
            arguments_sha256=str(rotated["arguments_sha256"]),
            body_sha256=body,
            runtime_binding_sha256=RUNTIME,
        )
        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(
                **rotated, session_id=session_id, now_unix=101
            )

    def test_pre_upgrade_v1_replay_survives_secret_rotation(self) -> None:
        body = hashlib.sha256(b"pre-upgrade-v1-session-replay").hexdigest()
        session_id = "stable-pre-upgrade-session"
        rpc_request_id = "rpc-pre-upgrade"

        first = _evidence(32)
        first["body_sha256"] = body
        first["request_id"] = assertion.derive_request_id(
            secret=SECRET,
            session_id=session_id,
            rpc_request_id=rpc_request_id,
            body_sha256=body,
        )
        first["mac_sha256"] = assertion.assertion_mac(
            secret=SECRET,
            request_id=str(first["request_id"]),
            issued_at_unix=int(first["issued_at_unix"]),
            audience=assertion.ASSERTION_AUDIENCE,
            tool_name=str(first["tool_name"]),
            arguments_sha256=str(first["arguments_sha256"]),
            body_sha256=body,
            runtime_binding_sha256=RUNTIME,
        )

        # Exact pre-upgrade key set: the token-dependent request-id key plus
        # the stable v1 body key. No v2 session/body key existed yet.
        assertion.STATE_ROOT.mkdir(mode=0o700)
        assertion._consume_replay_filter(
            (
                (
                    assertion._replay_scope_sha256(SECRET),
                    str(first["request_id"]),
                ),
                (SCOPE, assertion._stable_scope_replay_id(body)),
            )
        )

        rotated_secret = "B" * 43
        rotated = dict(first)
        rotated["secret"] = rotated_secret
        rotated["request_id"] = assertion.derive_request_id(
            secret=rotated_secret,
            session_id=session_id,
            rpc_request_id=rpc_request_id,
            body_sha256=body,
        )
        self.assertNotEqual(first["request_id"], rotated["request_id"])
        rotated["mac_sha256"] = assertion.assertion_mac(
            secret=rotated_secret,
            request_id=str(rotated["request_id"]),
            issued_at_unix=int(rotated["issued_at_unix"]),
            audience=assertion.ASSERTION_AUDIENCE,
            tool_name=str(rotated["tool_name"]),
            arguments_sha256=str(rotated["arguments_sha256"]),
            body_sha256=body,
            runtime_binding_sha256=RUNTIME,
        )

        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(
                **rotated, session_id=session_id, now_unix=101
            )

    def test_legacy_tombstone_remains_authoritative(self) -> None:
        item = _evidence(2)
        assertion.STATE_ROOT.mkdir(mode=0o700)
        scope_dir = assertion.STATE_ROOT / SCOPE
        scope_dir.mkdir(mode=0o700)
        receipt = {
            "request_id": item["request_id"],
            "client_scope_sha256": SCOPE,
            "tool_name": item["tool_name"],
            "arguments_sha256": item["arguments_sha256"],
            "body_sha256": item["body_sha256"],
            "runtime_binding_sha256": RUNTIME,
        }
        path = scope_dir / f"{item['request_id']}.json"
        path.write_text(json.dumps(receipt), encoding="utf-8")
        path.chmod(0o600)
        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(**item, now_unix=101)
        self.assertFalse(
            (assertion.STATE_ROOT / assertion.REPLAY_FILTER_FILENAME).exists()
        )

    def test_legacy_tombstone_survives_client_scope_restart(self) -> None:
        item = _evidence(3)
        assertion.STATE_ROOT.mkdir(mode=0o700)
        old_scope = "9" * 64
        scope_dir = assertion.STATE_ROOT / old_scope
        scope_dir.mkdir(mode=0o700)
        receipt = {
            "request_id": item["request_id"],
            "client_scope_sha256": old_scope,
            "tool_name": item["tool_name"],
            "arguments_sha256": item["arguments_sha256"],
            "body_sha256": item["body_sha256"],
            "runtime_binding_sha256": RUNTIME,
        }
        path = scope_dir / f"{item['request_id']}.json"
        path.write_text(json.dumps(receipt), encoding="utf-8")
        path.chmod(0o600)
        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(**item, now_unix=101)
        self.assertFalse(
            (assertion.STATE_ROOT / assertion.REPLAY_FILTER_FILENAME).exists()
        )

    def test_legacy_tombstone_survives_secret_rotation(self) -> None:
        item = _evidence(14)
        session_id = "legacy-connector-session"
        rpc_request_id = "legacy-rpc-14"
        item["request_id"] = assertion.derive_request_id(
            secret=SECRET,
            session_id=session_id,
            rpc_request_id=rpc_request_id,
            body_sha256=str(item["body_sha256"]),
        )
        item["mac_sha256"] = assertion.assertion_mac(
            secret=SECRET,
            request_id=str(item["request_id"]),
            issued_at_unix=int(item["issued_at_unix"]),
            audience=assertion.ASSERTION_AUDIENCE,
            tool_name=str(item["tool_name"]),
            arguments_sha256=str(item["arguments_sha256"]),
            body_sha256=str(item["body_sha256"]),
            runtime_binding_sha256=RUNTIME,
        )
        assertion.STATE_ROOT.mkdir(mode=0o700)
        old_scope = "8" * 64
        scope_dir = assertion.STATE_ROOT / old_scope
        scope_dir.mkdir(mode=0o700)
        receipt = {
            "request_id": item["request_id"],
            "client_scope_sha256": old_scope,
            "tool_name": item["tool_name"],
            "arguments_sha256": item["arguments_sha256"],
            "body_sha256": item["body_sha256"],
            "runtime_binding_sha256": RUNTIME,
        }
        path = scope_dir / f"{item['request_id']}.json"
        path.write_text(json.dumps(receipt), encoding="utf-8")
        path.chmod(0o600)

        rotated_secret = "B" * 43
        rotated = dict(item)
        rotated["secret"] = rotated_secret
        rotated["client_scope_sha256"] = "7" * 64
        rotated["request_id"] = assertion.derive_request_id(
            secret=rotated_secret,
            session_id=session_id,
            rpc_request_id=rpc_request_id,
            body_sha256=str(rotated["body_sha256"]),
        )
        self.assertNotEqual(item["request_id"], rotated["request_id"])
        rotated["mac_sha256"] = assertion.assertion_mac(
            secret=rotated_secret,
            request_id=str(rotated["request_id"]),
            issued_at_unix=int(rotated["issued_at_unix"]),
            audience=assertion.ASSERTION_AUDIENCE,
            tool_name=str(rotated["tool_name"]),
            arguments_sha256=str(rotated["arguments_sha256"]),
            body_sha256=str(rotated["body_sha256"]),
            runtime_binding_sha256=RUNTIME,
        )
        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(**rotated, now_unix=101)
        self.assertFalse(
            (assertion.STATE_ROOT / assertion.REPLAY_FILTER_FILENAME).exists()
        )

    def test_existing_v1_filter_is_migrated_without_losing_replay_bits(self) -> None:
        item = _evidence(5)
        assertion.STATE_ROOT.mkdir(mode=0o700)
        path = assertion.STATE_ROOT / assertion.REPLAY_FILTER_FILENAME
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.ftruncate(fd, assertion.REPLAY_FILTER_TOTAL_BYTES)
            os.pwrite(fd, assertion.REPLAY_FILTER_HEADER, 0)
            replay_scope = assertion._replay_scope_sha256(SECRET)
            for bit in assertion._replay_filter_positions(
                replay_scope, str(item["request_id"])
            ):
                offset = assertion.REPLAY_FILTER_HEADER_BYTES + bit // 8
                current = os.pread(fd, 1, offset)[0]
                os.pwrite(fd, bytes((current | (1 << (bit % 8)),)), offset)
            os.fsync(fd)
        finally:
            os.close(fd)
        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(**item, now_unix=101)
        self.assertTrue(
            (
                assertion.STATE_ROOT
                / assertion.REPLAY_FILTER_INTEGRITY_MARKER_FILENAME
            ).is_file()
        )

    def test_data_page_corruption_fails_closed(self) -> None:
        item = _evidence(6)
        assertion.consume_assertion(**item, now_unix=101)
        replay_scope = assertion._replay_scope_sha256(SECRET)
        bit = assertion._replay_filter_positions(
            replay_scope, str(item["request_id"])
        )[0]
        offset = assertion.REPLAY_FILTER_HEADER_BYTES + bit // 8
        fd = os.open(assertion._replay_filter_path(), os.O_RDWR)
        try:
            current = os.pread(fd, 1, offset)[0]
            os.pwrite(fd, bytes((current & ~(1 << (bit % 8)),)), offset)
            os.fsync(fd)
        finally:
            os.close(fd)
        with self.assertRaisesRegex(
            assertion.TransportAssertionError, "integrity mismatch"
        ):
            assertion.consume_assertion(**item, now_unix=101)

    def test_crash_window_after_data_fsync_fails_closed(self) -> None:
        assertion.consume_assertion(**_evidence(7), now_unix=101)
        interrupted = _evidence(8)
        original = assertion._pwrite_exact

        def fail_integrity_write(
            fd: int, value: bytes, offset: int, label: str
        ) -> None:
            if label == "transport replay integrity digest":
                raise OSError("simulated crash before integrity durability")
            original(fd, value, offset, label)

        with mock.patch.object(
            assertion, "_pwrite_exact", side_effect=fail_integrity_write
        ):
            with self.assertRaisesRegex(OSError, "simulated crash"):
                assertion.consume_assertion(**interrupted, now_unix=101)
        with self.assertRaisesRegex(
            assertion.TransportAssertionError, "mutation was interrupted"
        ):
            assertion.consume_assertion(**_evidence(14), now_unix=101)

    def test_integrity_metadata_cannot_be_silently_recreated(self) -> None:
        assertion.consume_assertion(**_evidence(9), now_unix=101)
        assertion._replay_filter_integrity_path().unlink()
        with self.assertRaisesRegex(
            assertion.TransportAssertionError, "required but missing"
        ):
            assertion.consume_assertion(**_evidence(10), now_unix=101)

    def test_integrity_root_cannot_be_silently_recreated(self) -> None:
        assertion.consume_assertion(**_evidence(15), now_unix=101)
        assertion._replay_filter_integrity_root_path().unlink()
        with self.assertRaisesRegex(
            assertion.TransportAssertionError, "required but missing"
        ):
            assertion.consume_assertion(**_evidence(16), now_unix=101)

    def test_digest_table_corruption_blocks_an_unrelated_request(self) -> None:
        assertion.consume_assertion(**_evidence(17), now_unix=101)
        integrity_path = assertion._replay_filter_integrity_path()
        fd = os.open(integrity_path, os.O_RDWR)
        try:
            offset = assertion.REPLAY_FILTER_INTEGRITY_TOTAL_BYTES - 1
            current = os.pread(fd, 1, offset)
            os.pwrite(fd, bytes((current[0] ^ 1,)), offset)
            os.fsync(fd)
        finally:
            os.close(fd)
        with self.assertRaisesRegex(
            assertion.TransportAssertionError, "integrity root mismatch"
        ):
            assertion.consume_assertion(**_evidence(18), now_unix=101)

    def test_secret_rotation_retains_stable_scope_replay(self) -> None:
        item = _evidence(11)
        session_id = "connector-session"
        rpc_request_id = "rpc-11"
        item["request_id"] = assertion.derive_request_id(
            secret=SECRET,
            session_id=session_id,
            rpc_request_id=rpc_request_id,
            body_sha256=str(item["body_sha256"]),
        )
        item["mac_sha256"] = assertion.assertion_mac(
            secret=SECRET,
            request_id=str(item["request_id"]),
            issued_at_unix=int(item["issued_at_unix"]),
            audience=assertion.ASSERTION_AUDIENCE,
            tool_name=str(item["tool_name"]),
            arguments_sha256=str(item["arguments_sha256"]),
            body_sha256=str(item["body_sha256"]),
            runtime_binding_sha256=RUNTIME,
        )
        assertion.consume_assertion(**item, now_unix=101)
        rotated_secret = "B" * 43
        rotated = dict(item)
        rotated["secret"] = rotated_secret
        rotated["request_id"] = assertion.derive_request_id(
            secret=rotated_secret,
            session_id=session_id,
            rpc_request_id=rpc_request_id,
            body_sha256=str(rotated["body_sha256"]),
        )
        self.assertNotEqual(item["request_id"], rotated["request_id"])
        rotated["mac_sha256"] = assertion.assertion_mac(
            secret=rotated_secret,
            request_id=str(rotated["request_id"]),
            issued_at_unix=int(rotated["issued_at_unix"]),
            audience=assertion.ASSERTION_AUDIENCE,
            tool_name=str(rotated["tool_name"]),
            arguments_sha256=str(rotated["arguments_sha256"]),
            body_sha256=str(rotated["body_sha256"]),
            runtime_binding_sha256=RUNTIME,
        )
        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(**rotated, now_unix=101)

    def test_parent_and_filter_metadata_fsync_order(self) -> None:
        parent = assertion.STATE_ROOT.parent
        directory_fsyncs: list[Path] = []
        real_directory_fsync = assertion._fsync_directory

        def record_directory_fsync(path: Path) -> None:
            directory_fsyncs.append(path)
            real_directory_fsync(path)

        with mock.patch.object(
            assertion, "_fsync_directory", side_effect=record_directory_fsync
        ):
            assertion.consume_assertion(**_evidence(12), now_unix=101)
        self.assertIn(parent, directory_fsyncs)
        self.assertLess(
            directory_fsyncs.index(parent),
            directory_fsyncs.index(assertion.STATE_ROOT),
        )

        fsync_targets: list[str] = []
        real_fsync = os.fsync

        def record_fsync(fd: int) -> None:
            fsync_targets.append(os.readlink(f"/proc/self/fd/{fd}"))
            real_fsync(fd)

        with mock.patch.object(assertion.os, "fsync", side_effect=record_fsync):
            assertion.consume_assertion(**_evidence(13), now_unix=101)
        filter_path = str(assertion._replay_filter_path())
        integrity_path = str(assertion._replay_filter_integrity_path())
        self.assertLess(
            max(index for index, path in enumerate(fsync_targets) if path == filter_path),
            max(
                index
                for index, path in enumerate(fsync_targets)
                if path == integrity_path
            ),
        )

    def test_corrupt_existing_filter_fails_closed(self) -> None:
        assertion.STATE_ROOT.mkdir(mode=0o700)
        path = assertion.STATE_ROOT / assertion.REPLAY_FILTER_FILENAME
        with path.open("wb") as handle:
            handle.truncate(assertion.REPLAY_FILTER_TOTAL_BYTES)
        path.chmod(0o600)
        with self.assertRaisesRegex(
            assertion.TransportAssertionError, "header mismatch"
        ):
            assertion.consume_assertion(**_evidence(9), now_unix=101)


if __name__ == "__main__":
    unittest.main()