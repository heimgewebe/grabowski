from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import tempfile
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

import grabowski_bureau_runtime_refresh_reconcile as rr

SOURCE = "1" * 40
MAIN = "2" * 40
TARGET = "3" * 64
INTENT = "4" * 64
RESULT = "5" * 64
EXECUTOR = "6" * 24
KEYS = ["path:/a", "path:/b"]
LEGACY_AUTHORITY = "BUREAU-RUNTIME-REFRESH-STANDBY-" + SOURCE[:12].upper()


def stamp(seconds):
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()


class Fake:
    def __init__(self):
        self.obs = {
            "status": "candidate", "deployed_source_commit": SOURCE,
            "main_commit": MAIN, "target_sha256": TARGET,
        }
        self.intents = {}
        self.routine = True
        self.started = False
        self.apply_result = None
        self.launches = []
        self.prepares = []
        self.releases = []
        self.closeouts = []
        self.status_reads = []
        self.launch_error = None
        self.executor_state = "running"
        self.lifecycle_valid = True
        self.terminal_outcome_sha = None
        self.pre_effect_reason = None
        self.pre_effect_releases = []
        self.release_state = "complete"
        self.closeout_pending = False

    async def observe(self):
        return dict(self.obs)

    async def supports_routine(self):
        return self.routine

    async def prepare(self, observation):
        sha = f"{len(self.prepares) + 1:064x}"
        self.prepares.append(sha)
        self.intents[sha] = {
            "intent_sha256": sha,
            "authority_mode": "reserved_executor",
            "target_sha256": observation["target_sha256"],
            "expected_deployed_source_commit": observation["deployed_source_commit"],
            "main_commit": observation["main_commit"],
            "expires_at": stamp(900),
            "merged_at": stamp(-60),
            "required_resource_keys": KEYS,
        }
        return self.intents[sha]

    def intent(self, sha):
        return self.intents[sha]

    def result(self, intent):
        return self.apply_result

    def attempt_started(self, intent):
        return self.started

    def target_attempt_exists(self, target_sha256):
        return self.started

    async def launch(self, intent):
        self.launches.append(intent["intent_sha256"])
        if self.launch_error:
            raise self.launch_error
        return EXECUTOR

    async def task_status(self, task_id):
        self.status_reads.append(task_id)
        return {
            "task_id": task_id, "state": self.executor_state,
            "closeout": {
                "terminal": self.executor_state not in rr.ACTIVE,
                "lifecycle_evidence_valid": self.lifecycle_valid,
                "outcome_receipt_sha256": self.terminal_outcome_sha,
            },
        }

    async def release(self, result):
        self.releases.append(result["result_sha256"])
        owner = "runtime-refresh:" + result["intent_sha256"][:16]
        if self.release_state == "complete":
            return {"state": "complete", "resource_keys": KEYS, "owner_id": owner,
                    "released": [{"resource_key": key} for key in KEYS], "retained": []}
        return {"state": self.release_state, "resource_keys": KEYS, "released": [],
                "owner_id": owner,
                "retained": [{"resource_key": key, "reason": "owner_changed"} for key in KEYS]}

    async def release_pre_effect(self, intent, task_id, outcome_sha):
        self.pre_effect_releases.append((intent["intent_sha256"], task_id, outcome_sha))
        if self.pre_effect_reason is None:
            return {}
        return {"state": "complete", "resource_keys": KEYS,
                "owner_id": "runtime-refresh:" + intent["intent_sha256"][:16],
                "released": [{"resource_key": key} for key in KEYS], "retained": [],
                "terminal_evidence": {
                    "kind": "grabowski_runtime_refresh_pre_effect_terminal",
                    "intent_sha256": intent["intent_sha256"], "target_sha256": intent["target_sha256"],
                    "executor_task_id": task_id, "outcome_receipt_sha256": outcome_sha,
                    "effect_started": False, "reason_code": self.pre_effect_reason,
                }}

    async def closeout(self, intent, result):
        self.closeouts.append(result["result_sha256"])
        if self.closeout_pending:
            return {"status": "running"}
        return {
            "closeout": {"status": "verified", "runtime_result_sha256": result["result_sha256"],
                         "target_sha256": intent["target_sha256"],
                         "intent_sha256": intent["intent_sha256"],
                         "source_commit": intent["main_commit"]},
            "task_id": intent["approval_task_id"],
        }

    def complete(self, cp):
        intent = self.intent(cp.load()["intent_sha256"])
        self.apply_result = {
            **intent, "status": "deployed", "effect_started": True,
            "result_sha256": RESULT,
            "execution_context_preflight": {
                "systemd_unit": f"grabowski-task-{EXECUTOR}-a1.service",
            },
        }
        self.executor_state = "completed"


def tick(native, cp):
    return asyncio.run(rr.reconcile(native, cp))


class ReconcileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.native = Fake()
        self.cp = rr.Checkpoint(Path(self.temp.name) / "checkpoint.json")

    def tick(self):
        return tick(self.native, self.cp)

    def test_already_current_is_effect_free(self):
        self.native.obs["status"] = "already_current"
        self.assertEqual(self.tick()["status"], "already_current")
        self.assertEqual(self.native.prepares, [])
        self.assertEqual(self.native.launches, [])
        self.assertIsNone(self.cp.load())

    def test_current_does_not_depend_on_capability_probe(self):
        self.native.obs["status"] = "already_current"
        self.native.supports_routine = AsyncMock(side_effect=RuntimeError("help unavailable"))
        result = self.tick()
        self.assertEqual(result["status"], "already_current")
        self.assertFalse(result["degraded"])
        self.native.supports_routine.assert_not_awaited()
        self.assertEqual(self.native.launches, [])

    def test_unsupported_current_is_healthy(self):
        self.native.routine = False
        self.native.obs["status"] = "already_current"
        self.assertEqual(self.tick()["status"], "already_current")
        self.assertEqual(self.native.prepares, [])

    def test_two_successive_routine_releases_need_no_standby_or_closeout(self):
        self.native.routine = True
        for source, target, target_sha in ((SOURCE, MAIN, TARGET), (MAIN, "8" * 40, "9" * 64)):
            self.native.obs.update(deployed_source_commit=source, main_commit=target,
                                   target_sha256=target_sha)
            self.native.apply_result = None
            self.native.executor_state = "running"
            self.assertEqual(self.tick()["status"], "running")
            intent = self.native.intent(self.cp.load()["intent_sha256"])
            self.assertEqual(intent["authority_mode"], "reserved_executor")
            self.assertNotIn("approval_task_id", intent)
            self.native.complete(self.cp)
            outcome = self.tick()
            self.assertEqual(outcome["status"], "deployed")
            self.assertNotIn("successor", outcome)
            self.assertIsNone(self.cp.load())
        self.assertEqual(self.native.closeouts, [])
        self.assertEqual(len(self.native.launches), 2)
        self.assertEqual(len(self.native.releases), 2)

    def seed_legacy_executor(self):
        # Represent a genuine pre-upgrade checkpoint; no new legacy launch.
        intent = asyncio.run(self.native.prepare(self.native.obs))
        del intent["authority_mode"]
        intent["approval_task_id"] = LEGACY_AUTHORITY
        self.cp.save({"intent_sha256": intent["intent_sha256"],
                      "task_id": EXECUTOR, "phase": "running"})
        self.native.complete(self.cp)

    def test_existing_legacy_executor_finishes_legacy_closeout_after_upgrade(self):
        self.seed_legacy_executor()
        self.assertEqual(self.tick()["status"], "deployed")
        self.assertEqual(self.native.closeouts, [RESULT])
        self.assertEqual(self.native.launches, [])
        self.assertIsNone(self.cp.load())

    def test_unsupported_candidate_never_prepares_or_launches_legacy_authority(self):
        self.native.routine = False
        result = self.tick()
        self.assertEqual(result["status"], "routine_authority_unavailable")
        self.assertTrue(result["degraded"])
        self.assertEqual(self.native.prepares, [])
        self.assertEqual(self.native.launches, [])

    def test_prepared_legacy_intent_is_replaced_without_launch(self):
        intent = asyncio.run(self.native.prepare(self.native.obs))
        del intent["authority_mode"]
        intent["approval_task_id"] = LEGACY_AUTHORITY
        self.cp.save({"intent_sha256": intent["intent_sha256"],
                      "task_id": None, "phase": "prepared"})
        self.assertEqual(self.tick()["status"], "running")
        self.assertEqual(self.native.launches, [self.native.prepares[-1]])
        self.assertNotEqual(self.native.prepares[0], self.native.prepares[-1])
        self.assertNotIn("approval_task_id", self.native.intent(self.native.launches[0]))

    def test_routine_target_attempt_denial_is_visible_and_never_ignored(self):
        self.native.routine = True
        self.native.launch_error = rr.NativePrelaunchDenied("target_attempt_exists")
        outcome = self.tick()
        self.assertEqual(outcome["status"], "target_has_existing_attempt")
        self.assertTrue(outcome["degraded"])
        # Another executor committed the target ledger before launch admission.
        self.native.started = True
        self.assertEqual(self.tick()["status"], "target_has_existing_attempt")
        self.assertEqual(len(self.native.prepares), 1)
        self.assertEqual(len(self.native.launches), 1)

    def test_routine_failed_receipt_releases_without_retry(self):
        self.native.routine = True
        self.tick()
        self.native.complete(self.cp)
        self.native.apply_result.update(status="failed", effect_started=False)
        self.native.executor_state = "failed"
        self.native.started = True
        outcome = self.tick()
        self.assertEqual(outcome["status"], "target_has_existing_attempt")
        self.assertTrue(outcome["degraded"])
        self.assertEqual(self.native.releases, [RESULT])
        self.assertIsNone(self.cp.load())
        self.assertEqual(self.tick()["status"], "target_has_existing_attempt")
        self.assertEqual(len(self.native.prepares), 1)
        self.assertEqual(len(self.native.launches), 1)

    def test_complete_native_chain(self):
        for status in ("candidate", "alert"):
            with self.subTest(status=status):
                self.native = Fake()
                self.native.obs["status"] = status
                result = self.tick()
                self.assertEqual(result["status"], "running")
                self.assertEqual(result["degraded"], status == "alert")
                self.assertEqual(len(self.native.launches), 1)
                self.assertEqual(self.tick()["status"], "running")
                self.native.complete(self.cp)
                result = self.tick()
                self.assertEqual(result["status"], "deployed")
                self.assertNotIn("successor", result)
                self.assertEqual(self.native.releases, [RESULT])
                self.assertEqual(self.native.closeouts, [])
                self.assertIsNone(self.cp.load())

    def test_native_no_effect_success_releases_without_deployment(self):
        self.tick()
        self.native.complete(self.cp)
        self.native.apply_result.update(status="already_current", effect_started=False)
        outcome = self.tick()
        self.assertEqual(outcome["status"], "already_current")
        self.assertEqual(outcome["result_sha256"], RESULT)
        self.assertEqual(self.native.releases, [RESULT])
        self.assertEqual(self.native.closeouts, [])
        self.assertIsNone(self.cp.load())
        self.assertEqual(len(self.native.launches), 1)

    def test_no_effect_with_effect_started_never_releases(self):
        self.tick()
        self.native.complete(self.cp)
        self.native.apply_result.update(status="already_current", effect_started=True)
        self.assertEqual(self.tick()["status"], "terminal_without_proven_deploy")
        self.assertEqual(self.native.releases, [])
        self.assertIsNotNone(self.cp.load())

    def test_conflict_defers_and_reuses_preparation(self):
        # The fake has no advisory inventory API: conflict detection belongs
        # exclusively to the atomic reserved executor prelaunch contract.
        self.native.launch_error = rr.NativePrelaunchDenied("resource_conflict")
        self.assertEqual(self.tick()["status"], "deferred_conflict")
        self.assertEqual(self.tick()["status"], "deferred_conflict")
        self.assertEqual(len(self.native.prepares), 1)
        first = self.native.prepares[0]
        self.assertEqual(self.native.launches, [first, first])
        self.assertEqual(self.native.releases, [])
        self.assertEqual(self.cp.load()["phase"], "prepared")
        self.assertIsNone(self.cp.load()["task_id"])
        self.native.launch_error = None
        self.assertEqual(self.tick()["status"], "running")
        self.assertEqual(self.native.launches, [first, first, first])

    def test_new_main_supersedes_unstarted_intent(self):
        self.native.launch_error = rr.NativePrelaunchDenied("resource_conflict")
        self.assertEqual(self.tick()["status"], "deferred_conflict")
        old = self.cp.load()["intent_sha256"]
        self.native.obs.update(target_sha256="7" * 64, main_commit="8" * 40)
        self.native.launch_error = None
        self.assertEqual(self.tick()["status"], "running")
        self.assertNotEqual(self.cp.load()["intent_sha256"], old)
        self.assertEqual(self.native.launches, [old, self.native.prepares[-1]])

    def test_expired_preparation_replaced(self):
        self.native.launch_error = rr.NativePrelaunchDenied("resource_conflict")
        self.assertEqual(self.tick()["status"], "deferred_conflict")
        self.native.intents[self.native.prepares[0]]["expires_at"] = stamp(20)
        self.native.launch_error = None
        self.assertEqual(self.tick()["status"], "running")
        self.assertEqual(len(self.native.prepares), 2)
        self.assertEqual(self.native.launches, self.native.prepares)

    def test_existing_attempt_never_launches(self):
        self.native.started = True
        self.assertEqual(self.tick()["status"], "target_has_existing_attempt")
        self.assertFalse(self.native.launches)

    def test_unknown_launch_outcome_never_relaunches(self):
        self.native.launch_error = rr.ReconcileError("lost reply")
        with self.assertRaises(rr.ReconcileError):
            self.tick()
        self.assertEqual(self.cp.load()["phase"], "launching")
        self.assertEqual(self.tick()["status"], "launch_outcome_unknown")
        self.assertEqual(len(self.native.launches), 1)

    def test_lost_launch_reply_recovers_only_exact_native_result(self):
        self.native.launch_error = rr.ReconcileError("lost reply")
        with self.assertRaises(rr.ReconcileError):
            self.tick()
        self.native.complete(self.cp)
        self.assertEqual(self.tick()["status"], "deployed")
        self.assertEqual(len(self.native.launches), 1)

    def test_lost_launch_does_not_observe_foreign_executor(self):
        self.native.launch_error = rr.ReconcileError("lost reply")
        with self.assertRaises(rr.ReconcileError):
            self.tick()
        self.native.complete(self.cp)
        self.native.apply_result["intent_sha256"] = "9" * 64
        with self.assertRaises(rr.ReconcileError):
            self.tick()
        self.assertEqual(self.native.status_reads, [])
        self.assertEqual(self.native.releases, [])

    def test_unclear_terminal_reports_typed_cause_without_free_text(self):
        self.tick()
        self.native.complete(self.cp)
        self.native.apply_result.update(
            status="unclear",
            effect_started=True,
            error={
                "code": "reference-mutation-lock-busy",
                "message": "reference mutation root is busy: /home/alex/secret path",
                "details": {"cause": {"code": "scheduler-convergence-unexpected"}},
            },
        )
        outcome = self.tick()
        self.assertEqual(outcome["status"], "terminal_without_proven_deploy")
        self.assertEqual(outcome["result_status"], "unclear")
        self.assertIs(outcome["effect_started"], True)
        self.assertEqual(outcome["error_code"], "reference-mutation-lock-busy")
        self.assertEqual(outcome["error_cause_code"], "scheduler-convergence-unexpected")
        self.assertNotIn("secret", json.dumps(outcome))
        self.assertFalse(self.native.releases)
        self.assertIsNotNone(self.cp.load())

    def test_result_cause_rejects_untyped_codes(self):
        self.assertEqual(rr.result_cause(None), {"result_status": None})
        cause = rr.result_cause({"status": "Bad Status", "error": {"code": "has space"}})
        self.assertEqual(cause, {"result_status": "invalid"})

    def test_unproven_terminal_never_releases(self):
        self.tick()
        self.native.complete(self.cp)
        self.native.lifecycle_valid = False
        self.assertEqual(self.tick()["status"], "executor_outcome_unknown")
        self.assertFalse(self.native.releases)

    def test_failed_effect_never_retried(self):
        self.tick()
        self.native.executor_state = "failed"
        self.assertEqual(self.tick()["status"], "terminal_without_proven_deploy")
        self.assertEqual(self.tick()["status"], "terminal_without_proven_deploy")
        self.assertEqual(len(self.native.launches), 1)
        self.assertFalse(self.native.releases)

    def test_terminal_main_drift_reobserves_fresh_target_without_fabricated_result(self):
        self.tick()
        self.native.executor_state = "failed"
        self.native.terminal_outcome_sha = "7" * 64
        self.native.pre_effect_reason = "main-drift"
        self.assertEqual(self.tick()["status"], "deferred_terminal_main_drift")
        self.assertIsNone(self.cp.load())
        self.assertEqual(len(self.native.pre_effect_releases), 1)
        self.assertEqual(self.native.closeouts, [])
        self.native.obs.update(main_commit="8" * 40, target_sha256="9" * 64)
        self.native.executor_state = "running"
        self.assertEqual(self.tick()["status"], "running")
        self.assertEqual(len(self.native.launches), 2)
        self.assertNotEqual(self.native.launches[0], self.native.launches[1])

    def test_terminal_pre_apply_failure_defers_same_main_until_target_changes(self):
        self.tick()
        self.native.executor_state = "failed"
        self.native.terminal_outcome_sha = "7" * 64
        self.native.pre_effect_reason = "blocked_before_apply"
        self.assertEqual(self.tick()["status"], "terminal_pre_effect_blocked")
        self.assertIsNotNone(self.cp.load())
        self.assertEqual(self.tick()["status"], "terminal_pre_effect_blocked")
        self.assertEqual(len(self.native.launches), 1)
        self.native.obs.update(main_commit="8" * 40, target_sha256="9" * 64)
        self.assertEqual(self.tick()["status"], "deferred_terminal_target_changed")
        self.assertIsNone(self.cp.load())

    def test_terminal_pre_effect_without_native_proof_remains_blocked(self):
        self.tick()
        self.native.executor_state = "failed"
        self.native.terminal_outcome_sha = "7" * 64
        self.assertEqual(self.tick()["status"], "terminal_without_proven_deploy")
        self.assertIsNotNone(self.cp.load())
        self.assertEqual(len(self.native.launches), 1)

    def test_terminal_with_native_unclear_result_never_attempts_pre_effect_release(self):
        self.tick()
        self.native.complete(self.cp)
        self.native.apply_result.update(status="unclear", effect_started=True)
        self.native.executor_state = "failed"
        self.native.terminal_outcome_sha = "7" * 64
        self.native.pre_effect_reason = "main-drift"
        self.assertEqual(self.tick()["status"], "terminal_without_proven_deploy")
        self.assertFalse(self.native.pre_effect_releases)

    def test_mismatched_result_never_releases(self):
        self.tick()
        self.native.complete(self.cp)
        for field, value in (("target_sha256", "9" * 64),
                             ("intent_sha256", "9" * 64),
                             ("main_commit", "9" * 40)):
            with self.subTest(field=field):
                old = self.native.apply_result[field]
                self.native.apply_result[field] = value
                with self.assertRaises(rr.ReconcileError):
                    self.tick()
                self.native.apply_result[field] = old
        self.assertFalse(self.native.releases)

    def test_lease_release_pending_preserves_checkpoint(self):
        self.tick()
        self.native.complete(self.cp)
        self.native.release_state = "partial"
        self.assertEqual(self.tick()["status"], "lease_release_pending")
        self.assertIsNotNone(self.cp.load())
        self.assertFalse(self.native.closeouts)

    def test_legacy_closeout_running_resumes(self):
        self.seed_legacy_executor()
        self.native.closeout_pending = True
        self.assertEqual(self.tick()["status"], "closeout_running")
        self.native.closeout_pending = False
        self.assertEqual(self.tick()["status"], "deployed")
        self.assertEqual(self.native.launches, [])

    def test_legacy_mismatched_closeout_preserves_checkpoint(self):
        self.seed_legacy_executor()
        original = self.native.closeout

        async def wrong_closeout(intent, result):
            value = await original(intent, result)
            value["closeout"]["runtime_result_sha256"] = "9" * 64
            return value

        self.native.closeout = wrong_closeout
        self.assertEqual(self.tick()["status"], "authority_closeout_pending")
        self.assertIsNotNone(self.cp.load())

    def test_challenge_begin_refusal_returns_to_prepared(self):
        self.native.launch_error = rr.LaunchNotAdmitted("not invoked")
        self.assertEqual(self.tick()["status"], "launch_not_admitted")
        self.assertEqual(self.cp.load()["phase"], "prepared")
        self.native.launch_error = None
        self.assertEqual(self.tick()["status"], "running")
        self.assertEqual(len(self.native.prepares), 1)

    def test_atomic_conflict_deferral_recovers_to_deployed(self):
        self.native.launch_error = rr.NativePrelaunchDenied("resource_conflict")
        self.assertEqual(self.tick()["status"], "deferred_conflict")
        self.assertEqual(self.cp.load()["phase"], "prepared")
        first = self.cp.load()["intent_sha256"]
        self.native.launch_error = None
        self.assertEqual(self.tick()["status"], "running")
        self.assertEqual(self.native.launches, [first, first])
        self.assertEqual(len(self.native.prepares), 1)
        self.native.complete(self.cp)
        self.assertEqual(self.tick()["status"], "deployed")

    def test_stale_native_prelaunch_reobserves_fresh_target(self):
        for reason in ("intent_expiring", "authority_validation_denied"):
            with self.subTest(reason=reason):
                self.native = Fake()
                self.native.launch_error = rr.NativePrelaunchDenied(reason)
                self.assertEqual(self.tick()["status"], "deferred_stale_prelaunch")
                self.assertIsNone(self.cp.load())
                old = self.native.prepares[0]
                self.native.obs.update(target_sha256="7" * 64, main_commit="8" * 40)
                self.native.launch_error = None
                self.assertEqual(self.tick()["status"], "running")
                self.assertNotEqual(self.cp.load()["intent_sha256"], old)
                self.native.complete(self.cp)
                self.assertEqual(self.tick()["status"], "deployed")

    def test_unknown_launch_cannot_be_resolved_by_later_denial(self):
        self.native.launch_error = rr.ReconcileError("lost execute reply")
        with self.assertRaises(rr.ReconcileError):
            self.tick()
        self.native.launch_error = rr.NativePrelaunchDenied("resource_conflict")
        self.assertEqual(self.tick()["status"], "launch_outcome_unknown")
        self.assertEqual(len(self.native.launches), 1)

    def test_release_replay_already_absent(self):
        intent = {"required_resource_keys": KEYS, "intent_sha256": INTENT}
        receipt = {"state": "no_change", "resource_keys": KEYS, "released": [],
                   "owner_id": "runtime-refresh:" + INTENT[:16],
                   "retained": [{"resource_key": key, "reason": "already_absent"} for key in KEYS]}
        self.assertTrue(rr.release_complete(receipt, intent))
        receipt["retained"][1]["reason"] = "owner_changed"
        self.assertFalse(rr.release_complete(receipt, intent))
        receipt["retained"][1]["reason"] = "already_absent"
        receipt["retained"][1]["resource_key"] = KEYS[0]
        self.assertFalse(rr.release_complete(receipt, intent))

    def test_checkpoint_shape_fails_closed(self):
        self.cp.path.write_text('{"phase":"prepared","intent_sha256":"bad","task_id":null}')
        with self.assertRaises(rr.ReconcileError):
            self.cp.load()


class NativeAdapterTests(unittest.TestCase):
    def test_native_capability_detection_and_taskless_launch(self):
        native = rr.Native(None)
        native.call = AsyncMock(return_value={"bureau_runtime_refresh_routine_supported": True})
        with patch.object(rr.subprocess, "run", return_value=SimpleNamespace(
                returncode=0, stdout="usage: bureau-runtime-refresh {observe,prepare-intent,validate-intent,apply}")):
            self.assertTrue(asyncio.run(native.supports_routine()))
            native.call.return_value = {"dispatch_healthy": True}
            self.assertFalse(asyncio.run(native.supports_routine()))
        with patch.object(rr.subprocess, "run", return_value=SimpleNamespace(
                returncode=0, stdout="usage: bureau-runtime-refresh {observe,prepare-intent,apply}")):
            self.assertFalse(asyncio.run(native.supports_routine()))
        native.call = AsyncMock(return_value={"task": {"task_id": EXECUTOR}})
        intent = {"intent_sha256": INTENT, "authority_mode": "reserved_executor"}
        self.assertEqual(asyncio.run(native.launch(intent)), EXECUTOR)
        args = native.call.await_args.args[1]["argv"]
        self.assertNotIn("--lease-task-id", args)
        self.assertNotIn("--lease-owner", args)

    def test_native_launch_rejects_legacy_before_transport(self):
        native = rr.Native(None)
        native.call = AsyncMock()
        with self.assertRaisesRegex(rr.ReconcileError, "requires reserved executor"):
            asyncio.run(native.launch({"intent_sha256": INTENT,
                                       "approval_task_id": LEGACY_AUTHORITY}))
        native.call.assert_not_awaited()

    def test_native_launch_accepts_real_routine_prelaunch_denial(self):
        import grabowski_tasks as tasks
        native = rr.Native(None)
        intent = {"intent_sha256": INTENT, "target_sha256": TARGET,
                  "authority_mode": "reserved_executor"}
        request = {"expected_intent_sha256": INTENT, "lease_task_id": "",
                   "lease_owner": f"runtime-refresh:{INTENT[:16]}"}
        denial = tasks._runtime_refresh_prelaunch_denial(
            request, intent, tasks._RuntimeRefreshPrelaunchDenied(
                "target_attempt_exists", "target already attempted",
            ),
        )
        native.call = AsyncMock(return_value=denial)
        with self.assertRaises(rr.NativePrelaunchDenied) as caught:
            asyncio.run(native.launch(intent))
        self.assertEqual(caught.exception.reason_code, "target_attempt_exists")

    def test_native_reads_intent_bound_no_effect_result_and_rejects_conflict(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "no-effect-results" / (INTENT + ".json")
            path.parent.mkdir()
            result = {"status": "already_current", "effect_started": False,
                      "intent_sha256": INTENT, "target_sha256": TARGET, "main_commit": MAIN}
            result["result_sha256"] = rr._bureau_payload_digest(result, "result_sha256")
            path.write_text(json.dumps(result))
            native = rr.Native(None)
            intent = {"intent_sha256": INTENT, "target_sha256": TARGET}
            with patch.object(rr, "CANONICAL_STATE_ROOT", root):
                self.assertEqual(native.result(intent), result)
                effect = root / "attempts" / TARGET / "started.json"
                effect.parent.mkdir(parents=True)
                effect.write_text("{}")
                with self.assertRaisesRegex(rr.ReconcileError, "conflicts with effect attempt"):
                    native.result(intent)

    def test_native_release_selects_no_effect_by_exact_intent(self):
        native = rr.Native(None)
        native.call = AsyncMock(return_value={})
        result = {"status": "already_current", "effect_started": False,
                  "intent_sha256": INTENT, "target_sha256": TARGET, "result_sha256": RESULT}
        asyncio.run(native.release(result))
        native.call.assert_awaited_once_with("grabowski_runtime_refresh_lease_release", {
            "target_sha256": TARGET, "result_sha256": RESULT, "intent_sha256": INTENT,
        })
        native.call.reset_mock()
        result.update(status="deployed", effect_started=True)
        asyncio.run(native.release(result))
        native.call.assert_awaited_once_with("grabowski_runtime_refresh_lease_release", {
            "target_sha256": TARGET, "result_sha256": RESULT,
        })

    def test_local_transport_has_exact_domain_arguments(self):
        begin = SimpleNamespace(isError=False, structuredContent={
            "status": "passed", "output": {"challenge_receipt_sha256": TARGET},
        })
        execute = SimpleNamespace(isError=False, structuredContent={
            "status": "passed", "output": {
                "state": "executed", "application_result_observed": True,
                "target_result": {"task": {"task_id": EXECUTOR}},
            },
        })
        session = SimpleNamespace(call_tool=AsyncMock(side_effect=[begin, execute]))
        native = rr.Native(session)
        intent = {"intent_sha256": INTENT, "authority_mode": "reserved_executor"}
        self.assertEqual(asyncio.run(native.launch(intent)), EXECUTOR)
        calls = session.call_tool.await_args_list
        self.assertEqual(len(calls), 2)
        first, second = [item.args[1] for item in calls]
        self.assertEqual(first["parameters"]["action"], "begin")
        self.assertEqual(second["parameters"]["action"], "execute")
        self.assertEqual(second["parameters"]["challenge_receipt_sha256"], TARGET)
        args = first["parameters"]["target_arguments"]
        self.assertEqual(args, second["parameters"]["target_arguments"])
        self.assertEqual(args["argv"][0], rr.RESERVED_TASK_COMMAND)
        self.assertEqual(args["resume_policy"], "never")
        self.assertNotIn("resource_keys", args)
        self.assertNotIn("operation_identity", args)
        self.assertTrue(args["reason"])
        self.assertTrue(args["user_intent"])
        for envelope in (first, second):
            self.assertEqual(envelope["reason"], args["reason"])
            self.assertEqual(envelope["user_intent"], args["user_intent"])

    def test_status_and_logs_use_transport_guard(self):
        for name, args in (
            ("grabowski_task_status", {"task_id": EXECUTOR, "view": "compact"}),
            ("grabowski_task_logs", {"task_id": EXECUTOR, "max_lines": 20}),
        ):
            with self.subTest(name=name):
                begin = SimpleNamespace(isError=False, structuredContent={
                    "status": "passed",
                    "output": {"challenge_receipt_sha256": TARGET},
                })
                execute = SimpleNamespace(isError=False, structuredContent={
                    "status": "passed", "output": {
                        "state": "executed",
                        "application_result_observed": True,
                        "target_result": {"structured_content": {"observed": True}},
                    },
                })
                session = SimpleNamespace(
                    call_tool=AsyncMock(side_effect=[begin, execute]))
                self.assertEqual(asyncio.run(rr.Native(session).call(name, args)),
                                 {"observed": True})
                calls = session.call_tool.await_args_list
                self.assertEqual(len(calls), 2)
                for call, action in zip(calls, ("begin", "execute")):
                    self.assertEqual(call.args[0], "grip_run")
                    params = call.args[1]["parameters"]
                    self.assertEqual(params["action"], action)
                    self.assertEqual(params["target_tool_name"], name)
                    target = params["target_arguments"]
                    self.assertEqual(target, {
                        **args, "reason": call.args[1]["reason"],
                        "user_intent": call.args[1]["user_intent"],
                    })
                    self.assertTrue(target["reason"])
                    self.assertTrue(target["user_intent"])
                    self.assertEqual(target, calls[0].args[1]["parameters"]["target_arguments"])

    def test_task_lookup_stays_direct_read_only(self):
        response = {"tasks": []}
        session = SimpleNamespace(call_tool=AsyncMock(return_value=SimpleNamespace(
            isError=False, structuredContent=response)))
        self.assertEqual(asyncio.run(rr.Native(session).call(
            "grabowski_bureau_task_find", {"repo": "heimgewebe/bureau"})), response)
        self.assertEqual(session.call_tool.await_count, 1)
        self.assertEqual(session.call_tool.await_args.args[0],
                         "grabowski_bureau_task_find")

    def test_flowlines_enabled_direct_and_transport_dispatch(self):
        # Exercise the actual public argument stripping wrapper with a request
        # context, including a nested target dispatch through the same manager.
        from grabowski_flowlines import _install_strip_wrapper

        observed = []
        tool = SimpleNamespace(fn_metadata=SimpleNamespace(
            arg_model=SimpleNamespace(model_fields={})))

        async def dispatch(name, arguments, context=None):
            self.assertNotIn("reason", arguments)
            self.assertNotIn("user_intent", arguments)
            observed.append((name, arguments))
            if name == "grip_run":
                params = arguments["parameters"]
                if params["action"] == "begin":
                    return SimpleNamespace(isError=False, structuredContent={
                        "status": "passed", "output": {"challenge_receipt_sha256": TARGET},
                    })
                target = await manager.call_tool(params["target_tool_name"],
                                                 params["target_arguments"], context)
                return SimpleNamespace(isError=False, structuredContent={
                    "status": "passed", "output": {"state": "executed",
                    "application_result_observed": True,
                    "target_result": {"structured_content": target.structuredContent}},
                })
            return SimpleNamespace(isError=False, structuredContent={"observed": True})

        manager = SimpleNamespace(get_tool=lambda name: tool, call_tool=dispatch)
        _install_strip_wrapper(manager, require_context=True)

        async def call_tool(name, arguments, **kwargs):
            return await manager.call_tool(name, arguments, object())

        native = rr.Native(SimpleNamespace(call_tool=call_tool))
        self.assertEqual(asyncio.run(native.call(
            "grabowski_bureau_task_find", {"repo": "heimgewebe/bureau"})),
            {"observed": True})
        self.assertEqual(asyncio.run(native.call(
            "grabowski_task_status", {"task_id": EXECUTOR, "view": "compact"})),
            {"observed": True})
        self.assertEqual([name for name, _ in observed],
                         ["grabowski_bureau_task_find", "grip_run", "grip_run",
                          "grabowski_task_status"])
        self.assertEqual(observed[-1][1], {"task_id": EXECUTOR, "view": "compact"})

    def test_begin_failure_does_not_execute(self):
        session = SimpleNamespace(call_tool=AsyncMock(return_value=SimpleNamespace(
            isError=True, structuredContent=None)))
        with self.assertRaises(rr.LaunchNotAdmitted):
            asyncio.run(rr.Native(session).call("grabowski_task_start", {}))
        self.assertEqual(session.call_tool.await_count, 1)

    def test_execute_failure_is_not_safe_to_retry(self):
        begin = SimpleNamespace(isError=False, structuredContent={
            "status": "passed", "output": {"challenge_receipt_sha256": TARGET},
        })
        session = SimpleNamespace(call_tool=AsyncMock(side_effect=[
            begin, SimpleNamespace(isError=True, structuredContent=None),
        ]))
        with self.assertRaises(rr.ReconcileError) as error:
            asyncio.run(rr.Native(session).call("grabowski_task_start", {}))
        self.assertNotIsInstance(error.exception, rr.LaunchNotAdmitted)
        self.assertEqual(session.call_tool.await_count, 2)

    def test_native_prelaunch_denial_requires_exact_synchronous_binding(self):
        intent = {"intent_sha256": INTENT, "target_sha256": TARGET,
                  "authority_mode": "reserved_executor"}
        valid = {
            "schema_version": 1,
            "kind": "grabowski_bureau_runtime_refresh_prelaunch_denial",
            "status": "not_started",
            "reason_code": "resource_conflict",
            "intent_sha256": INTENT,
            "target_sha256": TARGET,
            "approval_task_id": "",
            "lease_owner": "runtime-refresh:" + INTENT[:16],
            "no_task_record_created": True,
            "no_process_started": True,
            "current_invocation_prelaunch_cleanup_complete": True,
        }
        native = rr.Native(None)
        native.call = AsyncMock(return_value={
            "task": None, "runtime_refresh_prelaunch_denial": valid,
        })
        with self.assertRaises(rr.NativePrelaunchDenied) as exc:
            asyncio.run(native.launch(intent))
        self.assertEqual(exc.exception.reason_code, "resource_conflict")
        for field, altered in (
            ("schema_version", 2), ("kind", "other"), ("status", "unknown"),
            ("reason_code", "other"), ("intent_sha256", "9" * 64),
            ("target_sha256", "9" * 64), ("approval_task_id", "foreign"),
            ("lease_owner", "foreign"), ("no_task_record_created", False),
            ("no_process_started", False), ("current_invocation_prelaunch_cleanup_complete", False),
        ):
            with self.subTest(field=field):
                native.call = AsyncMock(return_value={
                    "task": None, "runtime_refresh_prelaunch_denial": {**valid, field: altered},
                })
                with self.assertRaises(rr.ReconcileError) as error:
                    asyncio.run(native.launch(intent))
                self.assertNotIsInstance(error.exception, rr.LaunchNotAdmitted)
        native.call = AsyncMock(return_value={
            "task": {"task_id": EXECUTOR}, "runtime_refresh_prelaunch_denial": valid,
        })
        with self.assertRaises(rr.ReconcileError) as error:
            asyncio.run(native.launch(intent))
        self.assertNotIsInstance(error.exception, rr.LaunchNotAdmitted)

    def test_closeout_uses_exact_result_operation_identity(self):
        intent = {"intent_sha256": INTENT, "approval_task_id": LEGACY_AUTHORITY,
                  "main_commit": MAIN}
        result = {"target_sha256": TARGET, "result_sha256": RESULT}
        native = rr.Native(None)
        native.call = AsyncMock(side_effect=[
            {"task": {"task_id": EXECUTOR}},
            {"task_id": EXECUTOR, "state": "running"},
        ])
        self.assertEqual(asyncio.run(native.closeout(intent, result))["status"], "running")
        args = native.call.await_args_list[0].args[1]
        self.assertEqual(args["operation_identity"]["repository_head"], MAIN)
        self.assertEqual(args["operation_identity"]["source_fingerprint_sha256"], RESULT)
        self.assertEqual(args["operation_identity"]["scope_sha256"], TARGET)
        self.assertIn("closeout-authority", args["argv"])
        self.assertNotIn("apply", args["argv"])

    def test_native_digest_fixture_rejects_tampering(self):
        import json
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "result.json"
            value = {"status": "deployed"}
            value["result_sha256"] = rr._bureau_payload_digest(value, "result_sha256")
            path.write_text(json.dumps(value))
            self.assertEqual(rr.native_json(path, "result_sha256"), value)
            value["status"] = "unclear"
            path.write_text(json.dumps(value))
            with self.assertRaises(rr.ReconcileError):
                rr.native_json(path, "result_sha256")


class NativeConnectionTests(unittest.TestCase):
    def _run(self, root, *, credential_mode):
        from contextlib import asynccontextmanager
        from types import ModuleType

        token_path = root / "primary.token"
        token = "A" * 64
        if credential_mode is not None:
            token_path.write_text(token + "\n", encoding="ascii")
            token_path.chmod(credential_mode)
        opened = []
        session = SimpleNamespace(initialize=AsyncMock())
        reconcile = AsyncMock(return_value={"status": "observed"})

        @asynccontextmanager
        async def transport(url, *, headers):
            opened.append((url, headers))
            yield object(), object(), None

        @asynccontextmanager
        async def client_session(reader, writer):
            yield session

        mcp_module = ModuleType("mcp")
        mcp_module.ClientSession = client_session
        client_module = ModuleType("mcp.client")
        http_module = ModuleType("mcp.client.streamable_http")
        http_module.streamablehttp_client = transport
        checkpoint = root / "checkpoint.json"
        with (
            patch.dict(sys.modules, {
                "mcp": mcp_module, "mcp.client": client_module,
                "mcp.client.streamable_http": http_module,
            }),
            patch.object(rr, "CHECKPOINT", checkpoint),
            patch.object(rr, "AUTO_REFRESH_CONNECTOR_TOKEN_PATH", token_path),
            patch.object(rr, "Checkpoint", return_value=rr.Checkpoint(checkpoint)),
            patch.object(rr, "reconcile", reconcile),
        ):
            result = asyncio.run(rr.run())
        return result, opened, session, reconcile, token

    def test_native_connection_uses_existing_private_owner_ingress(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, opened, session, reconcile, token = self._run(
                Path(tmp), credential_mode=0o600,
            )
        self.assertEqual(result, {"status": "observed"})
        self.assertEqual(opened, [(
            "http://127.0.0.1:18180/mcp",
            {"X-Grabowski-Ingress-Auth": token},
        )])
        session.initialize.assert_awaited_once()
        reconcile.assert_awaited_once()

    def test_native_connection_fails_closed_without_private_credential(self):
        for mode in (None, 0o644):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                result, opened, session, reconcile, _ = self._run(
                    Path(tmp), credential_mode=mode,
                )
                self.assertEqual(result["status"], "blocked")
                self.assertTrue(result["degraded"])
                self.assertEqual(opened, [])
                session.initialize.assert_not_awaited()
                reconcile.assert_not_awaited()


class NativePackagingTests(unittest.TestCase):
    def test_reconciler_is_in_native_runtime_source_contract(self):
        root = Path(__file__).resolve().parents[1]
        contract = json.loads((root / "config/runtime-entrypoint.json").read_text())
        for module in (
            "grabowski_bureau_runtime_refresh_executor",
            "grabowski_bureau_runtime_refresh_reconcile",
        ):
            records = [
                record for record in contract["supporting_sources"]
                if record["module"] == module
            ]
            self.assertEqual(records, [{
                "module": module, "source": f"src/{module}.py",
            }])
            self.assertTrue((root / records[0]["source"]).is_file())


if __name__ == "__main__":
    unittest.main()
