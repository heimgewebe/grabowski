from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import ExitStack
from unittest.mock import MagicMock, Mock, patch

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import grabowski_native_receipt as native
import grabowski_operations as operations
import grabowski_privileged as privileged


REV = "a" * 40
OTHER = "b" * 40
IDENTITY = "c" * 64
TASK_ID = "d" * 24


def raw(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


class NativeReceiptTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)
        self.repo = self.home / "repos/heim-pc"
        self.repo.mkdir(parents=True)
        self.installed = self.home / ".local/lib/heim-pc/managed-build"
        for relative in ("scripts/managed_build.py", "scripts/storage_inventory.py", "config/managed-build.v1.json"):
            for root in (self.repo, self.installed):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"fixture producer")
        self.receipts = self.home / ".local/state/heim-pc/managed-builds/native-nix/receipts"
        self.receipts.mkdir(parents=True)
        self.closure = self.home / "realized-closure"
        self.closure.mkdir()
        self.link = self.receipts.parent / "root"
        self.link.symlink_to(self.closure)
        self.operator = Mock(HOME=self.home)
        self.operator.grabowski_github.return_value = {"returncode": 0, "stdout": REV + "\n"}
        self.status = {"returncode": 0, "stdout": "## main...origin/main\n",
                       "branch_preimage": {"head_state": "present", "branch": "main",
                                           "head": REV, "operation_refs": {}}}
        status_mock = patch.object(native, "_checkout_status", return_value=self.status)
        self.checkout_status = status_mock.start()
        self.addCleanup(status_mock.stop)
        self.operator.grabowski_git.return_value = {"returncode": 0,
            "stdout": "## main...origin/main\n?? .review-audits/\n"}
        self.producer = {"identity_sha256": IDENTITY,
                         "closure": {"gc_root": str(self.link),
                                     "system_closure": str(self.closure)}}
        self.receipt = {
            "profile": "native-nix", "source_revision": REV,
            "activation_authorized": False, "system_closure": str(self.closure),
            "native_evidence": {"native_receipt": self.producer},
        }

    def publish(self, value=None):
        return native._publish(self.receipts, raw(self.receipt if value is None else value))

    def test_exact_status_not_shadow(self):
        self.assertTrue(native._checkout_matches(self.operator, self.repo, REV))
        self.operator.grabowski_git.assert_not_called()

    def test_dirty_and_operation_refs_and_wrong_branch_fail_closed(self):
        import copy
        baseline = copy.deepcopy(self.status)
        variants = [
            {"stdout": "## main...origin/main\n M tracked\n"},
            {"stdout": "## main...origin/main [behind 1]\n"},
            {"branch_preimage": None},
            {"branch_preimage": {**baseline["branch_preimage"], "operation_refs": {"MERGE_HEAD": OTHER}}},
            {"branch_preimage": {**baseline["branch_preimage"], "branch": "other"}},
            {"branch_preimage": {**baseline["branch_preimage"], "head": OTHER}},
            {"branch_preimage": {**baseline["branch_preimage"], "head_state": "unborn"}},
        ]
        for update in variants:
            self.checkout_status.return_value = {**baseline, **update}
            with self.subTest(update=update):
                self.assertFalse(native._checkout_matches(self.operator, self.repo, REV))

    def test_status_read_failure_fails_closed(self):
        self.checkout_status.return_value = {"returncode": 1, "stdout": ""}
        with self.assertRaises(RuntimeError):
            native._checkout_matches(self.operator, self.repo, REV)

    def test_sync_malformed_preimage_never_dispatches_grip(self):
        import grabowski_mcp as base
        baseline = self.status["branch_preimage"]
        variants = [None, {}, {**baseline, "head": 123},
                    {**baseline, "physical_checkout": None},
                    {**baseline, "physical_checkout": {"physical_identity_sha256": "bad"}}]
        with patch.object(base, "grip_run") as grip:
            for preimage in variants:
                self.checkout_status.return_value = {**self.status, "branch_preimage": preimage}
                with self.subTest(preimage=preimage):
                    self.assertEqual("blocked", native._sync_checkout(self.repo, REV)["status"])
            grip.assert_not_called()

    def test_sync_valid_preimage_preserves_cas_and_projection(self):
        import grabowski_mcp as base
        self.status["branch_preimage"]["physical_checkout"] = {"physical_identity_sha256": "a" * 64}
        with patch.object(base, "grip_run", return_value={"status": "passed"}) as grip:
            self.assertEqual("passed", native._sync_checkout(self.repo, REV, project_producer=True)["status"])
        grip.assert_called_once_with("post-merge-sync-apply", {
            "repo": str(self.repo), "target_branch": "main",
            "expected_local_head": REV, "expected_remote_head": REV,
            "expected_physical_identity_sha256": "a" * 64,
            "confirmation": "apply-protected-post-merge-sync",
            "lifecycle": "heim-pc-operator-entry",
        }, allow_mutation=True)

    def test_finalization_inventory_conflict_is_structured_no_relaunch(self):
        task = {"task_id": TASK_ID, "state": "completed"}
        with (
            patch.object(native, "_matching_task", return_value=task),
            patch.object(native, "_finalize", side_effect=native.ReceiptInventoryError("conflict")),
            patch.object(native.tasks, "grabowski_task_start") as start,
        ):
            result = native.run(self.operator, None)
        self.assertEqual("receipt_inventory_reconciliation_required", result["status"])
        self.assertEqual("conflict", result["reason"])
        start.assert_not_called()

    def test_receipt_directory_symlink_is_not_absent_inventory(self):
        self.receipts.rmdir()
        self.receipts.symlink_to(self.home / "missing-receipts")
        with patch.object(native.tasks, "grabowski_task_start") as start:
            result = native.run(self.operator, None)
        self.assertEqual("receipt_inventory_reconciliation_required", result["status"])
        start.assert_not_called()

    def test_existing_receipt_reused_without_task_lookup_or_start(self):
        path = self.publish()
        with (
            patch.object(native, "_compiler", return_value=raw(self.receipt)),
            patch.object(native, "_matching_task") as lookup,
            patch.object(native.tasks, "grabowski_task_start") as start,
        ):
            result = native.run(self.operator, None)
        self.assertEqual("receipt_ready", result["status"])
        self.assertTrue(result["reused"])
        self.assertEqual(str(path), result["receipt_path"])
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), result["receipt_sha256"])
        self.assertIs(result["activation_authorized"], False)
        lookup.assert_not_called()
        start.assert_not_called()

    def test_source_drift_blocks_build(self):
        self.status["branch_preimage"]["head"] = OTHER
        with (
            patch.object(native, "_sync_checkout", return_value={"status": "blocked"}) as sync,
            patch.object(native.tasks, "grabowski_task_start") as start,
        ):
            result = native.run(self.operator, {})
        sync.assert_called_once_with(self.repo, REV)
        self.assertEqual("checkout_sync_required", result["status"])
        start.assert_not_called()

    def test_receipt_digest_mismatch_and_missing_root_block_without_rebuild(self):
        path = self.publish()
        path.write_bytes(raw(self.receipt) + b" ")
        with patch.object(native.tasks, "grabowski_task_start") as start:
            result = native.run(self.operator, None)
        self.assertEqual("receipt_inventory_reconciliation_required", result["status"])
        self.assertIn("identity", result["reason"])
        self.assertTrue(path.exists())
        start.assert_not_called()
        path.unlink()
        self.publish()
        self.link.unlink()
        with (
            patch.object(native, "_compiler", return_value=raw(self.receipt)),
            patch.object(native.tasks, "grabowski_task_start") as start,
        ):
            result = native.run(self.operator, None)
        self.assertEqual("receipt_inventory_reconciliation_required", result["status"])
        self.assertIn("GC root", result["reason"])
        start.assert_not_called()

    def test_pending_task_resumes_without_new_start(self):
        task = {"task_id": TASK_ID, "state": "running"}
        with (
            patch.object(native, "_matching_task", return_value=task),
            patch.object(native.tasks, "grabowski_task_status", return_value=task),
            patch.object(native.tasks, "grabowski_task_start") as start,
        ):
            result = native.run(self.operator, None)
        self.assertEqual("pending", result["status"])
        start.assert_not_called()

    def test_failed_or_uncertain_task_does_not_restart(self):
        for state in ("failed", "timed_out", "outcome_unknown", "cancelled"):
            with (
                self.subTest(state=state),
                patch.object(native, "_matching_task", return_value={"task_id": TASK_ID, "state": state}),
                patch.object(native.tasks, "grabowski_task_start") as start,
            ):
                result = native.run(self.operator, None)
                self.assertEqual("task_requires_reconciliation", result["status"])
                start.assert_not_called()

    def test_no_evidence_starts_exact_regular_task_with_three_leases(self):
        task = {"task_id": TASK_ID, "state": "running"}
        with (
            patch.object(native, "_matching_task", return_value=None),
            patch.object(native, "_producer_plan", return_value=self.plan_value()),
            patch.object(native.tasks, "grabowski_task_start", return_value={"task": task}) as start,
            patch.object(native.tasks, "grabowski_task_status", return_value=task),
        ):
            result = native.run(self.operator, None)
        self.assertEqual("pending", result["status"])
        argv, keys = native._task_command(self.home, REV)
        start.assert_called_once_with(host="heim-pc", argv=argv, cwd=str(self.repo),
                                      runtime_seconds=5700, resource_keys=keys, resume_policy="never")
        self.assertEqual(3, len(keys))
        self.assertEqual("native-nix", argv[2])
        self.assertEqual(["--revision", REV, "--ref", "refs/heads/main"], argv[-4:])

    def plan_value(self, blocked=False):
        return {"identity_sha256": IDENTITY, "blocked": blocked,
                "receipt": str(self.receipts / (IDENTITY + ".json")),
                "active_fence": str(self.receipts.parent / "active.json")}

    def test_prior_producer_or_fence_without_origin_task_is_not_replayed(self):
        for key in ("receipt", "active_fence"):
            with self.subTest(key=key):
                path = Path(self.plan_value()[key])
                path.write_bytes(b"{}")
                with (
                    patch.object(native, "_matching_task", return_value=None),
                    patch.object(native, "_producer_plan", return_value=self.plan_value()),
                    patch.object(native.tasks, "grabowski_task_start") as start,
                ):
                    result = native.run(self.operator, None)
                self.assertEqual("origin_evidence_reconciliation_required", result["status"])
                start.assert_not_called()
                path.unlink()

    def test_stale_producer_uses_existing_projection_and_blocks_failed_sync(self):
        (self.installed / "scripts/managed_build.py").write_bytes(b"stale")
        with (
            patch.object(native, "_matching_task", return_value=None),
            patch.object(native, "_sync_checkout", return_value={"status": "blocked"}) as sync,
            patch.object(native, "_producer_plan") as plan,
            patch.object(native.tasks, "grabowski_task_start") as start,
        ):
            result = native.run(self.operator, None)
        self.assertEqual("producer_sync_required", result["status"])
        sync.assert_called_once_with(self.repo, REV, project_producer=True)
        plan.assert_not_called()
        start.assert_not_called()

    def test_successful_projection_requires_exact_readback(self):
        target = self.installed / "scripts/managed_build.py"
        target.write_bytes(b"stale")
        with (
            patch.object(native, "_matching_task", return_value=None),
            patch.object(native, "_sync_checkout", return_value={"status": "passed"}),
            patch.object(native.tasks, "grabowski_task_start") as start,
        ):
            with self.assertRaisesRegex(RuntimeError, "remains inconsistent"):
                native.run(self.operator, None)
        start.assert_not_called()

    def test_fresh_projection_allows_normal_build(self):
        target = self.installed / "scripts/managed_build.py"
        target.write_bytes(b"stale")
        def sync(*args, **kwargs):
            target.write_bytes((self.repo / "scripts/managed_build.py").read_bytes())
            return {"status": "passed"}
        task = {"task_id": TASK_ID, "state": "running"}
        with (
            patch.object(native, "_matching_task", return_value=None),
            patch.object(native, "_sync_checkout", side_effect=sync) as project,
            patch.object(native, "_producer_plan", return_value=self.plan_value()),
            patch.object(native.tasks, "grabowski_task_start", return_value={"task": task}) as start,
            patch.object(native.tasks, "grabowski_task_status", return_value=task),
        ):
            result = native.run(self.operator, None)
        self.assertEqual("pending", result["status"])
        project.assert_called_once_with(self.repo, REV, project_producer=True)
        start.assert_called_once()

    def test_projection_denial_stops_before_sync(self):
        (self.installed / "scripts/managed_build.py").write_bytes(b"stale")
        def gate(capability, **kwargs):
            if kwargs.get("path") == str(self.installed):
                raise PermissionError("producer path blocked")
        self.operator._require_operator_mutation.side_effect = gate
        with (
            patch.object(native, "_matching_task", return_value=None),
            patch.object(native, "_sync_checkout") as sync,
            patch.object(native.tasks, "grabowski_task_start") as start,
        ):
            with self.assertRaises(PermissionError):
                native.run(self.operator, None)
        sync.assert_not_called()
        start.assert_not_called()

    def test_corrupt_unclassified_inventory_stops_without_new_build(self):
        (self.receipts / "day2-corrupt.json").write_bytes(b"invalid")
        with patch.object(native.tasks, "grabowski_task_start") as start:
            result = native.run(self.operator, None)
        self.assertEqual("receipt_inventory_reconciliation_required", result["status"])
        start.assert_not_called()

    def test_start_conflict_reads_existing_task_once(self):
        task = {"task_id": TASK_ID, "state": "running"}
        conflict = native.resources.ResourceConflict("path:" + str(self.repo), "operator:other", 9999999999)
        with (
            patch.object(native, "_matching_task", side_effect=[None, None, task]),
            patch.object(native, "_producer_plan", return_value=self.plan_value()),
            patch.object(native.tasks, "grabowski_task_start", side_effect=conflict) as start,
            patch.object(native.tasks, "grabowski_task_status", return_value=task),
        ):
            result = native.run(self.operator, None)
        self.assertEqual("pending", result["status"])
        start.assert_called_once()

    def test_state_write_denial_prevents_native_build_launch(self):
        def gate(capability, **kwargs):
            if (capability == "terminal_execute"
                    and kwargs.get("path") == str(self.receipts.parent)):
                raise PermissionError("native state path blocked")
        self.operator._require_operator_mutation.side_effect = gate
        with (
            patch.object(native, "_matching_task", return_value=None),
            patch.object(native, "_producer_plan", return_value=self.plan_value()),
            patch.object(native.tasks, "grabowski_task_start") as start,
        ):
            with self.assertRaises(PermissionError):
                native.run(self.operator, None)
        start.assert_not_called()

    def test_lease_denial_prevents_native_build_launch(self):
        def gate(capability, **kwargs):
            if capability == "resource_lease" and kwargs.get("path") == str(self.installed):
                raise PermissionError("producer lease blocked")
        self.operator._require_operator_mutation.side_effect = gate
        with (
            patch.object(native, "_matching_task", return_value=None),
            patch.object(native, "_producer_plan", return_value=self.plan_value()),
            patch.object(native.tasks, "grabowski_task_start") as start,
        ):
            with self.assertRaises(PermissionError):
                native.run(self.operator, None)
        start.assert_not_called()

    def test_budget_blocked_no_build(self):
        with (
            patch.object(native, "_matching_task", return_value=None),
            patch.object(native, "_producer_plan", return_value=self.plan_value(blocked=True)),
            patch.object(native.tasks, "grabowski_task_start") as start,
        ):
            self.assertEqual("build_budget_blocked", native.run(self.operator, None)["status"])
            start.assert_not_called()

    def test_task_appearing_during_plan_is_reused(self):
        task = {"task_id": TASK_ID, "state": "running"}
        with (
            patch.object(native, "_matching_task", side_effect=[None, task]),
            patch.object(native, "_producer_plan", return_value=self.plan_value()),
            patch.object(native.tasks, "grabowski_task_status", return_value=task),
            patch.object(native.tasks, "grabowski_task_start") as start,
        ):
            self.assertEqual("pending", native.run(self.operator, None)["status"])
            start.assert_not_called()

    def test_terminal_task_finalized_without_relaunch(self):
        task = {"task_id": TASK_ID, "state": "completed"}
        path = self.receipts / "day2-test.json"
        with (
            patch.object(native, "_matching_task", return_value=task),
            patch.object(native, "_finalize", return_value=(path, self.receipt, "e" * 64, False)) as finish,
            patch.object(native.tasks, "grabowski_task_start") as start,
        ):
            result = native.run(self.operator, None)
        self.assertEqual("receipt_ready", result["status"])
        self.assertFalse(result["reused"])
        finish.assert_called_once_with(self.operator, self.repo, self.receipts, REV, task)
        start.assert_not_called()

    def test_protected_main_change_after_reuse_is_not_success(self):
        self.publish()
        self.operator.grabowski_github.side_effect = [
            {"returncode": 0, "stdout": REV},
            {"returncode": 0, "stdout": OTHER},
        ]
        with patch.object(native, "_compiler", return_value=raw(self.receipt)):
            with self.assertRaisesRegex(RuntimeError, "source changed"):
                native.run(self.operator, None)

    def test_actual_output_comparison_and_create_only_publication(self):
        (self.receipts / (IDENTITY + ".json")).write_bytes(raw(self.producer))
        lifecycle = b"{}"
        logs = {"output_source": "private-task-files-v1", "result": {
            "returncode": 0, "stdout": raw(self.producer).decode(), "stdout_truncated": False,
        }}
        task = {"task_id": TASK_ID, "state": "completed"}
        with (
            patch.object(native, "_lifecycle_bytes", return_value=lifecycle),
            patch.object(native.tasks, "grabowski_task_logs", return_value=logs),
            patch.object(native, "_compiler", return_value=raw(self.receipt)) as compiler,
        ):
            path, checked, digest = native._finalize_owned(
                self.operator, self.repo, self.receipts, REV, task, lambda: None)
            again = native._publish(self.receipts, raw(self.receipt))
        self.assertEqual(path, again)
        self.assertEqual(checked, self.receipt)
        self.assertEqual("day2-" + digest + ".json", path.name)
        self.assertEqual("compile-native-build-receipt", compiler.call_args_list[0].args[1])
        self.assertEqual("validate-build-receipt", compiler.call_args_list[-1].args[1])

    def test_truncated_or_mismatched_output_not_compiled(self):
        (self.receipts / (IDENTITY + ".json")).write_bytes(raw(self.producer))
        task = {"task_id": TASK_ID, "state": "completed"}
        cases = [
            {"output_source": "user-journal-fallback-v1", "result": {"returncode": 0}},
            {"output_source": "private-task-files-v1", "result": {
                "returncode": 0, "stdout": raw(self.producer).decode(), "stdout_truncated": True}},
            {"output_source": "private-task-files-v1", "result": {
                "returncode": 0, "stdout": raw({**self.producer, "different": True}).decode()}},
        ]
        for logs in cases:
            with (
                self.subTest(logs=logs),
                patch.object(native, "_lifecycle_bytes", return_value=b"{}"),
                patch.object(native.tasks, "grabowski_task_logs", return_value=logs),
                patch.object(native, "_compiler") as compiler,
            ):
                with self.assertRaises((ValueError, RuntimeError)):
                    native._finalize_owned(self.operator, self.repo, self.receipts, REV, task, lambda: None)
                compiler.assert_not_called()
        self.assertEqual([], list(self.receipts.glob("day2-*.json")))

    def test_bound_lifecycle_selects_v2_not_legacy_primary(self):
        legacy = self.receipts / (TASK_ID + ".json")
        lifecycle_path = self.receipts / (TASK_ID + ".lifecycle.json")
        legacy.write_bytes(b"not-json legacy receipt")
        lifecycle = {"kind": "grabowski_task_lifecycle_receipt", "task_id": TASK_ID, "attempt": 1}
        digest = native.tasks._sha256_json(lifecycle)
        lifecycle_path.write_bytes(raw({**lifecycle, "receipt_sha256": digest}))
        task = {"task_id": TASK_ID, "attempt": 1, "lifecycle_receipt_sha256": digest}
        with patch.object(native.tasks, "TASK_OUTCOMES_DIR", self.receipts):
            self.assertEqual(lifecycle_path.read_bytes(), native._lifecycle_bytes(task))
            lifecycle_path.write_bytes(raw({**lifecycle, "attempt": 2, "receipt_sha256": digest}))
            with self.assertRaisesRegex(ValueError, "identity"):
                native._lifecycle_bytes(task)

    def test_finalization_holds_exact_live_leases_and_releases_snapshots(self):
        task = {"task_id": TASK_ID, "state": "completed"}
        snapshots = []
        def acquire(owner, keys, **kwargs):
            snapshots.extend({"resource_key": key, "owner_id": owner,
                              "metadata_sha256": "a" * 64} for key in keys)
            return {"leases": snapshots}
        def finish(operator, repo, receipts, revision, task, verify):
            verify()
            return self.receipts / "day2-test.json", self.receipt, "e" * 64
        with (
            patch.object(native.resources, "acquire_resources", side_effect=acquire) as admission,
            patch.object(native.resources, "inspect_resources",
                         side_effect=lambda keys: {x["resource_key"]: x for x in snapshots}),
            patch.object(native.resources, "release_resources",
                         side_effect=lambda *args, **kwargs: {"snapshot_guarded": True,
                                                              "released": snapshots}) as release,
            patch.object(native, "_finalize_owned", side_effect=finish) as owned,
        ):
            native._finalize(self.operator, self.repo, self.receipts, REV, task)
        owner, keys = admission.call_args.args
        self.assertEqual(sorted(["path:" + str(self.repo), "path:" + str(self.receipts.parent)]), keys)
        owned.assert_called_once()
        release.assert_called_once_with(owner, keys, expected_leases=snapshots)

    def test_lost_finalization_lease_blocks_compiler_and_snapshot_releases_only(self):
        task = {"task_id": TASK_ID, "state": "completed"}
        snapshots = []
        def acquire(owner, keys, **kwargs):
            snapshots.extend({"resource_key": key, "owner_id": owner} for key in keys)
            return {"leases": snapshots}
        with (
            patch.object(native.resources, "acquire_resources", side_effect=acquire),
            patch.object(native.resources, "inspect_resources",
                         side_effect=lambda keys: {snapshots[0]["resource_key"]: snapshots[0]}),
            patch.object(native.resources, "release_resources",
                         return_value={"snapshot_guarded": True, "released": []}) as release,
            patch.object(native, "_finalize_owned") as owned,
        ):
            with self.assertRaisesRegex(RuntimeError, "resource ownership changed") as failure:
                native._finalize(self.operator, self.repo, self.receipts, REV, task)
        owned.assert_not_called()
        self.assertEqual([snapshots[0]], release.call_args.kwargs["expected_leases"])
        self.assertIn("release was not verified", str(failure.exception.__cause__))

    def test_unverified_acquisition_cleans_only_exact_observed_own_snapshot(self):
        snapshots = []
        def acquire(owner, keys, **kwargs):
            snapshots.extend([
                {"resource_key": keys[0], "owner_id": owner},
                {"resource_key": keys[1], "owner_id": "operator:other"},
            ])
            return {"leases": []}
        with (
            patch.object(native.resources, "acquire_resources", side_effect=acquire),
            patch.object(native.resources, "inspect_resources",
                         side_effect=lambda keys: {x["resource_key"]: x for x in snapshots}),
            patch.object(native.resources, "release_resources",
                         side_effect=lambda *args, **kwargs: {"snapshot_guarded": True,
                                                              "released": [snapshots[0]]}) as release,
            patch.object(native, "_finalize_owned") as owned,
        ):
            with self.assertRaisesRegex(RuntimeError, "acquisition was not verified"):
                native._finalize(self.operator, self.repo, self.receipts, REV,
                                 {"task_id": TASK_ID, "state": "completed"})
        owned.assert_not_called()
        self.assertEqual([snapshots[0]["resource_key"]], release.call_args.args[1])
        self.assertEqual([snapshots[0]], release.call_args.kwargs["expected_leases"])

    def test_acquisition_exception_reconciles_exact_observed_own_snapshot(self):
        snapshots = []
        def acquire(owner, keys, **kwargs):
            snapshots.append({"resource_key": keys[0], "owner_id": owner})
            raise OSError("acquisition response lost")
        with (
            patch.object(native.resources, "acquire_resources", side_effect=acquire),
            patch.object(native.resources, "inspect_resources",
                         side_effect=lambda keys: {x["resource_key"]: x for x in snapshots}),
            patch.object(native.resources, "release_resources",
                         side_effect=lambda *args, **kwargs: {"snapshot_guarded": True,
                                                              "released": snapshots}) as release,
            patch.object(native, "_finalize_owned") as owned,
        ):
            with self.assertRaisesRegex(OSError, "acquisition response lost"):
                native._finalize(self.operator, self.repo, self.receipts, REV,
                                 {"task_id": TASK_ID, "state": "completed"})
        owned.assert_not_called()
        self.assertEqual(snapshots, release.call_args.kwargs["expected_leases"])

    def test_receipt_appearing_under_finalization_lease_is_reported_as_reused(self):
        task = {"task_id": TASK_ID, "state": "completed"}
        snapshots = []
        path = self.receipts / "day2-test.json"
        def acquire(owner, keys, **kwargs):
            snapshots.extend({"resource_key": key, "owner_id": owner} for key in keys)
            return {"leases": snapshots}
        with (
            patch.object(native, "_matching_task", return_value=task),
            patch.object(native, "_existing", side_effect=[None, (path, self.receipt, "e" * 64)]),
            patch.object(native.resources, "acquire_resources", side_effect=acquire),
            patch.object(native.resources, "inspect_resources",
                         side_effect=lambda keys: {x["resource_key"]: x for x in snapshots}),
            patch.object(native.resources, "release_resources",
                         side_effect=lambda *args, **kwargs: {"snapshot_guarded": True,
                                                              "released": snapshots}),
            patch.object(native, "_finalize_owned") as owned,
        ):
            result = native.run(self.operator, None)
        self.assertTrue(result["reused"])
        owned.assert_not_called()

    def test_foreign_finalization_lease_does_not_rebuild_or_write(self):
        task = {"task_id": TASK_ID, "state": "completed"}
        conflict = native.resources.ResourceConflict("path:" + str(self.receipts.parent), "operator:other", 9999999999)
        with (
            patch.object(native, "_matching_task", return_value=task),
            patch.object(native.resources, "acquire_resources", side_effect=conflict),
            patch.object(native.resources, "release_resources") as release,
            patch.object(native, "_finalize_owned") as owned,
            patch.object(native.tasks, "grabowski_task_start") as start,
        ):
            result = native.run(self.operator, None)
        self.assertEqual("finalization_busy", result["status"])
        owned.assert_not_called()
        release.assert_not_called()
        start.assert_not_called()

    def test_existing_operation_surface_reserves_name_and_no_caller_parameters(self):
        with patch.object(operations.operator, "_require_operator_capability"):
            value = operations.grabowski_operation_plan(native.OPERATION)
        self.assertEqual([], value["parameter_names"])
        self.assertIs(value["activation_authorized"], False)
        self.assertIn(native.OPERATION, operations.RESERVED_TYPED_OPERATIONS)
        with self.assertRaises(ValueError):
            native.plan({"authority": "caller supplied"})
        with patch.object(native, "run", return_value={"status": "receipt_ready"}) as run:
            self.assertEqual({"status": "receipt_ready"},
                             operations.grabowski_operation_run(native.OPERATION))
        run.assert_called_once_with(operations.operator, None)


    def _preflight_fixture(self):
        self.producer["incarnation_id"] = "e" * 64
        self.producer["closure"]["nar_hash"] = "sha256-example"
        self.receipt["native_evidence"]["task_lifecycle"] = {"receipt_sha256": "f" * 64}
        path = self.publish()
        proof = {
            "schema_version": 1, "kind": "heim_pc.day2_verified_build_provenance",
            "source_revision": REV, "system_closure": str(self.closure),
            "build_receipt_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "native_build_identity_sha256": IDENTITY,
            "native_build_incarnation_id": "e" * 64,
            "task_lifecycle_receipt_sha256": "f" * 64,
            "nar_hash": "sha256-example",
            "closure_manifest_sha256": "1" * 64, "observation_sha256": "2" * 64,
            "verified_predicate_sha256": "3" * 64, "closure_path_count": 2520,
            "run_id": 1, "run_attempt": 1, "build_job_id": 2, "attestation_job_id": 3,
            "activation_authorized": False,
        }
        return path, proof

    def test_preflight_valid_provenance_is_not_activation_authority(self):
        path, proof = self._preflight_fixture()
        with (
            patch.object(native, "_compiler", return_value=raw(self.receipt)),
            patch.object(native, "_verify_preflight_provenance", return_value=proof) as verify,
            patch.object(native, "_sync_checkout") as sync,
            patch.object(native.tasks, "grabowski_task_start") as start,
            patch.object(native.resources, "acquire_resources") as acquire,
        ):
            result = native.preflight(self.operator, None)
        self.assertEqual("activation_blocked", result["status"])
        self.assertTrue(result["preflight_complete"])
        self.assertTrue(result["provenance_verified"])
        self.assertFalse(result["success"])
        self.assertIs(result["activation_authorized"], False)
        self.assertIs(result["effect_started"], False)
        self.assertEqual(proof, result["provenance"])
        verify.assert_called_once_with(self.repo, path)
        self.operator._require_operator_capability.assert_called_once_with("terminal_execute")
        self.operator._require_operator_mutation.assert_not_called()
        sync.assert_not_called()
        start.assert_not_called()
        acquire.assert_not_called()

    def test_preflight_missing_receipt_and_dirty_checkout_never_repair(self):
        with (
            patch.object(native, "_sync_checkout") as sync,
            patch.object(native.tasks, "grabowski_task_start") as start,
            patch.object(native, "_verify_preflight_provenance") as verify,
        ):
            self.assertEqual("build_receipt_required", native.preflight(self.operator, {})["status"])
            self.status["branch_preimage"]["head"] = OTHER
            self.assertEqual("checkout_sync_required", native.preflight(self.operator, {})["status"])
        sync.assert_not_called()
        start.assert_not_called()
        verify.assert_not_called()

    def test_preflight_mismatched_proof_cannot_authorize(self):
        path, proof = self._preflight_fixture()
        for key, value in (
            ("schema_version", True), ("kind", "other"), ("source_revision", OTHER),
            ("system_closure", "/nix/store/wrong"), ("build_receipt_sha256", "0" * 64),
            ("native_build_identity_sha256", "0" * 64),
            ("native_build_incarnation_id", "0" * 64),
            ("task_lifecycle_receipt_sha256", "0" * 64),
            ("nar_hash", "wrong"), ("activation_authorized", True),
            ("closure_manifest_sha256", None), ("verified_predicate_sha256", "bad"),
            ("run_id", True), ("closure_path_count", 0), ("attestation_job_id", None),
        ):
            with (
                self.subTest(key=key),
                patch.object(native, "_compiler", return_value=raw(self.receipt)),
                patch.object(native, "_verify_preflight_provenance", return_value={**proof, key: value}),
            ):
                result = native.preflight(self.operator, None)
                self.assertEqual("provenance_binding_mismatch", result["status"])
                self.assertIs(result["activation_authorized"], False)
                self.assertNotIn("provenance", result)

    def test_preflight_verifier_failure_and_drift_fail_closed(self):
        path, proof = self._preflight_fixture()
        with (
            patch.object(native, "_compiler", return_value=raw(self.receipt)),
            patch.object(native, "_verify_preflight_provenance", side_effect=RuntimeError("not verified")),
        ):
            self.assertEqual("provenance_not_verified", native.preflight(self.operator, None)["status"])
        def drift(*args):
            path.write_bytes(path.read_bytes() + b" ")
            return proof
        with (
            patch.object(native, "_compiler", return_value=raw(self.receipt)),
            patch.object(native, "_verify_preflight_provenance", side_effect=drift),
        ):
            self.assertEqual("receipt_drift", native.preflight(self.operator, None)["status"])

    def test_preflight_source_changes_during_verification(self):
        path, proof = self._preflight_fixture()
        def drift(*args):
            self.status["branch_preimage"]["head"] = OTHER
            return proof
        with (
            patch.object(native, "_compiler", return_value=raw(self.receipt)),
            patch.object(native, "_verify_preflight_provenance", side_effect=drift),
        ):
            with self.assertRaisesRegex(RuntimeError, "source changed"):
                native.preflight(self.operator, None)

    def test_preflight_capability_denial_precedes_evidence_reads(self):
        self.operator._require_operator_capability.side_effect = PermissionError("disabled")
        with patch.object(native, "_existing") as inventory:
            with self.assertRaises(PermissionError):
                native.preflight(self.operator, None)
        inventory.assert_not_called()
        self.operator.grabowski_github.assert_not_called()

    def test_preflight_verifier_uses_fixed_existing_script_and_rejects_failure(self):
        import subprocess
        path, proof = self._preflight_fixture()
        with patch.object(native.subprocess, "run", return_value=subprocess.CompletedProcess(
                [], 0, stdout=raw(proof), stderr=b"")) as command:
            self.assertEqual(proof, native._verify_preflight_provenance(self.repo, path))
        self.assertEqual([sys.executable, "-I", "-B",
                          str(self.repo / "scripts/nixos_day2_provenance.py"), str(path)],
                         command.call_args.args[0])
        self.assertEqual(self.repo, command.call_args.kwargs["cwd"])
        self.assertEqual(300, command.call_args.kwargs["timeout"])
        self.assertNotIn("PYTHONPATH", command.call_args.kwargs["env"])
        with patch.object(native.subprocess, "run", return_value=subprocess.CompletedProcess(
                [], 1, stdout=raw(proof), stderr=b"failure")):
            with self.assertRaisesRegex(RuntimeError, "verification failed"):
                native._verify_preflight_provenance(self.repo, path)

    def test_preflight_operation_is_reserved_and_no_caller_parameters(self):
        with patch.object(operations.operator, "_require_operator_capability"):
            value = operations.grabowski_operation_plan(native.PREFLIGHT_OPERATION)
        self.assertEqual([], value["parameter_names"])
        self.assertEqual("read_only", value["effect"])
        self.assertIs(value["activation_authorized"], False)
        self.assertIn(native.PREFLIGHT_OPERATION, operations.RESERVED_TYPED_OPERATIONS)
        with self.assertRaises(ValueError):
            native.preflight(self.operator, {"authority": "caller supplied"})
        self.operator._require_operator_capability.assert_not_called()
        with patch.object(native, "preflight", return_value={"status": "activation_blocked"}) as run:
            self.assertEqual({"status": "activation_blocked"},
                             operations.grabowski_operation_run(native.PREFLIGHT_OPERATION))
        run.assert_called_once_with(operations.operator, None)


class NativeStageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.prior = Path(self.temp.name) / "prior"
        self.target = Path(self.temp.name) / "target"
        for root, name in ((self.prior, "systemd-run"), (self.prior, "systemctl"),
                           (self.target, "heim-pc-nixos-activation-executor")):
            path = root / "sw/bin" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        self.receipt = {"source_revision": REV, "system_closure": str(self.target)}
        self.raw = raw(self.receipt)
        self.authority = {
            "source_revision": REV, "system_closure": str(self.target),
            "prior_closure": str(self.prior),
            "build_receipt_sha256": native._canonical_digest(self.receipt),
        }
        self.plan = {"mode": "next-boot", "target": "host:heim-pc",
                     "system_closure": str(self.target), "prior_closure": str(self.prior),
                     "source_revision": REV}
        digest = native._canonical_digest(self.plan)
        self.request_id = "activate-" + digest[:48]
        unit = "heim-pc-nixos-day2-" + self.request_id + ".service"
        prefix = [
            str(self.prior / "sw/bin/systemd-run"),
            "--system", "--wait", "--collect", "--pipe", "--unit=" + unit,
            "--property=Type=exec", "--property=Slice=system.slice",
            "--property=Restart=no", "--property=KillMode=mixed",
            "--property=RuntimeMaxSec=infinity", "--property=TimeoutStopSec=infinity", "--",
            str(self.target / "sw/bin/heim-pc-nixos-activation-executor"),
        ]
        bindings = [
            "--request-id", self.request_id,
            "--expected-build-receipt-sha256", native._canonical_digest(self.receipt),
            "--expected-authority-sha256", native._canonical_digest(self.authority),
            "--expected-plan-sha256", digest, "--expected-target", "host:heim-pc",
        ]
        bundle = json.dumps({"plan.json": self.plan, "build-receipt.json": self.receipt,
                             "authority.json": self.authority})
        self.prepared = {
            "request_id": self.request_id, "unit": unit, "cwd": "/", "timeout_seconds": 3600,
            "activation_authorized": False, "effect_started": False,
            "provenance": {
                "kind": "heim_pc.day2_verified_build_provenance",
                "source_revision": REV, "system_closure": str(self.target),
                "build_receipt_sha256": hashlib.sha256(self.raw).hexdigest(),
                "activation_authorized": False,
            },
            "argv": [*prefix, "execute-activation", *bindings, "--request-bundle-json", bundle],
            "readback_argv": [*prefix, "read-staging-receipt", *bindings],
        }

    def test_exact_dispatch_and_rejection_of_command_or_proof_drift(self):
        import copy
        self.assertEqual(self.prepared["argv"], native._stage_argv(
            self.prepared, self.authority, self.receipt, self.raw))
        for key in ("argv", "readback_argv"):
            forged = copy.deepcopy(self.prepared)
            forged[key][0] = "/tmp/untrusted"
            with self.assertRaises(RuntimeError):
                native._stage_argv(forged, self.authority, self.receipt, self.raw)
        forged = copy.deepcopy(self.prepared)
        forged["provenance"]["source_revision"] = OTHER
        with self.assertRaises(RuntimeError):
            native._stage_argv(forged, self.authority, self.receipt, self.raw)
        # Recompute the request's digest and exact manager binding so the
        # test checks semantic validation, not just digest mismatch.
        for change in ({"extra.json": {}}, {"plan.json": {**self.plan, "mode": "switch"}}):
            forged = copy.deepcopy(self.prepared)
            bundle = {**json.loads(forged["argv"][-1]), **change}
            forged["argv"][-1] = json.dumps(bundle)
            digest = native._canonical_digest(bundle["plan.json"])
            new_id = "activate-" + digest[:48]
            for key in ("argv", "readback_argv"):
                forged[key] = [arg.replace(self.request_id, new_id).replace(
                    native._canonical_digest(self.plan), digest)
                    if i != len(forged[key]) - 1 or key == "readback_argv" else arg
                    for i, arg in enumerate(forged[key])]
            forged["request_id"] = new_id
            forged["unit"] = forged["unit"].replace(self.request_id, new_id)
            with self.assertRaisesRegex(RuntimeError, "bundle binding mismatch"):
                native._stage_argv(forged, self.authority, self.receipt, self.raw)

    def test_staged_not_booted_and_response_loss_not_success(self):
        staging = {
            "schema_version": 1, "transaction_gc_roots_released": True,
            "final_activation_receipt_established": False,
            "kind": "heim_pc.nixos_activation_runtime_execution_v1",
            "result": "executed", "operation": "activation", "mode": "next-boot",
            "request_id": self.request_id, "target": "host:heim-pc",
            "system_closure": str(self.target), "prior_closure": str(self.prior),
            "source_revision": REV, "build_receipt_sha256": native._canonical_digest(self.receipt),
            "authority_sha256": native._canonical_digest(self.authority),
            "plan_sha256": native._canonical_digest(self.plan),
            "next_boot_staged": True, "boot_proven": False,
        }
        staging["receipt_sha256"] = native._canonical_digest(staging)
        response = {"success": True, "broker_response": {"stdout": json.dumps(staging)}}
        result = native._stage_result(response, self.authority, self.prepared)
        self.assertTrue(result["success"])
        self.assertFalse(result["boot_proven"])
        self.assertFalse(result["promotion_complete"])
        for bad in ({"success": False}, {"success": True, "broker_response": {"stdout": "{}"}}):
            result = native._stage_result(bad, self.authority, self.prepared)
            self.assertFalse(result["success"])
            self.assertEqual("staging_unconfirmed", result["status"])

    def _dispatched_mock(self, responses):
        priv = Mock()
        priv._PowerDispatchState.side_effect = privileged._PowerDispatchState
        outcomes = iter(responses)

        def call(**kwargs):
            if kwargs["dispatch_state"] is not None:
                kwargs["dispatch_state"].attempted = True
            response = next(outcomes)
            if isinstance(response, Exception):
                raise response
            return response

        priv._run_power_command.side_effect = call
        return priv

    def test_uncertain_stage_reads_existing_receipt_never_retries_activation(self):
        op = Mock()
        priv = self._dispatched_mock([RuntimeError("transport lost"), {"success": False}])
        with patch.object(native, "_observe_stage_manager",
                          return_value={"state": "collected", "unit": self.prepared["unit"]}):
            result = native._dispatch_stage(op, priv, self.prepared, self.authority)
        self.assertFalse(result["success"])
        self.assertIsNone(result["effect_started"])
        self.assertTrue(result["reconciliation_required"])
        self.assertEqual(result["recovery_binding"]["request_id"], self.request_id)
        calls = priv._run_power_command.call_args_list
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0].kwargs["argv"], self.prepared["argv"])
        self.assertEqual(calls[1].kwargs["argv"], self.prepared["readback_argv"])

    def test_stage_preserves_bounded_redacted_broker_failure_without_authority(self):
        op = Mock()
        priv = self._dispatched_mock([
            {"success": False, "broker_client_timed_out": False,
             "broker_response": {"error": "broker refused exact request",
                                 "stdout": "not for diagnostic projection",
                                 "request_bundle": "not for diagnostic projection"}},
            {"success": False, "broker_response": {
                "returncode": 1, "stderr": "x"*2048 + "no staging receipt",
                "stdout": "not for diagnostic projection"}},
        ])
        with patch.object(native, "_observe_stage_manager",
                          return_value={"state": "collected", "unit": self.prepared["unit"]}):
            result = native._dispatch_stage(op, priv, self.prepared, self.authority)
        self.assertEqual(result["broker_diagnostic"], {
            "error": "broker refused exact request", "client_timed_out": False})
        diagnostic = result["readback_broker_diagnostic"]
        self.assertEqual(diagnostic["returncode"], 1)
        self.assertTrue(diagnostic["stderr"].endswith("no staging receipt"))
        self.assertEqual(len(diagnostic["stderr"]), 1024)
        self.assertIs(diagnostic["stderr_truncated"], True)
        self.assertNotIn("stdout", diagnostic)
        self.assertNotIn("request_bundle", result["broker_diagnostic"])
        self.assertIsNone(result["effect_started"])
        self.assertTrue(result["reconciliation_required"])
        self.assertEqual(priv._run_power_command.call_count, 2)

    def test_manager_present_or_unknown_never_starts_same_name_readback(self):
        for state in ("present", "unknown"):
            with self.subTest(state=state):
                op = Mock()
                priv = self._dispatched_mock([RuntimeError("transport lost")])
                observation = {"state": state, "unit": self.prepared["unit"]}
                with patch.object(native, "_observe_stage_manager", return_value=observation):
                    result = native._dispatch_stage(op, priv, self.prepared, self.authority)
                self.assertFalse(result["success"])
                self.assertIsNone(result["effect_started"])
                self.assertTrue(result["reconciliation_required"])
                self.assertEqual(result["manager_observation"], observation)
                self.assertFalse(result["readback_attempted"])
                self.assertEqual(result["recovery_binding"]["request_id"], self.request_id)
                priv._run_power_command.assert_called_once()
                op._require_operator_mutation.assert_not_called()

    def test_manager_readback_is_exact_and_absence_is_not_effect_proof(self):
        import subprocess
        absent = (b"LoadState=not-found\nActiveState=inactive\nSubState=dead\n"
                  b"MainPID=0\nControlGroup=\nJob=\n")
        active = (b"LoadState=loaded\nActiveState=active\nSubState=running\n"
                  b"MainPID=23\nControlGroup=/system.slice/example.service\nJob=\n")
        for payload, rc, expected in ((absent, 0, "collected"), (active, 0, "present"),
                                      (absent + b"MainPID=0\n", 0, "unknown"),
                                      (absent, 1, "unknown"), (b"", 0, "unknown")):
            with self.subTest(expected=expected, payload=payload):
                with patch.object(native.subprocess, "run", return_value=subprocess.CompletedProcess(
                        [], rc, stdout=payload, stderr=b"")) as command:
                    result = native._observe_stage_manager(self.prepared, self.authority)
                self.assertEqual(result["state"], expected)
                self.assertEqual(result["unit"], self.prepared["unit"])
                self.assertNotIn("effect_started", result)
                self.assertEqual(command.call_args.args[0][:4], [
                    str(self.prior / "sw/bin/systemctl"), "--system", "show", self.prepared["unit"]])

    def test_successful_stage_does_not_run_redundant_readback(self):
        op = Mock()
        priv = self._dispatched_mock([{"success": True}])
        with patch.object(native, "_stage_result", return_value={"success": True}) as checked:
            self.assertTrue(native._dispatch_stage(op, priv, self.prepared, self.authority)["success"])
        checked.assert_called_once()
        priv._run_power_command.assert_called_once()
        op._require_operator_mutation.assert_not_called()

    def test_existing_readback_recovers_only_exact_staging_result(self):
        op = Mock()
        priv = self._dispatched_mock([{"success": False}, {"success": True}])
        with patch.object(native, "_stage_result", side_effect=[{"success": False},
                                                                {"success": True}]), \
             patch.object(native, "_observe_stage_manager",
                          return_value={"state": "collected", "unit": self.prepared["unit"]}):
            result = native._dispatch_stage(op, priv, self.prepared, self.authority)
        self.assertTrue(result["recovered_staging_readback"])
        self.assertEqual(priv._run_power_command.call_count, 2)

    def _stage_with_real_client(self, *, broker_ready, socket_failure=None,
                                dispatch_result=None, release_error=False, malformed_acquire=False,
                                checkout_ok=True, missing_receipt=False, already_current=False,
                                drift=False, lease_drift=False, manager_state="collected"):
        # Exercise stage all the way through the real client and lease
        # closeout. Only live host observations and the socket are fixtures.
        op = Mock(HOME=Path(self.temp.name))
        prior = "/nix/store/" + "a" * 32 + "-nixos-system-heim-pc-prior"
        target = "/nix/store/" + "b" * 32 + "-nixos-system-heim-pc-target"
        receipt = {"source_revision": REV, "system_closure": prior if already_current else target}
        receipt_bytes = raw(receipt)
        receipts = op.HOME / ".local/state/heim-pc/managed-builds/native-nix/receipts"
        receipts.mkdir(parents=True, exist_ok=True)
        snapshots = []
        def acquire(owner, keys, **kwargs):
            snapshots.extend({"resource_key": key, "owner_id": owner,
                              "expires_at_unix": 1234567890} for key in keys)
            return {"leases": [{}] if malformed_acquire else snapshots}
        fake = MagicMock()
        fake.__enter__.return_value = fake
        if socket_failure == "connect":
            fake.connect.side_effect = OSError("connection refused")
        elif socket_failure == "send":
            fake.sendall.side_effect = OSError("send outcome unknown")
        elif socket_failure == "recv":
            fake.recv.side_effect = OSError("response lost")
        # No real socket or root effect: preparer and its separately tested
        # exact argument validation are fixtures, not a bypass in production.
        prepared = {**self.prepared, "argv": self.prepared["argv"],
                    "readback_argv": self.prepared["readback_argv"]}
        with ExitStack() as stack:
            for name, result in (
                ("_protected_revision", REV), ("_checkout_matches", checkout_ok),
                ("_existing", None if missing_receipt else (
                    Path(self.temp.name) / "receipt.json", receipt,
                    hashlib.sha256(receipt_bytes).hexdigest())),
                ("_root_matches", True),
                ("_prepare_stage", prepared), ("_stage_argv", prepared["argv"]),
                ("_assert_source", None),
                ("_observe_stage_manager", {"state": manager_state, "unit": self.prepared["unit"]}),
            ):
                stack.enter_context(patch.object(native, name, return_value=result))
            stack.enter_context(patch.object(native, "_read", side_effect=[
                receipt_bytes, b"changed" if drift else receipt_bytes]))
            path = stack.enter_context(patch.object(native, "Path"))
            path.return_value.resolve.return_value = Path(prior)
            stack.enter_context(patch.object(native.resources, "acquire_resources", side_effect=acquire))
            inspections = 0
            def inspect(keys):
                nonlocal inspections
                inspections += 1
                return {} if lease_drift and inspections == 2 else {
                    x["resource_key"]: x for x in snapshots}
            stack.enter_context(patch.object(native.resources, "inspect_resources", side_effect=inspect))
            def release_effect(*a, **k):
                if release_error:
                    raise RuntimeError("fixture release failure")
                return {"snapshot_guarded": True, "released": snapshots}
            release = stack.enter_context(patch.object(native.resources, "release_resources",
                side_effect=release_effect))
            stack.enter_context(patch.object(privileged.operator, "_require_operator_mutation"))
            stack.enter_context(patch.object(privileged, "grabowski_privileged_broker_status",
                return_value={"ready": broker_ready}))
            socket_factory = stack.enter_context(patch.object(privileged.socket, "socket", return_value=fake))
            stack.enter_context(patch.object(privileged, "_append_operator_audit"))
            if dispatch_result is not None:
                stack.enter_context(patch.object(native, "_dispatch_stage", return_value=dispatch_result))
            try:
                result = native.stage(op, privileged, None)
            except RuntimeError as exc:
                result = exc
        return result, release, snapshots, socket_factory, fake

    def test_real_broker_pre_dispatch_failure_releases_exact_leases(self):
        for ready, failure in ((False, None), (True, "connect")):
            with self.subTest(ready=ready, failure=failure):
                result, release, snapshots, factory, fake = self._stage_with_real_client(
                    broker_ready=ready, socket_failure=failure)
                self.assertEqual(result["status"], "staging_not_started")
                self.assertIs(result["effect_started"], False)
                self.assertFalse(result["reconciliation_required"])
                release.assert_called_once()
                self.assertEqual(release.call_args.kwargs["expected_leases"], snapshots)
                fake.sendall.assert_not_called()
                self.assertEqual(factory.call_count, int(ready))

    def test_real_broker_send_or_response_loss_retains_exact_leases(self):
        for failure in ("send", "recv"):
            with self.subTest(failure=failure):
                result, release, snapshots, factory, fake = self._stage_with_real_client(
                    broker_ready=True, socket_failure=failure)
                self.assertEqual(result["status"], "staging_unconfirmed")
                self.assertIsNone(result["effect_started"])
                self.assertTrue(result["reconciliation_required"])
                self.assertEqual(result["lease_owner_id"], snapshots[0]["owner_id"])
                self.assertEqual(result["lease_expires_at_unix"], snapshots[0]["expires_at_unix"])
                self.assertEqual(result["lease_scope"], "bounded_launch_coordination_not_effect_lifetime")
                release.assert_not_called()
                self.assertEqual(factory.call_count, 2)
                self.assertEqual(fake.sendall.call_count, 2)
                sent_commands = [json.loads(json.loads(call.args[0])["target"])["argv"]
                                 for call in fake.sendall.call_args_list]
                self.assertEqual(sent_commands, [self.prepared["argv"], self.prepared["readback_argv"]])

    def test_real_client_response_loss_while_manager_present_does_not_relaunch(self):
        result, release, snapshots, factory, fake = self._stage_with_real_client(
            broker_ready=True, socket_failure="recv", manager_state="present")
        self.assertFalse(result["success"])
        self.assertIsNone(result["effect_started"])
        self.assertTrue(result["reconciliation_required"])
        self.assertFalse(result["readback_attempted"])
        self.assertEqual(result["manager_observation"]["state"], "present")
        self.assertEqual(result["lease_scope"], "bounded_launch_coordination_not_effect_lifetime")
        release.assert_not_called()
        factory.assert_called_once()
        fake.sendall.assert_called_once()

    def _confirmed_stage(self):
        staging = {"request_id": self.request_id}
        staging["receipt_sha256"] = native._canonical_digest(staging)
        return {"success": True, "effect_started": True, "status": "next_boot_staged",
                "staging_receipt": staging}

    def test_confirmed_stage_is_durably_persisted_in_existing_directory(self):
        staged = self._confirmed_stage()
        result, release, snapshots, factory, _ = self._stage_with_real_client(
            broker_ready=True, dispatch_result=staged)
        receipt = result["staging_receipt"]
        expected = (Path(self.temp.name) / ".local/state/heim-pc/managed-builds/native-nix/receipts"
                    / ("staging-" + receipt["receipt_sha256"] + ".json"))
        self.assertTrue(result["success"])
        self.assertTrue(result["staging_receipt_persisted"])
        self.assertEqual(result["staging_receipt_path"], str(expected))
        self.assertEqual(result["staging_receipt_sha256"], native._canonical_digest(receipt))
        self.assertEqual(json.loads(expected.read_bytes()), receipt)
        self.assertEqual(expected.stat().st_mode & 0o777, 0o600)
        self.assertEqual(list(expected.parent.glob("day2-*.json")), [])
        release.assert_called_once()
        factory.assert_not_called()
        # A repeated evidence save is idempotent, not a second activation.
        self.assertEqual(native._publish(expected.parent, expected.read_bytes(),
                         staging_sha256=receipt["receipt_sha256"]), expected)
        with self.assertRaises(RuntimeError):
            native._publish(expected.parent, b"conflicting evidence",
                            staging_sha256=receipt["receipt_sha256"])
        self.assertEqual(json.loads(expected.read_bytes()), receipt)

    def test_confirmed_stage_survives_failed_persistence(self):
        staged = self._confirmed_stage()
        receipt = dict(staged["staging_receipt"])
        with patch.object(native, "_publish", side_effect=OSError("fixture disk failure")) as publish:
            result, release, snapshots, factory, _ = self._stage_with_real_client(
                broker_ready=True, dispatch_result=staged)
        self.assertTrue(result["success"])
        self.assertIs(result["effect_started"], True)
        self.assertFalse(result["staging_receipt_persisted"])
        self.assertEqual(result["staging_receipt_persistence_error_type"], "OSError")
        self.assertEqual(result["staging_receipt"], receipt)
        publish.assert_called_once()
        release.assert_called_once()
        factory.assert_not_called()

    def test_confirmed_stage_receipt_survives_failed_lease_closeout(self):
        staged = self._confirmed_stage()
        result, release, snapshots, factory, _ = self._stage_with_real_client(
            broker_ready=True, dispatch_result=staged, release_error=True)
        self.assertTrue(result["success"])
        self.assertEqual(result["staging_receipt"]["request_id"], self.request_id)
        self.assertTrue(result["staging_receipt_persisted"])
        self.assertIs(result["lease_release_verified"], False)
        self.assertEqual(result["lease_owner_id"], snapshots[0]["owner_id"])
        release.assert_called_once()
        factory.assert_not_called()

    def test_early_return_or_drift_releases_only_exact_pre_dispatch_leases(self):
        for kwargs, expected in (({"checkout_ok": False}, "checkout_sync_required"),
                                 ({"missing_receipt": True}, "build_receipt_required"),
                                 ({"already_current": True}, "already_current"),
                                 ({"drift": True}, "evidence changed before dispatch"),
                                 ({"lease_drift": True}, "resource ownership changed"),
                                 ({"malformed_acquire": True}, "lease acquisition is unconfirmed")):
            with self.subTest(kwargs=kwargs):
                result, release, snapshots, factory, _ = self._stage_with_real_client(
                    broker_ready=True, **kwargs)
                if isinstance(result, RuntimeError):
                    self.assertIn(expected, str(result))
                else:
                    self.assertEqual(result["status"], expected)
                release.assert_called_once()
                self.assertEqual(release.call_args.kwargs["expected_leases"], snapshots)
                factory.assert_not_called()

    def test_stage_has_no_caller_selected_authority_or_commands(self):
        op, priv = Mock(), Mock()
        with self.assertRaises(ValueError):
            native.stage(op, priv, {"argv": "/tmp/untrusted"})
        op._require_operator_mutation.assert_not_called()
        op._require_operator_mutation.side_effect = PermissionError("disabled")
        with patch.object(native.resources, "acquire_resources") as acquire:
            with self.assertRaises(PermissionError):
                native.stage(op, priv, None)
        acquire.assert_not_called()
        priv._run_power_command.assert_not_called()

    def test_stage_operation_routes_existing_power_broker(self):
        self.assertIn(native.STAGE_OPERATION, operations.RESERVED_TYPED_OPERATIONS)
        with patch.object(native, "stage", return_value={"status": "resources_busy"}) as run:
            self.assertEqual({"status": "resources_busy"},
                             operations.grabowski_operation_run(native.STAGE_OPERATION))
        run.assert_called_once_with(operations.operator, operations.privileged, None)


class NativePostBootObservationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)
        self.receipts = self.home / ".local/state/heim-pc/managed-builds/native-nix/receipts"
        self.receipts.mkdir(parents=True)
        self.current = "/nix/store/" + "a" * 32 + "-nixos-system-heim-pc-26.11"
        self.approved = "/nix/store/" + "b" * 32 + "-nixos-system-heim-pc-26.11"
        self.recovery = "/nix/store/" + "c" * 32 + "-nixos-system-heim-pc-26.05"
        self.boot_id = "12345678-1234-1234-1234-123456789abc"
        self.stage_id = "87654321-4321-4321-4321-abcdef987654"
        self.live = dict(current=self.current, booted=self.current, profile=self.current,
                         approved=self.approved, recovery=self.recovery, boot_id=self.boot_id)
        self.staging = {
            "schema_version": 1, "kind": "heim_pc.nixos_activation_runtime_execution_v1",
            "result": "executed", "operation": "activation", "mode": "next-boot",
            "target": "host:heim-pc", "system_closure": self.current,
            "source_revision": REV, "plan_sha256": "d" * 64,
            "request_id": "activate-" + "d" * 48,
            "staging_boot_id": self.stage_id, "next_boot_staged": True, "boot_proven": False,
            "candidate_entry": "candidate.conf",
            "boot_state_after": {
                "current": self.approved, "booted": self.approved, "profile": self.current,
                "approved": self.approved, "recovery": self.recovery,
                "approved_entry": "approved.conf", "recovery_entry": "recovery.conf",
                "default": "approved.conf", "loader_default": "approved.conf",
                "sysfail": "recovery.conf", "oneshot": "candidate.conf",
            },
        }
        self.build = {
            "schema_version": 2, "kind": "heim_pc.nixos_build_receipt",
            "result": "succeeded", "profile": "native-nix",
            "effect_class": "build", "effect_scope": "boot-critical",
            "activation_authorized": False, "source_revision": REV,
            "system_closure": self.current,
        }
        self.build_path = self.store_build(self.build)
        self.staging["build_receipt_sha256"] = native._canonical_digest(self.build)
        self.path = self.store(self.staging)
        self.op = Mock(HOME=self.home)
        self.priv = Mock()

    def store(self, receipt):
        receipt.pop("receipt_sha256", None)
        receipt["receipt_sha256"] = native._canonical_digest(receipt)
        path = self.receipts / ("staging-" + receipt["receipt_sha256"] + ".json")
        path.write_bytes(raw(receipt))
        return path

    def store_build(self, receipt, *, data=None):
        data = raw(receipt) if data is None else data
        path = self.receipts / ("day2-" + hashlib.sha256(data).hexdigest() + ".json")
        path.write_bytes(data)
        return path

    def test_selects_exact_build_digest_not_latest_same_revision(self):
        other = self.store_build(dict(self.build, other_build="unrelated"))
        self.assertNotEqual(other, self.build_path)
        path, data, build = native._staged_build_receipt(self.receipts, self.staging)
        self.assertEqual((self.build_path, self.build_path.read_bytes(), self.build),
                         (path, data, build))
        self.op.grabowski_github.assert_not_called()

    def test_build_binding_missing_malformed_ambiguous_or_mismatched(self):
        self.build_path.unlink()
        self.assertEqual("build_receipt_required",
                         native._promotion_build_binding(self.receipts, self.staging)["status"])
        self.store_build(self.build)
        ambiguous = self.store_build(self.build, data=json.dumps(self.build).encode())
        self.assertEqual("receipt_inventory_reconciliation_required",
                         native._promotion_build_binding(self.receipts, self.staging)["status"])
        ambiguous.unlink()
        for key, value in (("source_revision", OTHER), ("system_closure", self.approved),
                           ("activation_authorized", True), ("schema_version", True),
                           ("effect_scope", "service"), ("result", "failed")):
            with self.subTest(key=key):
                bad = dict(self.build, **{key: value})
                path = self.store_build(bad)
                staging = dict(self.staging, build_receipt_sha256=native._canonical_digest(bad))
                self.assertEqual("receipt_inventory_reconciliation_required",
                                 native._promotion_build_binding(self.receipts, staging)["status"])
                path.unlink()
        self.assertEqual("receipt_inventory_reconciliation_required",
                         native._promotion_build_binding(self.receipts, {})["status"])
        self.build_path.rename(self.receipts / ("day2-" + "0"*64 + ".json"))
        self.assertEqual("receipt_inventory_reconciliation_required",
                         native._promotion_build_binding(self.receipts, self.staging)["status"])

    def test_missing_build_does_not_invalidate_real_boot_observation(self):
        self.build_path.unlink()
        result = self.run_observe()
        self.assertEqual("boot_observed", result["status"])
        self.assertEqual("build_receipt_required", result["promotion_build"]["status"])
        self.assertFalse(result["promotion_authorized"])

    def proof(self):
        from datetime import datetime, timezone
        state = dict(self.staging["boot_state_after"], current=self.current,
                     booted=self.current, oneshot=None)
        result = {
            "schema_version": 1, "kind": "heim_pc.nixos_next_boot_observation_v1",
            "result": "observed", "request_id": self.staging["request_id"],
            "staging_request_id": self.staging["request_id"],
            "staging_receipt_sha256": native._canonical_digest(self.staging),
            "target": "host:heim-pc", "system_closure": self.current,
            "staging_boot_id": self.stage_id, "observed_boot_id": self.boot_id,
            "selected_entry": "candidate.conf", "boot_state": state,
            "persistent_state_kind": native._PERSISTENT_STATE_KIND,
            "persistent_state_sha256": native._canonical_digest({
                "schema_version": 2, "kind": native._PERSISTENT_STATE_KIND,
                "target": "host:heim-pc", "boot_state": state,
            }),
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "boot_identity_established": True, "application_health_established": False,
            "independent_runtime_readback_established": False,
            "persistent_promotion_authorized": False,
        }
        result["receipt_sha256"] = native._canonical_digest(result)
        return result

    def response(self, proof):
        return {"success": True, "broker_response": {"stdout": json.dumps(proof)}}

    def test_selects_current_staged_boot_even_after_main_advances(self):
        path, data, receipt = native._staged_boot_receipt(self.receipts, self.live)
        self.assertEqual(path, self.path)
        self.assertEqual(data, self.path.read_bytes())
        self.assertEqual(receipt, self.staging)
        self.op.grabowski_github.assert_not_called()

    def test_rejects_receipt_drift_ambiguity_and_same_boot(self):
        self.assertIsNone(native._staged_boot_receipt(
            self.receipts, dict(self.live, boot_id=self.stage_id)))
        self.assertIsNone(native._staged_boot_receipt(
            self.receipts, dict(self.live, recovery=self.approved)))
        duplicate = dict(self.staging, plan_sha256="e"*64, request_id="activate-"+"e"*48)
        other = self.store(duplicate)
        with self.assertRaisesRegex(native.ReceiptInventoryError, "ambiguous"):
            native._staged_boot_receipt(self.receipts, self.live)
        other.unlink()
        self.path.write_bytes(raw(dict(self.staging, candidate_entry="wrong.conf")))
        with self.assertRaisesRegex(native.ReceiptInventoryError, "invalid"):
            native._staged_boot_receipt(self.receipts, self.live)

    def test_native_root_proof_checks_boot_and_fallback_not_health(self):
        valid = self.proof()
        self.assertEqual(valid, native._validated_observation(self.response(valid), self.staging, self.live))
        for key, value in (("persistent_promotion_authorized", True),
                           ("application_health_established", True),
                           ("application_health_established", 0),
                           ("boot_identity_established", 1),
                           ("observed_boot_id", self.stage_id),
                           ("selected_entry", "wrong.conf"),
                           ("persistent_state_sha256", "0"*64),
                           ("observed_at", "2000-01-01T00:00:00+00:00")):
            with self.subTest(key=key):
                bad = dict(valid, **{key: value})
                bad.pop("receipt_sha256")
                bad["receipt_sha256"] = native._canonical_digest(bad)
                with self.assertRaises(RuntimeError):
                    native._validated_observation(self.response(bad), self.staging, self.live)
        with self.assertRaisesRegex(RuntimeError, "unconfirmed"):
            native._validated_observation({"success": False}, self.staging, self.live)

    def test_prepared_command_cannot_select_other_executor_or_effect(self):
        request_id = self.staging["request_id"]
        digest = native._canonical_digest(self.staging)
        unit = "heim-pc-nixos-day2-" + request_id + ".service"
        argv = [
            self.current + "/sw/bin/systemd-run",
            "--system", "--wait", "--collect", "--pipe", "--unit=" + unit,
            "--property=Type=exec", "--property=Slice=system.slice",
            "--property=Restart=no", "--property=KillMode=mixed",
            "--property=RuntimeMaxSec=infinity", "--property=TimeoutStopSec=infinity", "--",
            self.current + "/sw/bin/heim-pc-nixos-activation-executor", "observe-next-boot",
            "--request-id", request_id, "--expected-staging-receipt-sha256", digest,
            "--expected-target", "host:heim-pc", "--request-bundle-json",
            json.dumps({"staging-receipt.json": self.staging}),
        ]
        prepared = {"argv": argv, "request_id": request_id, "unit": unit, "cwd": "/",
                    "timeout_seconds": 3600, "preflight_boot_id": self.boot_id,
                    "staging_receipt_sha256": digest, "boot_identity_established": False,
                    "persistent_promotion_authorized": False,
                    "activation_authorized": False, "effect_started": False}
        with patch.object(native.Path, "resolve", autospec=True, side_effect=lambda path, **_: path):
            self.assertEqual(argv, native._observation_argv(prepared, self.live, self.staging))
            for index, value in ((0, "/tmp/manager"), (13, "execute-persistent-promotion"),
                                 (-1, json.dumps({"staging-receipt.json": {}}))):
                bad_argv = argv.copy()
                bad_argv[index] = value
                with self.assertRaises(RuntimeError):
                    native._observation_argv(dict(prepared, argv=bad_argv), self.live, self.staging)

    def run_observe(self, live=None, fail=False, drift=False, parameters=None):
        live = live or self.live
        proof = self.proof()
        self.priv._run_power_command.return_value = ({"success": False} if fail else self.response(proof))
        def acquire(owner, keys, **_):
            return {"leases": [{"resource_key": key, "owner_id": owner} for key in keys]}
        with ExitStack() as stack:
            boot = stack.enter_context(patch.object(native, "_live_boot_identity", return_value=live))
            if drift:
                boot.side_effect = [live, dict(live, boot_id=self.stage_id)]
            acq = stack.enter_context(patch.object(native.resources, "acquire_resources", side_effect=acquire))
            stack.enter_context(patch.object(native.resources, "inspect_resources",
                side_effect=lambda keys: {row["resource_key"]: row for row in acquire(
                    acq.call_args.args[0], keys)["leases"]}))
            stack.enter_context(patch.object(native, "_prepare_observation", return_value={}))
            stack.enter_context(patch.object(native, "_observation_argv", return_value=["exact-observer"]))
            release = stack.enter_context(patch.object(native, "_release_stage_leases"))
            result = native.observe(self.op, self.priv, parameters)
        release.assert_called_once()
        return result

    def test_observe_returns_only_native_boot_proof(self):
        result = self.run_observe()
        self.assertEqual(result["status"], "boot_observed")
        self.assertTrue(result["success"])
        self.assertFalse(result["promotion_authorized"])
        self.assertFalse(result["effect_started"])
        self.priv._run_power_command.assert_called_once()
        self.assertEqual(self.priv._run_power_command.call_args.kwargs["argv"], ["exact-observer"])
        binding = result["promotion_build"]
        self.assertEqual("bound", binding["status"])
        self.assertEqual(str(self.build_path), binding["receipt_path"])
        self.assertEqual(native._canonical_digest(self.build), binding["receipt_sha256"])
        self.assertFalse(binding["provenance_verified"])
        self.assertFalse(binding["promotion_authorized"])

    def test_observe_declines_missing_receipt_or_already_approved_or_drift(self):
        for live, status in (
            (dict(self.live, approved=self.current), "already_approved"),
            (dict(self.live, profile=self.approved), "boot_identity_reconciliation_required"),
            (dict(self.live, recovery=self.approved), "staging_receipt_required"),
        ):
            with self.subTest(status=status):
                self.assertEqual(self.run_observe(live)["status"], status)
                self.priv._run_power_command.assert_not_called()
        self.assertEqual(self.run_observe(drift=True)["status"], "observation_unconfirmed")
        self.priv._run_power_command.assert_not_called()

    def test_observe_refuses_unconfirmed_broker_and_does_not_retry(self):
        result = self.run_observe(fail=True)
        self.assertEqual(result["status"], "observation_unconfirmed")
        self.assertFalse(result["success"])
        self.priv._run_power_command.assert_called_once()

    def test_observe_has_no_caller_selected_authority_or_commands(self):
        with self.assertRaises(ValueError):
            native.observe(self.op, self.priv, {"argv": "/tmp/untrusted"})
        self.op._require_operator_mutation.assert_not_called()
        self.op._require_operator_mutation.side_effect = PermissionError("disabled")
        with patch.object(native.resources, "acquire_resources") as acquire:
            with self.assertRaises(PermissionError):
                native.observe(self.op, self.priv, None)
        acquire.assert_not_called()
        self.priv._run_power_command.assert_not_called()

    def test_observation_operation_uses_existing_broker(self):
        self.assertIn(native.OBSERVE_OPERATION, operations.RESERVED_TYPED_OPERATIONS)
        with patch.object(native, "observe", return_value={"status": "resources_busy"}) as run:
            self.assertEqual({"status": "resources_busy"},
                             operations.grabowski_operation_run(native.OBSERVE_OPERATION))
        run.assert_called_once_with(operations.operator, operations.privileged, None)


    def test_promotion_evidence_is_exact_and_nonauthorizing(self):
        proof = {"verified_predicate_sha256": "e" * 64}
        with patch.object(native, "_verify_booted_promotion_provenance", return_value=proof) as verify, \
                patch.object(native, "_promotion_source_archive_digest", return_value="f" * 64) as archive, \
                patch.object(native, "_live_boot_identity", return_value=self.live):
            binding = native._verified_promotion_build_binding(
                self.home / "repos/heim-pc", self.receipts, self.live, self.staging)
        self.assertEqual(binding["status"], "verified")
        self.assertTrue(binding["provenance_verified"])
        self.assertFalse(binding["promotion_authorized"])
        self.assertEqual(binding["observed_boot_id"], self.boot_id)
        self.assertEqual(binding["source_artifact_sha256"], "f" * 64)
        verify.assert_called_once_with(self.home / "repos/heim-pc", self.live,
                                       self.build_path, self.build_path.read_bytes(), self.build)
        archive.assert_called_once_with(self.home / "repos/heim-pc", self.live, REV)

    def test_promotion_evidence_drift_and_verification_failure_never_authorize(self):
        for drift, failure in ((True, False), (False, True)):
            with self.subTest(drift=drift, failure=failure), \
                    patch.object(native, "_verify_booted_promotion_provenance",
                                 side_effect=RuntimeError("unverified") if failure else None,
                                 return_value={}), \
                    patch.object(native, "_promotion_source_archive_digest",
                                 return_value="f" * 64) as archive, \
                    patch.object(native, "_live_boot_identity",
                                 return_value=dict(self.live, boot_id=self.stage_id) if drift else self.live):
                binding = native._verified_promotion_build_binding(
                    self.home / "repos/heim-pc", self.receipts, self.live, self.staging)
                self.assertEqual(binding["status"], "promotion_evidence_unconfirmed")
                self.assertFalse(binding["provenance_verified"])
                self.assertFalse(binding["promotion_authorized"])
                if failure:
                    archive.assert_not_called()

    def test_explicit_promotion_evidence_reuses_existing_observer(self):
        self.assertIn("promotion_evidence (optional: verify)",
                      native.observe_plan(None)["parameter_names"])
        with patch.object(native, "_verified_promotion_build_binding",
                          return_value={"status": "verified", "promotion_authorized": False}) as verify:
            result = self.run_observe(parameters={"promotion_evidence": "verify"})
        self.assertEqual(result["status"], "boot_observed")
        self.assertEqual(result["promotion_build"]["status"], "verified")
        self.assertFalse(result["promotion_authorized"])
        self.assertFalse(result["effect_started"])
        self.priv._run_power_command.assert_called_once()
        verify.assert_called_once_with(self.home / "repos/heim-pc", self.receipts,
                                       self.live, self.staging)

    def test_booted_provenance_uses_immutable_verifier_and_rejects_mismatches(self):
        package = Path("/nix/store/" + "a" * 32 + "-heim-pc-nixos-day2-preparation")
        script = package / "libexec/heim-pc-nixos-day2/scripts/nixos_day2_provenance.py"
        booted = Path(self.current)
        data = self.build_path.read_bytes()
        valid = {"schema_version": 1, "kind": "heim_pc.day2_verified_build_provenance",
                 "source_revision": REV, "system_closure": self.current,
                 "build_receipt_sha256": hashlib.sha256(data).hexdigest(),
                 "activation_authorized": False, "verified_predicate_sha256": "e" * 64}

        def resolve(path, **_):
            if path == booted / "sw/bin/heim-pc-nixos-day2-prepare":
                return package / "bin/heim-pc-nixos-day2-prepare"
            return path

        with patch.object(native.Path, "resolve", autospec=True, side_effect=resolve), \
                patch.object(native, "_live_boot_identity", return_value=self.live), \
                patch.object(native.subprocess, "run") as run:
            run.return_value = Mock(returncode=0, stdout=raw(valid))
            self.assertEqual(native._verify_booted_promotion_provenance(
                self.home / "repos/heim-pc", self.live, self.build_path, data, self.build), valid)
            self.assertEqual(run.call_args.args[0],
                             [str(booted / "sw/bin/python3"), "-I", "-B", str(script),
                              str(self.build_path), "--booted-ancestor"])
            for key, value in (("source_revision", OTHER), ("system_closure", self.approved),
                               ("schema_version", True), ("activation_authorized", 0),
                               ("build_receipt_sha256", "0" * 64), ("verified_predicate_sha256", "bad")):
                with self.subTest(key=key):
                    run.return_value.stdout = raw(dict(valid, **{key: value}))
                    with self.assertRaises(RuntimeError):
                        native._verify_booted_promotion_provenance(
                            self.home / "repos/heim-pc", self.live, self.build_path, data, self.build)

    def test_archive_uses_exact_revision_without_worktree_inputs(self):
        def run(argv, **kwargs):
            self.assertEqual(argv, [self.current + "/sw/bin/git", "-C",
                                    str(self.home / "repos/heim-pc"),
                                    "archive", "--format=tar", REV])
            kwargs["stdout"].write(b"exact archive")
            return Mock(returncode=0)

        with patch.object(native.Path, "resolve", autospec=True, side_effect=lambda path, **_: path), \
                patch.object(native.subprocess, "run", side_effect=run):
            self.assertEqual(native._promotion_source_archive_digest(
                self.home / "repos/heim-pc", self.live, REV),
                hashlib.sha256(b"exact archive").hexdigest())
            with self.assertRaises(ValueError):
                native._promotion_source_archive_digest(self.home / "repos/heim-pc", self.live, "main")


    def promotion_fixture(self):
        from datetime import datetime, timedelta, timezone
        build = dict(self.build, control_release_set={"digest": "1" * 64})
        receipt_raw = raw(build)
        staging = dict(self.staging, build_receipt_sha256=native._canonical_digest(build))
        staging.pop("receipt_sha256")
        staging["receipt_sha256"] = native._canonical_digest(staging)
        observation = self.proof()
        observation["staging_receipt_sha256"] = native._canonical_digest(staging)
        observation.pop("receipt_sha256")
        observation["receipt_sha256"] = native._canonical_digest(observation)
        binding = {
            "status": "verified", "provenance_verified": True,
            "promotion_authorized": False, "observed_boot_id": self.boot_id,
            "receipt_sha256": native._canonical_digest(build),
            "receipt_file_sha256": hashlib.sha256(receipt_raw).hexdigest(),
            "source_revision": REV, "system_closure": self.current,
            "source_artifact_sha256": "f" * 64,
            "provenance": {
                "kind": "heim_pc.day2_verified_build_provenance",
                "activation_authorized": False, "source_revision": REV,
                "system_closure": self.current,
                "build_receipt_sha256": hashlib.sha256(receipt_raw).hexdigest(),
                "verified_predicate_sha256": "e" * 64,
            },
        }
        now = datetime.now(timezone.utc).replace(microsecond=0)
        authority = {
            "schema_version": 2, "kind": "heim_pc.nixos_persistent_promotion_authority_v2",
            "effect_class": "persistent-promotion", "target": "host:heim-pc",
            "source_revision": REV, "source_artifact_sha256": "f" * 64,
            "system_closure": self.current, "prior_closure": self.approved,
            "prior_persistent_state_sha256": observation["persistent_state_sha256"],
            "build_receipt_sha256": native._canonical_digest(build),
            "control_release_digest": "1" * 64, "recovery_path": "retain-approved-and-recovery",
            "issued_at": (now - timedelta(seconds=1)).isoformat(),
            "expires_at": (now + timedelta(minutes=5)).isoformat(),
        }
        digest = native._canonical_digest(authority)
        plan = dict(authority, kind="heim_pc.nixos_persistent_promotion_plan_v2",
                    authority_sha256=digest, executor_authority="successor-task-typed-persistent-promotion-only",
                    source_reevaluation_allowed=False, branch_resolution_allowed=False,
                    lock_resolution_allowed=False, remote_input_resolution_allowed=False)
        plan_digest = native._canonical_digest(plan)
        request_id = "promote-" + plan_digest[:48]
        unit = "heim-pc-nixos-day2-" + request_id + ".service"
        prefix = [
            self.current + "/sw/bin/systemd-run",
            "--system", "--wait", "--collect", "--pipe", "--unit=" + unit,
            "--property=Type=exec", "--property=Slice=system.slice",
            "--property=Restart=no", "--property=KillMode=mixed",
            "--property=RuntimeMaxSec=infinity", "--property=TimeoutStopSec=infinity",
            "--", self.current + "/sw/bin/heim-pc-nixos-activation-executor",
        ]
        args = [
            "--request-id", request_id, "--expected-build-receipt-sha256", native._canonical_digest(build),
            "--expected-authority-sha256", digest, "--expected-plan-sha256", plan_digest,
            "--expected-target", "host:heim-pc", "--expected-source-artifact-sha256", "f" * 64,
            "--expected-staging-receipt-sha256", native._canonical_digest(staging),
            "--expected-observed-boot-id", self.boot_id,
        ]
        bundle = {"build-receipt.json": build, "authority.json": authority,
                  "plan.json": plan, "staging-receipt.json": staging}
        prepared = {
            "request_id": request_id, "unit": unit,
            "argv": [*prefix, "execute-persistent-promotion", *args,
                     "--request-bundle-json", json.dumps(bundle)],
            "readback_argv": [*prefix, "read-promotion-receipt", *args],
            "cwd": "/", "timeout_seconds": 3600, "plan_sha256": plan_digest,
            "observation_sha256": native._canonical_digest(observation),
            "preflight_boot_id": self.boot_id, "activation_authorized": False,
            "persistent_promotion_authorized": False, "functional_acceptance_established": False,
            "effect_started": False,
        }
        return build, receipt_raw, staging, observation, binding, authority, digest, prepared

    def test_promotion_prepares_only_exact_externally_bound_authority(self):
        build, receipt_raw, staging, observation, binding, authority, digest, prepared = self.promotion_fixture()
        with patch.object(native.Path, "resolve", autospec=True, side_effect=lambda path, **_: path), \
                patch.object(native, "_live_boot_identity", return_value=self.live), \
                patch.object(native.subprocess, "run", return_value=Mock(returncode=0, stdout=raw(prepared))) as run:
            result = native._prepare_promotion(self.home / "repos/heim-pc", self.live,
                        receipt_raw, raw(staging), observation, binding, authority, digest)
            self.assertEqual(prepared, result)
            self.assertFalse(result["persistent_promotion_authorized"])
            self.assertFalse(result["functional_acceptance_established"])
            self.assertEqual(run.call_args.args[0],
                             [self.current + "/sw/bin/heim-pc-nixos-day2-prepare", "prepare-promotion"])
            request = json.loads(run.call_args.kwargs["input"])
            self.assertEqual(request["expected_authority_sha256"], digest)
            self.assertEqual(request["expected_staging_receipt_sha256"], native._canonical_digest(staging))
            self.assertEqual(request["expected_observation_sha256"], native._canonical_digest(observation))
            self.assertEqual(request["expected_source_artifact_sha256"], binding["source_artifact_sha256"])
            self.assertEqual(json.loads(request["receipt_text"]), build)

    def test_promotion_refuses_missing_expired_or_mismatched_independent_inputs(self):
        build, receipt_raw, staging, observation, binding, authority, digest, prepared = self.promotion_fixture()
        expired = dict(authority, issued_at="2000-01-01T00:00:00+00:00",
                       expires_at="2000-01-01T00:05:00+00:00")
        wrong = dict(authority, prior_closure=self.recovery)
        for live, evidence, auth, auth_digest in (
            (self.live, binding, authority, ""),
            (self.live, binding, authority, "0" * 64),
            (self.live, binding, expired, native._canonical_digest(expired)),
            (self.live, binding, wrong, native._canonical_digest(wrong)),
            (self.live, binding, dict(authority, source_revision=OTHER),
             native._canonical_digest(dict(authority, source_revision=OTHER))),
            (self.live, binding, dict(authority, system_closure=self.recovery),
             native._canonical_digest(dict(authority, system_closure=self.recovery))),
            (self.live, dict(binding, provenance_verified=False), authority, digest),
            (self.live, dict(binding, observed_boot_id=self.stage_id), authority, digest),
            (dict(self.live, approved=self.current), binding, authority, digest),
        ):
            with self.subTest(live=live, evidence=evidence, authority=auth), \
                    patch.object(native.subprocess, "run") as run:
                with self.assertRaises(RuntimeError):
                    native._prepare_promotion(self.home / "repos/heim-pc", live,
                              receipt_raw, raw(staging), observation, evidence, auth, auth_digest)
                run.assert_not_called()

    def test_promotion_command_cannot_change_executor_target_or_replay(self):
        build, receipt_raw, staging, observation, binding, authority, digest, prepared = self.promotion_fixture()
        with patch.object(native.Path, "resolve", autospec=True, side_effect=lambda path, **_: path):
            self.assertEqual(prepared["argv"], native._promotion_argv(
                prepared, self.live, build, staging, observation, authority, digest))
            variants = [
                dict(prepared, readback_argv=prepared["argv"]),
                dict(prepared, preflight_boot_id=self.stage_id),
                dict(prepared, functional_acceptance_established=True),
                dict(prepared, plan_sha256="0" * 64),
                dict(prepared, argv=["/tmp/manager", *prepared["argv"][1:]]),
                dict(prepared, argv=[*prepared["argv"][:-1], json.dumps({"plan.json": {}})]),
            ]
            for bad in variants:
                with self.subTest(bad=bad), self.assertRaises(RuntimeError):
                    native._promotion_argv(bad, self.live, build, staging, observation, authority, digest)

    def promotion_receipt(self, build, staging, authority, digest, prepared):
        receipt = {
            "schema_version": 1, "kind": "heim_pc.nixos_activation_runtime_execution_v1",
            "result": "executed", "operation": "persistent-promotion", "mode": "boot-critical-approved",
            "request_id": prepared["request_id"], "target": "host:heim-pc",
            "source_revision": REV, "system_closure": self.current, "prior_closure": self.approved,
            "build_receipt_sha256": native._canonical_digest(build),
            "authority_sha256": digest, "plan_sha256": prepared["plan_sha256"],
            "staging_receipt_sha256": native._canonical_digest(staging), "boot_id": self.boot_id,
            "pre_persistent_state_sha256": authority["prior_persistent_state_sha256"],
            "named_approved_promoted": True, "profile_mutated": False,
            "transaction_gc_roots_released": True, "final_activation_receipt_established": False,
            "independent_runtime_readback_established": False,
            "persistent_state_observation_provenance_established": False,
        }
        receipt["receipt_sha256"] = native._canonical_digest(receipt)
        return receipt

    def test_promotion_result_is_original_bound_receipt_not_just_success(self):
        build, receipt_raw, staging, observation, binding, authority, digest, prepared = self.promotion_fixture()
        receipt = self.promotion_receipt(build, staging, authority, digest, prepared)
        self.assertEqual(receipt, native._validated_promotion_result(self.response(receipt),
                            prepared, self.live, authority, staging))
        for key, value in (("named_approved_promoted", 1), ("boot_id", self.stage_id),
                           ("plan_sha256", "0" * 64), ("profile_mutated", True),
                           ("prior_closure", self.recovery), ("final_activation_receipt_established", True)):
            bad = dict(receipt, **{key: value})
            bad.pop("receipt_sha256")
            bad["receipt_sha256"] = native._canonical_digest(bad)
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                native._validated_promotion_result(self.response(bad),
                            prepared, self.live, authority, staging)
        with self.assertRaises(RuntimeError):
            native._validated_promotion_result({"success": False},
                            prepared, self.live, authority, staging)


    def run_promotion(self, *, failure=None, lease_drift=False, deny=False, persist_fail=False, boot_drift=False):
        from datetime import datetime, timezone
        build, receipt_raw, staging, observation, binding, authority, digest, prepared = self.promotion_fixture()
        self.path.unlink()
        staging_path = self.store(staging)
        build_path = self.store_build(build)
        binding["receipt_path"] = str(build_path)
        receipt = self.promotion_receipt(build, staging, authority, digest, prepared)
        keys = ["host:heim-pc", "path:" + str(self.receipts.parent)]
        owner = "operator:test-promotion"
        snapshots = [{"resource_key": key, "owner_id": owner,
                      "expires_at_unix": int(datetime.now(timezone.utc).timestamp()) + 600}
                     for key in keys]
        lease_map = {row["resource_key"]: row for row in snapshots}
        dispatch = Mock(attempted=False)
        self.priv._PowerDispatchState.return_value = dispatch
        admission = Mock(side_effect=PermissionError("no independent acceptance") if deny else None)

        def invoke(**kwargs):
            if kwargs["argv"] == prepared["argv"]:
                if failure == "not_sent":
                    return {"success": False}
                dispatch.attempted = True
                if failure:
                    return {"success": False}
                return self.response(receipt)
            self.assertEqual(kwargs["argv"], prepared["readback_argv"])
            return self.response(receipt) if failure == "lost_response" else {"success": False}

        self.priv._run_power_command.side_effect = invoke
        with ExitStack() as stack:
            stack.enter_context(patch.object(native.Path, "resolve", autospec=True, side_effect=lambda path, **_: path))
            boot = stack.enter_context(patch.object(native, "_live_boot_identity", return_value=self.live))
            inspect = stack.enter_context(patch.object(native.resources, "inspect_resources", return_value=lease_map))
            if lease_drift:
                inspect.side_effect = [lease_map, {}]
            stack.enter_context(patch.object(native, "_verified_promotion_build_binding", return_value=binding))
            def prepare(*args, **kwargs):
                if boot_drift:
                    boot.return_value = dict(self.live, boot_id=self.stage_id)
                return prepared
            stack.enter_context(patch.object(native, "_prepare_promotion", side_effect=prepare))
            stack.enter_context(patch.object(native, "_observe_stage_manager",
                          return_value={"state": "present" if failure == "running" else "collected"}))
            if persist_fail:
                stack.enter_context(patch.object(native, "_publish", side_effect=OSError("disk")))
            if deny or lease_drift or boot_drift:
                with self.assertRaises(RuntimeError if boot_drift else PermissionError):
                    native._dispatch_bound_promotion(self.op, self.priv, self.home / "repos/heim-pc",
                        self.receipts, self.live, build_path, staging_path, observation, authority,
                        digest, owner, snapshots, admission)
                self.priv._run_power_command.assert_not_called()
                if boot_drift:
                    self.assertFalse(native._promotion_locator_path(self.receipts, self.boot_id).exists())
                return None, receipt, prepared, admission
            result = native._dispatch_bound_promotion(self.op, self.priv, self.home / "repos/heim-pc",
                        self.receipts, self.live, build_path, staging_path, observation, authority,
                        digest, owner, snapshots, admission)
        return result, receipt, prepared, admission

    def test_promotion_dispatch_persists_original_receipt_without_final_acceptance_claim(self):
        result, receipt, prepared, admission = self.run_promotion()
        self.assertEqual("promotion_executed", result["status"])
        self.assertTrue(result["success"])
        self.assertTrue(result["promotion_receipt_persisted"])
        self.assertFalse(result["final_activation_receipt_established"])
        self.assertEqual(receipt, result["promotion_receipt"])
        path = Path(result["promotion_receipt_path"])
        self.assertEqual("promotion-" + receipt["receipt_sha256"] + ".json", path.name)
        self.assertEqual(receipt, json.loads(path.read_bytes()))
        self.priv._run_power_command.assert_called_once()
        self.assertEqual(prepared["argv"], self.priv._run_power_command.call_args.kwargs["argv"])
        self.assertEqual(2, admission.call_count)

    def test_promotion_dispatch_reconciles_lost_response_without_replay(self):
        result, receipt, prepared, _ = self.run_promotion(failure="lost_response")
        self.assertTrue(result["success"])
        self.assertTrue(result["recovered_promotion_readback"])
        self.assertEqual(receipt, result["promotion_receipt"])
        self.assertEqual([prepared["argv"], prepared["readback_argv"]],
                         [c.kwargs["argv"] for c in self.priv._run_power_command.call_args_list])

    def test_promotion_dispatch_never_replays_when_outcome_unknown(self):
        result, _, prepared, _ = self.run_promotion(failure="running")
        self.assertFalse(result["success"])
        self.assertIsNone(result["effect_started"])
        self.assertTrue(result["reconciliation_required"])
        self.assertFalse(result["readback_attempted"])
        self.priv._run_power_command.assert_called_once()
        self.assertEqual(prepared["argv"], self.priv._run_power_command.call_args.kwargs["argv"])

    def test_promotion_dispatch_denied_acceptance_or_drift_has_no_effect(self):
        self.run_promotion(deny=True)
        self.priv._run_power_command.assert_not_called()

    def test_promotion_dispatch_lease_drift_has_no_effect(self):
        self.run_promotion(lease_drift=True)
        self.priv._run_power_command.assert_not_called()

    def test_promotion_dispatch_boot_change_after_preparation_is_unsent_and_cleans_locator(self):
        self.run_promotion(boot_drift=True)
        self.priv._run_power_command.assert_not_called()

    def test_promotion_dispatch_distinguishes_unsent_request(self):
        result, _, _, _ = self.run_promotion(failure="not_sent")
        self.assertEqual("promotion_not_started", result["status"])
        self.assertFalse(result["effect_started"])
        self.assertFalse(result["reconciliation_required"])
        self.priv._run_power_command.assert_called_once()

    def test_promotion_copy_failure_preserves_known_execution(self):
        result, receipt, _, _ = self.run_promotion(persist_fail=True)
        self.assertTrue(result["success"])
        self.assertTrue(result["effect_started"])
        self.assertFalse(result["promotion_receipt_persisted"])
        self.assertEqual(receipt, result["promotion_receipt"])
        self.priv._run_power_command.assert_called_once()


    def test_promotion_operation_requires_explicit_trusted_owner_intent(self):
        for invalid in (None, {}, {"confirmation": "yes"}, {"authority_sha256": "f" * 64}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                native.promote(self.op, self.priv, invalid)
        self.op._require_operator_mutation.assert_not_called()
        self.op._trusted_owner_mode.return_value = False
        with patch.object(native.resources, "acquire_resources") as acquire:
            with self.assertRaises(PermissionError):
                native.promote(self.op, self.priv, {"confirmation": native._PROMOTE_CONFIRMATION})
            acquire.assert_not_called()
        self.priv._run_power_command.assert_not_called()
        self.assertIn(native.PROMOTE_OPERATION, operations.RESERVED_TYPED_OPERATIONS)
        with patch.object(native, "promote", return_value={"status": "resources_busy"}) as run:
            params = {"confirmation": native._RECONCILE_CONFIRMATION}
            self.assertEqual({"status": "resources_busy"},
                             operations.grabowski_operation_run(native.PROMOTE_OPERATION, params))
            run.assert_called_once_with(operations.operator, operations.privileged, params)

    def test_functional_promotion_acceptance_requires_current_signed_observation(self):
        from datetime import datetime, timezone
        import grabowski_mcp as base
        import grabowski_recovery as recovery
        import grabowski_serving_process as serving
        now = int(datetime.now(timezone.utc).timestamp())
        identity = {"serves_deployed_release": True, "process_release_id": "release",
                    "process_repo_head": REV, "process_started_at_unix": now - 60}
        snapshot = {"fresh": True, "matched": True,
                    "server_loopback_schema_contract_matches": True,
                    "server_loopback_complete_schema_observable": True,
                    "server_loopback_complete_schema_count": 209,
                    "client_observed_release_id": "release",
                    "created_at_unix": now - 30, "expires_at_unix": now + 60,
                    "receipt_sha256": "f" * 64}
        status = {"healthy": True, "runtime": {"completion_status": "complete",
                  "integrity": {"runtime_binding_valid": True}, "release_id": "release", "repo_head": REV},
                  "tool_contract": {"runtime_matches_deployment_contract": True,
                                    "expected_tool_count": 209, "registered_tool_count": 209,
                                    "client_snapshot": snapshot}}
        checks = {"ready_for_privileged_actions": True, "checks": {"privileged_broker_ready": True}}
        with patch.object(native, "_live_boot_identity", return_value=self.live), \
                patch.object(base, "grabowski_status", return_value=status), \
                patch.object(serving, "identity", return_value=identity), \
                patch.object(recovery, "grabowski_recovery_status", return_value=checks):
            accepted = native._functional_promotion_acceptance(self.live)
            self.assertEqual(self.boot_id, accepted["boot_id"])
            self.assertFalse(accepted["external_platform_publication_established"])
            for key, bad in (("fresh", False), ("server_loopback_schema_contract_matches", False),
                             ("created_at_unix", now - 90), ("client_observed_release_id", "other"),
                             ("expires_at_unix", now - 1), ("server_loopback_complete_schema_count", 208)):
                good = snapshot[key]
                snapshot[key] = bad
                with self.subTest(key=key), self.assertRaises(RuntimeError):
                    native._functional_promotion_acceptance(self.live)
                snapshot[key] = good
            checks["checks"]["privileged_broker_ready"] = False
            with self.assertRaises(RuntimeError):
                native._functional_promotion_acceptance(self.live)

    def test_restart_reconciliation_uses_retained_locator_and_never_issues_authority(self):
        result, receipt, prepared, _ = self.run_promotion(failure="running")
        self.assertFalse(result["success"])
        locator_path = native._promotion_locator_path(self.receipts, self.boot_id)
        self.assertTrue(locator_path.is_file())
        locator = json.loads(locator_path.read_bytes())
        self.assertNotIn("authority", locator)
        self.assertNotIn("argv", locator)
        live = dict(self.live, approved=self.current)
        # Reconstruct the command from the retained locator, never from a
        # stored executable or a new authority.
        with patch.object(native.Path, "resolve", autospec=True, side_effect=lambda path, **_: path):
            _, argv = native._promotion_readback(locator, live)
            self.assertEqual(prepared["readback_argv"], argv)
            with self.assertRaises(RuntimeError):
                native._promotion_readback(locator, dict(live, boot_id=self.stage_id))
            tampered = dict(locator, expected_result=dict(locator["expected_result"], target="host:other"))
            with self.assertRaises(RuntimeError):
                native._promotion_readback(tampered, live)
            self.priv._run_power_command.reset_mock(side_effect=True)
            self.priv._run_power_command.return_value = self.response(receipt)
            with patch.object(native, "_live_boot_identity", return_value=live), \
                    patch.object(native, "_observe_stage_manager", return_value={"state": "collected"}), \
                    patch.object(native, "_dispatch_bound_promotion") as issue:
                reconciled = native._reconcile_promotion(self.op, self.priv, self.receipts, live, Mock())
                self.assertEqual(receipt, reconciled["promotion_receipt"])
                self.assertTrue(reconciled["promotion_receipt_persisted"])
                self.assertTrue(reconciled["recovered_promotion_readback"])
                issue.assert_not_called()
                self.priv._run_power_command.assert_called_once()
                self.assertEqual(argv, self.priv._run_power_command.call_args.kwargs["argv"])

    def test_native_post_promotion_observation_exactly_binds_live_approved_and_recovery(self):
        from datetime import datetime, timedelta, timezone
        build, receipt_raw, staging, observation, binding, authority, digest, prepared = self.promotion_fixture()
        receipt = self.promotion_receipt(build, staging, authority, digest, prepared)
        before = observation["boot_state"]
        after = dict(before, approved=self.current, approved_entry="new-approved.conf",
                     default="new-approved.conf", loader_default="new-approved.conf")
        observed_at = datetime.now(timezone.utc).isoformat()
        state_digest = native._canonical_digest({"schema_version": 2, "kind": native._PERSISTENT_STATE_KIND,
                                                 "target": "host:heim-pc", "boot_state": after})
        receipt.update(boot_state_before=before, boot_state_after=after,
                       prior_approved_generation=44, promoted_approved_generation=45,
                       post_persistent_state_sha256=state_digest,
                       executed_at=(datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat())
        receipt.pop("receipt_sha256")
        receipt["receipt_sha256"] = native._canonical_digest(receipt)
        receipt_digest = native._canonical_digest(receipt)
        request_id = "observe-" + receipt_digest[:48]
        live = dict(self.live, approved=self.current)
        with patch.object(native.Path, "resolve", autospec=True, side_effect=lambda path, **_: path):
            unit, prefix = native._promotion_manager_prefix(self.current, request_id)
            argv = [*prefix, "observe-approved-promotion", "--request-id", request_id,
                    "--expected-promotion-receipt-sha256", receipt_digest,
                    "--expected-plan-sha256", receipt["plan_sha256"], "--expected-target", "host:heim-pc",
                    "--promotion-receipt-json", json.dumps(receipt)]
            compiled = {"unit": unit, "request_id": request_id, "argv": argv, "cwd": "/",
                        "timeout_seconds": 3600, "promotion_receipt_sha256": receipt_digest,
                        "preflight_boot_id": self.boot_id, "activation_authorized": False,
                        "effect_started": False, "final_persistent_promotion_receipt_established": False}
            material = {
                "schema_version": 1, "kind": "heim_pc.nixos_approved_promotion_observation_v1",
                "result": "observed", "request_id": request_id, "promotion_receipt_sha256": receipt_digest,
                "plan_sha256": receipt["plan_sha256"], "target": "host:heim-pc",
                "system_closure": self.current, "observed_boot_id": self.boot_id,
                "selected_entry": "candidate.conf", "boot_state": after,
                "prior_approved_generation": 44, "promoted_approved_generation": 45,
                "persistent_state_kind": native._PERSISTENT_STATE_KIND,
                "persistent_state_sha256": state_digest, "observed_at": observed_at,
            }
            evidence_digest = native._canonical_digest(material)
            proof = dict(material, native_observation_sha256=evidence_digest,
                         persistent_state_observation={"schema_version": 2,
                             "kind": "heim_pc.nixos_persistent_state_observation_v2",
                             "target": "host:heim-pc", "system_closure": self.current,
                             "persistent_state_sha256": state_digest,
                             "readback_evidence_sha256": evidence_digest,
                             "observed_at": observed_at, "freshness_seconds": 300},
                         independent_runtime_readback_established=False,
                         persistent_state_observation_provenance_established=False,
                         final_persistent_promotion_receipt_established=False,
                         application_health_established=False)
            proof["receipt_sha256"] = native._canonical_digest(proof)
            self.priv._run_power_command.return_value = self.response(proof)
            with patch.object(native, "_live_boot_identity", return_value=live), \
                    patch.object(native.subprocess, "run", return_value=Mock(returncode=0, stdout=raw(compiled))):
                result = native._observe_promoted_state(self.op, self.priv, self.home / "repos/heim-pc",
                                                       receipt, live, Mock())
                self.assertEqual(proof, result)
                self.assertEqual(argv, self.priv._run_power_command.call_args.kwargs["argv"])
                invalid = dict(proof, application_health_established=True)
                invalid.pop("receipt_sha256")
                invalid["receipt_sha256"] = native._canonical_digest(invalid)
                self.priv._run_power_command.return_value = self.response(invalid)
                with self.assertRaises(RuntimeError):
                    native._observe_promoted_state(self.op, self.priv, self.home / "repos/heim-pc",
                                                   receipt, live, Mock())


    def run_canonical_promotion(self, *, reconcile=False, reconcile_failed=False,
                                recovered=False, post_failed=False, confirmation=None, approved=False):
        from datetime import datetime, timezone
        self.op._trusted_owner_mode.return_value = True
        live = dict(self.live, approved=self.current) if approved else self.live
        # A readback observes the original immutable lease, even when the
        # clock crosses a second boundary between acquire and inspect.
        expires_at = int(datetime.now(timezone.utc).timestamp()) + 600
        def acquire(owner, keys, **_):
            return {"leases": [{"resource_key": key, "owner_id": owner,
                                "expires_at_unix": expires_at}
                               for key in keys]}
        with ExitStack() as stack:
            stack.enter_context(patch.object(native, "_live_boot_identity", return_value=live))
            acq = stack.enter_context(patch.object(native.resources, "acquire_resources", side_effect=acquire))
            stack.enter_context(patch.object(native.resources, "inspect_resources",
                side_effect=lambda keys: {row["resource_key"]: row for row in acquire(
                    acq.call_args.args[0], keys)["leases"]}))
            accepted = stack.enter_context(patch.object(native, "_functional_promotion_acceptance",
                return_value={"boot_id": self.boot_id, "system_closure": self.current}))
            after = stack.enter_context(patch.object(native, "_observe_promoted_state", return_value={"result": "observed"},
                side_effect=RuntimeError("readback unavailable") if post_failed else None))
            release = stack.enter_context(patch.object(native, "_release_stage_leases"))
            execute = stack.enter_context(patch.object(native, "_dispatch_bound_promotion"))
            observed = ({"status": "promotion_executed", "success": True, "effect_started": True,
                         "promotion_receipt_persisted": True, "promotion_receipt": {"result": "executed"}}
                        if recovered else {"status": "promotion_unconfirmed", "success": False,
                                           "effect_started": None, "reconciliation_required": True})
            recover = stack.enter_context(patch.object(native, "_reconcile_promotion",
                return_value=observed,
                side_effect=RuntimeError("invalid historical locator") if reconcile_failed else None))
            if reconcile:
                native._promotion_locator_path(self.receipts, self.boot_id).write_bytes(b"retained")
            result = native.promote(self.op, self.priv, {"confirmation": confirmation or native._PROMOTE_CONFIRMATION})
            release.assert_called_once()
            execute.assert_not_called()
            self.priv._run_power_command.assert_not_called()
            if reconcile:
                recover.assert_called_once()
            else:
                recover.assert_not_called()
            if recovered and reconcile and not reconcile_failed:
                after.assert_called_once()
                if not post_failed:
                    accepted.assert_called_once()
            else:
                after.assert_not_called()
                accepted.assert_not_called()
        return result

    def test_canonical_operation_cannot_mint_independent_authority_from_policy_or_confirmation(self):
        result = self.run_canonical_promotion()
        self.assertEqual("independent_promotion_authority_required", result["status"])
        self.assertFalse(result["success"])
        self.assertFalse(result["promotion_authorized"])
        self.assertFalse(result["effect_started"])
        self.assertTrue(result["lease_release_verified"])
        self.assertFalse(result["final_activation_receipt_established"])
        self.assertFalse(hasattr(native, "_issue_promotion_authority"))

    def run_authenticated_promotion(self, failure=None, *, automatic=False):
        """The new path uses the real evidence validator but no real root effect."""
        from datetime import datetime, timezone
        import grabowski_mcp as base
        self.op._trusted_owner_mode.return_value = True
        build, receipt_raw, staging, observation, binding, _, _, _ = self.promotion_fixture()
        self.path.unlink()
        self.build_path.unlink()
        staging_path = self.store(staging)
        build_path = self.store_build(build, data=receipt_raw)
        binding["receipt_path"] = str(build_path)
        admission = {"connector_id": "primary", "read_only_only": False,
                     "policy_mode": "unrestricted", "policy_enforced": True}
        admit = Mock(return_value=admission)
        if failure == "foreign":
            admit.return_value = dict(admission, connector_id="secondary")
        if failure == "legacy":
            admit.return_value = dict(admission, policy_mode="legacy-unrestricted",
                                      policy_enforced=False)
        if failure == "revoked":
            admit.side_effect = [admission, admission, PermissionError("revoked")]
        if failure == "unverified":
            binding["provenance_verified"] = False
        acceptance = {"boot_id": self.boot_id, "system_closure": self.current,
                      "release_id": "release", "repo_head": REV,
                      "process_started_at_unix": 123, "tool_count": 209,
                      "recovery_checks": ["broker"]}
        lease_map = {}

        def acquire(owner, keys, **_):
            lease_map.update({key: {"resource_key": key, "owner_id": owner,
                                    "expires_at_unix": int(datetime.now(timezone.utc).timestamp()) + 600}
                              for key in keys})
            return {"leases": list(lease_map.values())}

        def dispatch(operator, privileged, repo, receipts, live, bp, sp,
                     observed, authority, digest, owner, snapshots, verify_admission,
                     *, verified_binding):
            self.assertEqual(self.live, live)
            self.assertEqual(build_path, bp)
            self.assertEqual(staging_path, sp)
            self.assertEqual(binding, verified_binding)
            self.assertEqual(observation, observed)
            self.assertEqual("host:heim-pc", authority["target"])
            self.assertEqual(self.current, authority["system_closure"])
            self.assertEqual(self.approved, authority["prior_closure"])
            self.assertEqual("retain-approved-and-recovery", authority["recovery_path"])
            self.assertEqual(native._canonical_digest(authority), digest)
            self.assertEqual(native._canonical_digest(build), authority["build_receipt_sha256"])
            self.assertEqual(observation["persistent_state_sha256"],
                             authority["prior_persistent_state_sha256"])
            # This callback is the actual new admission recheck, not a mocked
            # approval supplied by the test caller.
            verify_admission(live, binding, observed, authority, digest)
            if failure == "binding_drift":
                verify_admission(live, dict(binding, source_revision=OTHER), observed,
                                 authority, digest)
            if failure == "lost_dispatch":
                native._promotion_locator_path(receipts, self.boot_id).write_bytes(b"retained")
                raise RuntimeError("unexpected failure after dispatch locator")
            return {"status": "promotion_not_started", "success": False,
                    "effect_started": False}

        with ExitStack() as stack:
            stack.enter_context(patch.object(native, "_live_boot_identity", return_value=self.live))
            stack.enter_context(patch.object(native.resources, "acquire_resources", side_effect=acquire))
            stack.enter_context(patch.object(native.resources, "inspect_resources",
                                           side_effect=lambda keys: {key: lease_map[key] for key in keys}))
            stack.enter_context(patch.object(native, "_release_stage_leases"))
            stack.enter_context(patch.object(native, "_verified_promotion_build_binding",
                                             return_value=binding))
            observe = stack.enter_context(patch.object(native, "_observe_staged_boot_under_lease",
                                                        return_value=observation))
            accepted = stack.enter_context(patch.object(native, "_functional_promotion_acceptance",
                                                         return_value=acceptance))
            ingress = stack.enter_context(patch.object(native, "_boot_ingress_identity",
                                                         return_value="stable"))
            if failure == "temporary_ingress":
                ingress.side_effect = RuntimeError("runtime-only recovery")
            if failure == "ingress_drift":
                ingress.side_effect = ["stable", "restarted"]
            if failure == "functional":
                accepted.side_effect = RuntimeError("functional readiness missing")
            if failure == "process_drift":
                accepted.side_effect = [acceptance, dict(acceptance, release_id="different")]
            issue = stack.enter_context(patch.object(base, "_append_audit"))
            execute = stack.enter_context(patch.object(native, "_dispatch_bound_promotion",
                                                        side_effect=dispatch))
            if automatic:
                policy = stack.enter_context(patch.object(native, "_auto_promotion_policy_digest",
                                                          return_value=IDENTITY))
                if failure == "revoked":
                    policy.side_effect = [IDENTITY] * 4 + [None, IDENTITY]
                result = native.promote(self.op, self.priv,
                    {"confirmation": native._PROMOTE_CONFIRMATION},
                    automatic_policy=True, expected_boot_id=self.boot_id)
                admit.assert_not_called()
            else:
                result = native.promote(self.op, self.priv,
                    {"confirmation": native._PROMOTE_CONFIRMATION}, admit_new_promotion=admit)
            self.priv._run_power_command.assert_not_called()
            if failure in ("foreign", "legacy", "unverified"):
                observe.assert_not_called()
                accepted.assert_not_called()
            if failure in ("foreign", "legacy", "unverified", "functional", "temporary_ingress"):
                issue.assert_not_called()
                execute.assert_not_called()
            else:
                issue.assert_called_once()
                execute.assert_called_once()
            if failure is None:
                self.assertEqual(acceptance, result["pre_promotion_functional_acceptance"])
                self.assertEqual("promotion_not_started", result["status"])
            return result

    def test_boot_ingress_reads_exact_loaded_user_unit_without_recovery_override(self):
        unit = "grabowski-transport-ingress.service"
        directory = "/nix/store/test-user-units/" + unit + ".d"
        original = {"Id": unit, "LoadState": "loaded", "ActiveState": "active",
                    "SubState": "running", "Transient": "no", "NeedDaemonReload": "no",
                    "MainPID": "1928", "InvocationID": "e" * 32,
                    "FragmentPath": "/home/alex/.config/systemd/user/" + unit,
                    "DropInPaths": "/home/alex/.config/systemd/user/" + unit + ".d/90-local.conf "
                                   + directory + "/overrides.conf"}

        import io

        with patch.object(native.subprocess, "run") as show, \
                patch.object(native.os, "readlink", side_effect=FileNotFoundError) as selector, \
                patch.object(Path, "is_symlink", return_value=True), \
                patch.object(Path, "resolve", return_value=Path(directory)):
            def read(props, extra=""):
                show.return_value.stdout = "".join(f"{k}={v}\n" for k, v in props.items()) + extra
                return native._boot_ingress_identity(self.live)

            identity = read(original)
            self.assertEqual(show.call_args.args[0][-1], unit)
            self.assertIn("--user", show.call_args.args[0])
            self.assertTrue(show.call_args.kwargs["check"])
            self.assertNotEqual(identity, read(dict(original, InvocationID="f" * 32)))
            for key, value in (
                ("ActiveState", "failed"), ("MainPID", "0"), ("InvocationID", "bad"),
                ("NeedDaemonReload", "yes"), ("Transient", "yes"),
                ("FragmentPath", "/run/user/1000/systemd/user/" + unit),
                ("DropInPaths", original["DropInPaths"] + " /run/user/1000/systemd/user/"
                 + unit + ".d/zz-native-ingress-659-recovery.conf"),
                ("DropInPaths", ""), ("DropInPaths", directory + "/different.conf"),
            ):
                with self.subTest(key=key, value=value), self.assertRaises(RuntimeError):
                    read(dict(original, **{key: value}))
            with self.assertRaises(RuntimeError):
                read(original, "ActiveState=active\n")
            with self.assertRaises(RuntimeError):
                read({k: v for k, v in original.items() if k != "DropInPaths"})
            with patch.object(Path, "resolve", return_value=Path("/run/user/1000/recovery.conf")):
                with self.assertRaisesRegex(RuntimeError, "temporary boot ingress unit target"):
                    read(original)
            with patch.object(Path, "resolve", side_effect=FileNotFoundError):
                with self.assertRaisesRegex(RuntimeError, "unresolved"):
                    read(original)
            selector.side_effect = None
            selector.return_value = "/nix/store/current/bin/python3"
            with patch.object(native.os, "access", return_value=False):
                self.assertEqual(identity, read(original))
            with patch.object(native.os, "access", return_value=True):
                cmd = b"/nix/store/current/bin/python3\0-I\0-B\0-m\0grabowski_transport_ingress\0"
                with patch.object(Path, "open", return_value=io.BytesIO(cmd + b"--host\0")):
                    self.assertNotEqual(identity, read(original))
                with patch.object(Path, "open", return_value=io.BytesIO(b"/old/python3\0")):
                    with self.assertRaisesRegex(RuntimeError, "selected interpreter"):
                        read(original)
                with patch.object(Path, "open", side_effect=ProcessLookupError):
                    with self.assertRaisesRegex(RuntimeError, "process observation unavailable"):
                        read(original)
            show.side_effect = native.subprocess.TimeoutExpired("systemctl", 5)
            with self.assertRaisesRegex(RuntimeError, "unavailable"):
                native._boot_ingress_identity(self.live)

    def test_authenticated_admission_reaches_only_exact_existing_dispatch(self):
        result = self.run_authenticated_promotion()
        self.assertFalse(result["effect_started"])
        self.assertTrue(result["lease_release_verified"])

    def test_automatic_admission_reuses_exact_native_dispatch_and_rechecks_policy(self):
        result = self.run_authenticated_promotion(automatic=True)
        self.assertEqual("promotion_not_started", result["status"])
        self.assertFalse(result["effect_started"])
        self.assertTrue(result["lease_release_verified"])
        for failure, status in (("revoked", "promotion_blocked"),
                                ("unverified", "promotion_evidence_unconfirmed"),
                                ("temporary_ingress", "promotion_blocked"),
                                ("functional", "promotion_blocked"),
                                ("lost_dispatch", "promotion_unconfirmed")):
            with self.subTest(failure=failure):
                self.setUp()
                result = self.run_authenticated_promotion(failure, automatic=True)
                self.assertEqual(status, result["status"])
                self.assertIsNot(result["effect_started"], True)

    def test_authenticated_admission_denies_foreign_or_unverified_inputs(self):
        for failure, status in (("foreign", "promotion_blocked"),
                                ("legacy", "promotion_blocked"),
                                ("unverified", "promotion_evidence_unconfirmed"),
                                ("functional", "promotion_blocked")):
            with self.subTest(failure=failure):
                # Each run gets its own receipts, including no prior locator.
                self.setUp()
                result = self.run_authenticated_promotion(failure)
                self.assertEqual(status, result["status"])
                self.assertFalse(result["effect_started"])

    def test_authenticated_admission_rechecks_policy_and_functional_identity(self):
        for failure in ("revoked", "process_drift", "binding_drift", "ingress_drift"):
            with self.subTest(failure=failure):
                self.setUp()
                result = self.run_authenticated_promotion(failure)
                self.assertEqual("promotion_blocked", result["status"])
                self.assertFalse(result["effect_started"])

    def test_new_promotion_exception_with_retained_locator_is_unknown_not_retryable(self):
        result = self.run_authenticated_promotion("lost_dispatch")
        self.assertEqual("promotion_unconfirmed", result["status"])
        self.assertIsNone(result["effect_started"])
        self.assertTrue(result["reconciliation_required"])

    def test_canonical_operation_readback_without_locator_never_dispatches(self):
        result = self.run_canonical_promotion(confirmation=native._RECONCILE_CONFIRMATION)
        self.assertEqual("promotion_locator_required", result["status"])
        self.assertFalse(result["effect_started"])
        result = self.run_canonical_promotion(approved=True)
        self.assertEqual("already_approved", result["status"])
        self.assertFalse(result["effect_started"])

    def test_canonical_operation_preserves_lease_snapshot_across_clock_tick(self):
        import datetime
        real = datetime.datetime
        start = real.now(datetime.timezone.utc)
        class Crossing(real):
            calls = 0

            @classmethod
            def now(cls, tz=None):
                cls.calls += 1
                return start + datetime.timedelta(seconds=cls.calls)

        with patch.object(datetime, "datetime", Crossing):
            result = self.run_canonical_promotion(approved=True)
        self.assertEqual("already_approved", result["status"])
        self.assertFalse(result["effect_started"])
        self.assertTrue(result["lease_release_verified"])

    def test_canonical_operation_observes_recovered_effect_separately(self):
        result = self.run_canonical_promotion(reconcile=True, recovered=True)
        self.assertEqual("promotion_observed", result["status"])
        self.assertTrue(result["success"])
        self.assertTrue(result["promotion_effect_confirmed"])
        self.assertTrue(result["lease_release_verified"])
        self.assertFalse(result["final_activation_receipt_established"])

    def test_canonical_operation_does_not_repeat_known_effect_when_post_observation_fails(self):
        result = self.run_canonical_promotion(reconcile=True, recovered=True, post_failed=True)
        self.assertTrue(result["effect_started"])
        self.assertTrue(result["promotion_effect_confirmed"])
        self.assertFalse(result["success"])
        self.assertTrue(result["post_promotion_observation_required"])
        self.assertTrue(result["reconciliation_required"])
        self.assertTrue(result["lease_release_verified"])

    def test_canonical_operation_prioritizes_restart_reconciliation_over_new_dispatch(self):
        result = self.run_canonical_promotion(reconcile=True)
        self.assertEqual("promotion_unconfirmed", result["status"])
        self.assertTrue(result["reconciliation_required"])
        self.assertTrue(result["lease_release_verified"])

    def test_failed_restart_readback_does_not_claim_historical_effect_absent(self):
        result = self.run_canonical_promotion(reconcile=True, reconcile_failed=True)
        self.assertEqual("promotion_unconfirmed", result["status"])
        self.assertIsNone(result["effect_started"])
        self.assertTrue(result["reconciliation_required"])
        self.assertTrue(result["lease_release_verified"])


class NativeAppReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.repo = self.home / "repos/heim-pc"
        self.state = self.home / ".local/state/heim-pc/managed-builds/native-nix"
        self.op = Mock(HOME=self.home)
        self.op._trusted_owner_mode.return_value = True
        self.booted = "/nix/store/" + "a" * 32 + "-nixos-system-heim-pc-26.11"
        self.live = dict(current=self.booted, booted=self.booted, profile=self.booted,
                         approved=self.booted, recovery="/nix/store/" + "b" * 32 + "-nixos-system-heim-pc-26.05",
                         boot_id="12345678-1234-1234-1234-123456789abc")
        self.profile = Path("/nix/store/" + "a" * 32 + "-grabowski-operator-" + REV[:8])
        self.package = Path("/nix/store/" + "b" * 32 + "-grabowski-operator-" + OTHER[:8])
        self.release = {"source_revision": REV, "release_id": "old"}
        self.acceptance = {"repo_head": REV, "release_id": "old"}
        self.manager = {"LoadState": "loaded", "ActiveState": "inactive",
                        "SubState": "dead", "Result": "success"}
        self.plan = {"identity_sha256": IDENTITY, "state_root": str(self.state),
                     "active_fence": str(self.state / "active.json"), "blocked": False}

    def run_release(self, *, target=OTHER, live=None, manager=None, package=None, task_state="running",
                    drift=False, checkout=True, sync_conflict=False, staged_supported=False, boot_drift=False,
                    parameters=None, hold=None, hold_drift=False, desired=None,
                    observer_available=True, serving=None, realized=None, observation_error=False,
                    releases=None):
        desired = desired or (self.profile if target == REV else self.package)
        profile = Mock()
        profile.resolve.return_value = self.profile
        with ExitStack() as stack:
            stack.enter_context(patch.object(native, "_APP_PROFILE", profile))
            upstream = stack.enter_context(patch.object(native, "_protected_app_revision", return_value=target))
            if drift:
                upstream.side_effect = [target, REV]
            boot_observer = stack.enter_context(patch.object(native, "_live_boot_identity", return_value=live or self.live))
            if boot_drift:
                boot_observer.side_effect = [live or self.live, dict(live or self.live, profile="changed")]
            stack.enter_context(patch.object(native, "_app_staged_release_supported", return_value=staged_supported))
            manager_mock = stack.enter_context(patch.object(native, "_app_release_manager", return_value=manager or self.manager))
            hold_observer = stack.enter_context(patch.object(native, "_app_rollback_hold", return_value=hold))
            if hold_drift:
                hold_observer.side_effect = [None, {"selected": 2, "forward": [3]}]
            stack.enter_context(patch.object(native, "_app_package_release", return_value=self.release,
                                             side_effect=releases.__getitem__ if releases else None))
            stack.enter_context(patch.object(native, "_functional_promotion_acceptance", return_value=self.acceptance))
            stack.enter_context(patch.object(native, "_app_serving_package", return_value=serving or self.profile))
            stack.enter_context(patch.object(native, "_app_desired_package",
                return_value=(desired, "deriver") if observer_available else None,
                side_effect=RuntimeError("observation failed") if observation_error else None))
            stack.enter_context(patch.object(native, "_app_realized_desired_package", return_value=realized))
            stack.enter_context(patch.object(native, "_protected_revision", return_value=REV))
            stack.enter_context(patch.object(native, "_checkout_matches", return_value=checkout))
            sync = stack.enter_context(patch.object(native, "_sync_checkout", return_value={"status": "blocked"},
                side_effect=native.resources.ResourceConflict("path:" + str(self.repo), "task:other", 123)
                if sync_conflict else None))
            planner = stack.enter_context(patch.object(native, "_app_build_plan", return_value=(["build"], self.plan)))
            stack.enter_context(patch.object(native, "_app_build_package", return_value=package))
            task = stack.enter_context(patch.object(native, "_app_task",
                         return_value={"state": task_state, "task_id": TASK_ID} if task_state else None))
            result = native.app_release(self.op, parameters)
            if manager_mock.called:
                self.assertEqual(parameters == {"automatic": "true"}, manager_mock.call_args.kwargs["automatic"])
        return result, planner, task, sync

    def test_automatic_owner_policy_requires_both_immutable_closures(self):
        tested = dict(self.live, approved="/nix/store/" + "c" * 32 + "-nixos-system-heim-pc-26.11")
        with patch.object(native, "_live_boot_identity", return_value=tested):
            for digests in ((None, IDENTITY), (IDENTITY, None), (None, None)):
                with self.subTest(digests=digests), patch.object(
                    native, "_auto_promotion_policy_digest", side_effect=digests
                ), self.assertRaises(PermissionError):
                    native._automatic_promotion_admission(tested)
            with patch.object(native, "_auto_promotion_policy_digest", return_value=IDENTITY):
                admitted = native._automatic_promotion_admission(tested)
                self.assertEqual("approved-native-owner-policy", admitted["admission_kind"])
                self.assertEqual(tested["boot_id"], admitted["boot_id"])
                self.assertNotIn("connector_id", admitted)
                with self.assertRaises(PermissionError):
                    native._automatic_promotion_admission(dict(tested, boot_id=self.live["boot_id"] + "x"))

    def test_automatic_policy_refuses_nonimmutable_or_nonroot_data(self):
        import stat
        policy = Path("/nix/store/" + "d" * 32 + "-owner-policy")
        with patch.object(Path, "resolve", return_value=policy), patch.object(
                native, "_read", return_value=native._canonical_bytes(native._AUTO_PROMOTION_POLICY)):
            for mode, uid in ((stat.S_IFREG | 0o644, 0), (stat.S_IFREG | 0o444, 1000),
                              (stat.S_IFDIR | 0o555, 0)):
                with self.subTest(mode=mode, uid=uid), patch.object(
                        Path, "stat", return_value=Mock(st_mode=mode, st_uid=uid, st_size=100)):
                    with self.assertRaises(PermissionError):
                        native._auto_promotion_policy_digest(self.booted)
            with patch.object(Path, "stat", return_value=Mock(
                    st_mode=stat.S_IFREG | 0o444, st_uid=0, st_size=100)):
                self.assertEqual(hashlib.sha256(native._canonical_bytes(
                    native._AUTO_PROMOTION_POLICY)).hexdigest(),
                    native._auto_promotion_policy_digest(self.booted))
        with patch.object(Path, "resolve", return_value=Path("/home/alex/policy")):
            with self.assertRaises(PermissionError):
                native._auto_promotion_policy_digest(self.booted)

    def test_postboot_automatic_gate_bootstrap_optout_and_no_replay(self):
        tested = dict(self.live, approved="/nix/store/" + "c" * 32 + "-nixos-system-heim-pc-26.11")
        for digests, status in (((None, None), None),
                                ((None, IDENTITY), "day2_owner_bootstrap_required"),
                                ((IDENTITY, None), None)):
            with self.subTest(status=status), patch.object(
                    native, "_auto_promotion_policy_digest", side_effect=digests), patch.object(
                    native, "promote") as promote:
                result = native._automatic_postboot_promotion(self.op, Mock(), tested)
                self.assertEqual(status, None if result is None else result["status"])
                promote.assert_not_called()
        for outcome, status in (
            ({"status": "resources_busy", "effect_started": False}, "day2_promotion_waiting"),
            ({"status": "promotion_unconfirmed", "effect_started": None,
              "reconciliation_required": True}, "day2_promotion_blocked"),
            ({"status": "promotion_observed", "success": True,
              "promotion_effect_confirmed": True, "lease_release_verified": True,
              "effect_started": True}, "day2_promotion_completed"),
        ):
            with self.subTest(status=status), patch.object(
                    native, "_auto_promotion_policy_digest", return_value=IDENTITY), patch.object(
                    native, "promote", return_value=outcome) as promote, patch.object(
                    native, "_postboot_alert") as alert:
                priv = Mock()
                result = native._automatic_postboot_promotion(self.op, priv, tested)
                self.assertEqual(status, result["status"])
                self.assertIs(outcome["effect_started"], result["effect_started"])
                promote.assert_called_once_with(self.op, priv,
                    {"confirmation": native._PROMOTE_CONFIRMATION}, automatic_policy=True,
                    expected_boot_id=tested["boot_id"])
                self.assertEqual(status == "day2_promotion_blocked", alert.called)
        with patch.object(native, "_auto_promotion_policy_digest", return_value=IDENTITY), patch.object(
                native.os.path, "lexists", return_value=True), patch.object(
                native, "_automatic_promotion_observed", return_value=True), patch.object(
                native, "promote") as promote:
            self.assertIsNone(native._automatic_postboot_promotion(self.op, Mock(), self.live))
            promote.assert_not_called()

    def test_automatic_app_release_continues_when_promotion_is_disabled(self):
        tested = dict(self.live, approved="/nix/store/" + "c" * 32 + "-nixos-system-heim-pc-26.11")
        with patch.object(native, "_auto_promotion_policy_digest",
                          side_effect=[IDENTITY, None]), patch.object(native, "promote") as promote:
            result, planner, task, _ = self.run_release(
                live=tested, parameters={"automatic": "true"}, staged_supported=True,
                realized=self.package)
            self.assertEqual("release_pending", result["status"])
            self.assertFalse(result["reboot_requested"])
            self.assertFalse(result["system_activation_requested"])
            promote.assert_not_called()
            planner.assert_not_called()
            task.assert_called_once()

    def test_app_reconciler_runs_native_postboot_before_any_app_effect(self):
        with patch.object(native, "_automatic_postboot_promotion",
                          return_value={"status": "day2_promotion_completed", "effect_started": True}) as postboot:
            result, planner, task, sync = self.run_release(parameters={"automatic": "true"})
            self.assertEqual("day2_promotion_completed", result["status"])
            self.assertFalse(result["success"])  # app not yet converged
            self.assertFalse(result["reboot_requested"])
            self.assertFalse(result["system_activation_requested"])
            postboot.assert_called_once()
            planner.assert_not_called()
            task.assert_not_called()
            sync.assert_not_called()

    def test_verified_abi_fallback_uses_normal_automatic_release_only(self):
        serving = Path("/nix/store/" + "c" * 32 + "-grabowski-operator-" + REV[:8])
        old = dict(self.release, runtime_lock_sha256="a" * 64, release_id="stale")
        active = dict(self.release, runtime_lock_sha256="b" * 64)
        candidate = dict(active, source_revision=OTHER, release_id="target")
        releases = {self.profile: old, serving: active, self.package: candidate}
        automatic = {"automatic": "true"}

        def run(*, default=serving, parameters=automatic, **kwargs):
            with patch.object(native, "_app_system_package", return_value=default):
                return self.run_release(serving=serving, releases=releases, parameters=parameters,
                                        realized=self.package, **kwargs)

        result, planner, task, _ = run()
        self.assertEqual("release_pending", result["status"])
        planner.assert_not_called()
        task.assert_called_once()
        self.assertEqual("grabowski-operator-release@update-auto.service", task.call_args.kwargs["argv"][-1])
        self.assertFalse(result["system_activation_requested"])
        self.assertFalse(result["reboot_requested"])

        for options in ({"default": None}, {"default": self.package}, {"parameters": None},
                        {"live": dict(self.live, profile="pending")},
                        {"live": dict(self.live, recovery=self.booted)},
                        {"desired": self.profile}, {"desired": serving}):
            with self.subTest(options=options):
                result, planner, task, _ = run(**options)
                self.assertEqual("native_profile_runtime_mismatch", result["status"])
                task.assert_not_called()
                planner.assert_not_called()
        for item, field, value in ((old, "runtime_lock_sha256", None),
                                   (old, "runtime_lock_sha256", "malformed"),
                                   (old, "runtime_lock_sha256", "b" * 64),
                                   (active, "release_id", "unaccepted"),
                                   (candidate, "runtime_lock_sha256", "d" * 64)):
            with self.subTest(field=field, value=value), patch.dict(item, {field: value}):
                result, _, task, _ = run()
                self.assertEqual("native_profile_runtime_mismatch", result["status"])
                task.assert_not_called()
        for options, status in (({"hold": {"selected": 2}}, "rollback_held"),
                                ({"hold_drift": True}, "release_target_changed"),
                                ({"drift": True}, "release_target_changed")):
            result, _, task, _ = run(**options)
            self.assertEqual(status, result["status"])
            task.assert_not_called()

    def test_native_app_release_noop_requires_live_profile_and_completed_manager(self):
        result, planner, task, _ = self.run_release(target=REV)
        self.assertEqual("already_current", result["status"])
        self.assertTrue(result["success"])
        self.assertFalse(result["effect_started"])
        self.assertFalse(result["reboot_requested"])
        planner.assert_not_called()
        task.assert_not_called()
        for state in ("activating", "active", "deactivating"):
            result, planner, task, _ = self.run_release(target=REV,
                manager=dict(self.manager, ActiveState=state))
            self.assertEqual("release_pending", result["status"])
            self.assertFalse(result["success"])
            task.assert_not_called()

    def test_native_app_same_source_different_package_requires_exact_convergence(self):
        desired = Path("/nix/store/" + "c" * 32 + "-grabowski-operator-" + REV[:8])
        result, planner, task, _ = self.run_release(target=REV, desired=desired)
        self.assertEqual("build_pending", result["status"])
        self.assertEqual(desired, planner.call_args.args[-1])
        self.assertFalse(result["success"])
        result, _, task, _ = self.run_release(target=REV, desired=desired, package=desired)
        self.assertEqual("release_pending", result["status"])
        self.assertEqual(["host:heim-pc"], task.call_args.kwargs["keys"])
        result, _, task, _ = self.run_release(target=REV, desired=desired, package=self.profile)
        self.assertEqual("build_reconciliation_required", result["status"])
        self.assertEqual("desired_package_realization_unverified", result["reason_code"])
        task.assert_not_called()

    def test_native_app_missing_observer_or_wrong_serving_path_does_not_dispatch(self):
        for options, status, reason in (
                ({"observer_available": False}, "staged_system_executor_required", "native_package_observer_required"),
                ({"observation_error": True}, "release_reconciliation_required", "desired_package_observation_required"),
                ({"serving": self.package}, "native_profile_runtime_mismatch", None)):
            with self.subTest(options=options):
                result, planner, task, sync = self.run_release(target=REV, **options)
                self.assertEqual(status, result["status"])
                self.assertEqual(reason, result.get("reason_code"))
                self.assertFalse(result["success"])
                planner.assert_not_called()
                task.assert_not_called()
                sync.assert_not_called()

    def test_native_app_reuses_exact_already_realized_output_without_build_or_sync(self):
        result, planner, task, sync = self.run_release(realized=self.package, checkout=False)
        self.assertEqual("release_pending", result["status"])
        planner.assert_not_called()
        sync.assert_not_called()
        task.assert_called_once()
        self.assertEqual(["host:heim-pc"], task.call_args.kwargs["keys"])
        self.state.mkdir(parents=True)
        (self.state / "active.json").write_text("{}")
        result, planner, task, _ = self.run_release(realized=self.package)
        self.assertEqual("build_pending", result["status"])
        planner.assert_called_once()
        self.assertFalse(task.call_args.kwargs["start_allowed"])
        self.assertEqual(["build"], task.call_args.kwargs["argv"])
        result, planner, task, _ = self.run_release(realized=self.package, task_state=None)
        self.assertEqual("build_reconciliation_required", result["status"])
        self.assertFalse(task.call_args.kwargs["start_allowed"])

    def test_native_app_realized_output_requires_exact_deriver_and_ultimate_store_proof(self):
        drv = "/nix/store/" + "d" * 32 + "-grabowski-operator-" + OTHER[:8] + ".drv"
        row = {"deriver": drv, "ultimate": True}
        with patch.object(Path, "lstat", return_value=Mock(st_mode=0o40555, st_uid=0)), \
             patch.object(native.subprocess, "run") as run, \
             patch.object(native, "_app_package_release", return_value={"source_revision": OTHER}):
            for observed in (None, {}, {"deriver": drv, "ultimate": False},
                             {"deriver": drv, "ultimate": 1}, {"deriver": "/other.drv", "ultimate": True}):
                run.return_value = Mock(returncode=0, stdout=raw({str(self.package): observed}))
                with self.subTest(observed=observed), self.assertRaisesRegex(RuntimeError, "identity mismatch"):
                    native._app_realized_desired_package(self.live, self.package, drv, OTHER)
            run.return_value = Mock(returncode=0, stdout=raw({str(self.package): row}))
            self.assertEqual(self.package, native._app_realized_desired_package(self.live, self.package, drv, OTHER))
            self.assertIn("path-info", run.call_args.args[0])
            self.assertNotIn("build", run.call_args.args[0])
        with patch.object(Path, "lstat", side_effect=FileNotFoundError), \
             patch.object(native.subprocess, "run") as run:
            self.assertIsNone(native._app_realized_desired_package(self.live, self.package, drv, OTHER))
            run.assert_not_called()

    def test_native_app_build_plan_binds_desired_output_without_rekeying_receipts(self):
        desired = self.package
        plan = dict(self.plan, kind="heim_pc.native_nix_build_plan", source_revision=REV,
                    source_ref="refs/heads/main", repository_root=str(self.repo),
                    target="grabowski-operator-pinned", operator_revision=OTHER,
                    expected_operator_package=str(desired),
                    receipt=str(self.state/"receipts"/(IDENTITY+".json")),
                    out_link=str(self.state/"roots"/IDENTITY))
        with patch.object(native.subprocess, "run", return_value=Mock(returncode=0, stdout=raw(plan))) as run:
            argv, result = native._app_build_plan(self.repo, REV, OTHER, desired)
            self.assertEqual(["--expected-operator-package", str(desired)], argv[-2:])
            self.assertEqual([*argv, "--dry-run"], run.call_args.args[0])
            self.assertEqual(IDENTITY, result["identity_sha256"])
            run.return_value.stdout = raw(dict(plan, expected_operator_package=str(self.profile)))
            with self.assertRaisesRegex(RuntimeError, "plan drifted"):
                native._app_build_plan(self.repo, REV, OTHER, desired)

    def test_native_app_desired_observation_cache_binds_immutable_runner_and_revision(self):
        native._app_observe_desired.cache_clear()
        self.addCleanup(native._app_observe_desired.cache_clear)
        d = {"schema_version": 1, "kind": "heim_pc.native_app_desired_package",
             "operator_revision": OTHER, "package_path": str(self.package),
             "deriver": "/nix/store/" + "d" * 32 + "-grabowski-operator-" + OTHER[:8] + ".drv",
             "activation_authorized": False}
        with patch.object(native.subprocess, "run", return_value=Mock(returncode=0, stdout=raw(d))) as run:
            first = native._app_observe_desired("/nix/store/observer-a", OTHER)
            self.assertEqual((self.package, d["deriver"]), first)
            self.assertEqual(first, native._app_observe_desired("/nix/store/observer-a", OTHER))
            self.assertEqual(run.call_count, 1)
            native._app_observe_desired("/nix/store/observer-b", OTHER)
            self.assertEqual(run.call_count, 2)
            for _ in range(2):
                with self.assertRaisesRegex(RuntimeError, "identity mismatch"):
                    native._app_observe_desired("/nix/store/observer-a", REV)
            self.assertEqual(run.call_count, 4)  # failed observations are not cached

    def test_native_app_release_requires_reconciled_boot_and_existing_authority(self):
        result, planner, task, _ = self.run_release(live=dict(self.live, current="different"))
        self.assertEqual("release_reconciliation_required", result["status"])
        planner.assert_not_called()
        task.assert_not_called()
        self.op._trusted_owner_mode.return_value = False
        with patch.object(native, "_protected_app_revision") as upstream:
            with self.assertRaises(PermissionError):
                native.app_release(self.op, None)
            upstream.assert_not_called()
        with self.assertRaises(ValueError):
            native.app_release_plan({"revision": REV})

    def test_next_boot_contract_conflict_requires_positive_evidence(self):
        other = "/nix/store/" + "c" * 32 + "-nixos-system-heim-pc-26.11"
        staged = dict(self.live, profile=other)
        testboot = dict(self.live, approved=other)
        gen = "etc/systemd/system-generators/grabowski-native-release"
        first, second = [Path("/nix/store/" + c * 32 + "-grabowski-native-release-generator") for c in "ab"]
        links = {Path(self.booted) / gen: first, Path(other) / gen: second}
        unit = Path(other) / "etc/systemd/system/grabowski-operator.service"
        start = f"ExecStart={self.profile}/bin/grabowski-operator\n".encode()
        contract = "share/grabowski/config/runtime-entrypoint.json"
        data = {unit: start, self.profile / contract: b"old", self.package / contract: b"new"}
        conflict = native._app_next_boot_contract_conflict
        with patch.object(Path, "resolve", lambda p, strict: links.get(p, p)), \
                patch.object(native, "_read", side_effect=data.__getitem__):
            self.assertTrue(conflict(staged, self.package))
            self.assertTrue(conflict(testboot, self.package))
            self.assertFalse(conflict(self.live, self.package))
            self.assertFalse(conflict(staged, self.profile))
            for invalid in (start + start, b"ExecStart=/tmp/operator"):
                data[unit] = invalid
                self.assertFalse(conflict(staged, self.package))
            data[unit] = start
            links[Path(other) / gen] = first
            self.assertFalse(conflict(staged, self.package))
        with patch.object(Path, "resolve", side_effect=FileNotFoundError):
            self.assertFalse(conflict(staged, self.package))

    def test_automatic_contract_deferral_is_reobserved_and_never_grants_activation(self):
        staged = dict(self.live, profile="/nix/store/" + "c" * 32 + "-nixos-system-heim-pc-26.11")
        options = dict(live=staged, package=self.package, staged_supported=True)
        with patch.object(native, "_app_next_boot_contract_conflict", side_effect=[True, False]) as check:
            result, _, task, _ = self.run_release(parameters={"automatic": "true"}, **options)
            self.assertEqual("staged_system_executor_required", result["status"])
            self.assertEqual("next_boot_contract_mismatch", result["reason_code"])
            self.assertFalse(result["effect_started"])
            self.assertFalse(result["success"])
            task.assert_not_called()
            check.assert_called_once_with(staged, self.package)
            for params in ({"automatic": "true"}, None):
                result, _, task, _ = self.run_release(parameters=params, **options)
                self.assertEqual("release_pending", result["status"])
                task.assert_called_once()
            self.assertEqual(2, check.call_count)

    def test_native_app_release_distinguishes_staged_successor_from_testboot(self):
        staged = dict(self.live, profile="/nix/store/" + "c" * 32 + "-nixos-system-heim-pc-26.11")
        result, planner, task, _ = self.run_release(live=staged)
        self.assertEqual("staged_system_executor_required", result["status"])
        self.assertFalse(result["effect_started"])
        planner.assert_not_called()
        task.assert_not_called()
        # No mutation or new compatibility grant is implied by observing an
        # already current, healthy application on the approved running boot.
        result, planner, task, _ = self.run_release(live=staged, target=REV)
        self.assertEqual("already_current", result["status"])
        self.assertFalse(result["effect_started"])
        task.assert_not_called()
        result, _, task, _ = self.run_release(live=staged, package=self.package, staged_supported=True)
        self.assertEqual("release_pending", result["status"])
        self.assertEqual(["host:heim-pc"], task.call_args.kwargs["keys"])
        result, _, task, _ = self.run_release(live=staged, package=self.package,
                                             staged_supported=True, boot_drift=True)
        self.assertEqual("release_target_changed", result["status"])
        task.assert_not_called()
        for drift in (dict(staged, current=staged["profile"]), dict(staged, booted=staged["profile"])):
            result, planner, task, _ = self.run_release(live=drift, staged_supported=True)
            self.assertEqual("release_reconciliation_required", result["status"])
            planner.assert_not_called()
            task.assert_not_called()

    def test_consumed_native_testboot_reuses_release_unit_without_promotion(self):
        approved = "/nix/store/" + "c" * 32 + "-nixos-system-heim-pc-26.11"
        live = dict(self.live, approved=approved)
        result, planner, task, _ = self.run_release(live=live)
        self.assertEqual("staged_system_executor_required", result["status"])
        self.assertFalse(result["effect_started"])
        planner.assert_not_called()
        task.assert_not_called()
        result, _, task, _ = self.run_release(live=live, staged_supported=True, package=self.package)
        self.assertEqual("release_pending", result["status"])
        self.assertFalse(result["reboot_requested"])
        self.assertFalse(result["system_activation_requested"])
        self.assertEqual(["sudo", "-n", "/run/current-system/sw/bin/systemctl",
                          "start", "grabowski-operator-release@update.service"], task.call_args.kwargs["argv"])
        self.assertEqual(["host:heim-pc"], task.call_args.kwargs["keys"])
        result, _, task, _ = self.run_release(live=live, staged_supported=True,
                                             package=self.package, boot_drift=True)
        self.assertEqual("release_target_changed", result["status"])
        task.assert_not_called()
        result, planner, task, _ = self.run_release(live=live, target=REV)
        self.assertEqual("already_current", result["status"])
        planner.assert_not_called()
        task.assert_not_called()
        for drift in (dict(live, profile=approved), dict(live, recovery=self.booted)):
            result, planner, task, _ = self.run_release(live=drift, staged_supported=True)
            self.assertEqual("release_reconciliation_required", result["status"])
            self.assertFalse(result["effect_started"])
            planner.assert_not_called()
            task.assert_not_called()

    def test_staged_application_capability_is_discovered_from_running_closure(self):
        with patch.object(native.subprocess, "run") as run:
            run.return_value = Mock(returncode=0, stdout=b"usage: {observe-application-release,execute-activation}")
            self.assertTrue(native._app_staged_release_supported(self.live))
            self.assertEqual([self.live["booted"] + "/sw/bin/heim-pc-nixos-activation-executor", "--help"],
                             run.call_args.args[0])
            testboot = dict(self.live, approved="previous")
            self.assertFalse(native._app_staged_release_supported(testboot))
            run.return_value.stdout += b"\nobserve-application-release\n  observe approved or native-testboot application release boot state"
            self.assertTrue(native._app_staged_release_supported(testboot))
            run.return_value.stdout = b"usage: {execute-activation}"
            self.assertFalse(native._app_staged_release_supported(self.live))
            self.assertFalse(native._app_staged_release_supported(testboot))
            run.return_value.returncode = 1
            with self.assertRaisesRegex(RuntimeError, "capability unconfirmed"):
                native._app_staged_release_supported(self.live)

    def test_native_app_release_converges_build_then_exact_existing_release_unit(self):
        result, _, task, _ = self.run_release()
        self.assertEqual("build_pending", result["status"])
        self.assertEqual(["build"], task.call_args.kwargs["argv"])
        self.assertEqual(IDENTITY, task.call_args.kwargs["fingerprint"])
        self.assertIn("path:" + str(self.state), task.call_args.kwargs["keys"])
        result, _, task, _ = self.run_release(package=self.package)
        self.assertEqual("release_pending", result["status"])
        self.assertFalse(result["system_activation_requested"])
        self.assertEqual(["sudo", "-n", "/run/current-system/sw/bin/systemctl",
                          "start", "grabowski-operator-release@update.service"], task.call_args.kwargs["argv"])
        self.assertEqual(["host:heim-pc"], task.call_args.kwargs["keys"])
        self.assertEqual(OTHER, task.call_args.kwargs["revision"])

    def test_automatic_app_release_uses_existing_task_identity_and_narrow_unit(self):
        _, _, manual, _ = self.run_release(package=self.package)
        result, _, automatic, _ = self.run_release(
            package=self.package, parameters={"automatic": "true"})
        self.assertEqual("release_pending", result["status"])
        self.assertEqual("grabowski-operator-release@update-auto.service",
                         automatic.call_args.kwargs["argv"][-1])
        self.assertEqual(manual.call_args.kwargs["fingerprint"],
                         automatic.call_args.kwargs["fingerprint"])
        self.assertEqual(native._automatic_retry_reason(), automatic.call_args.kwargs["retry_reason"])
        self.assertEqual("", manual.call_args.kwargs["retry_reason"])
        self.assertTrue(any(p.startswith("automatic ") for p in
                            native.app_release_plan(None)["parameter_names"]))

    def test_automatic_retry_reason_changes_hourly_only(self):
        from datetime import datetime, timezone
        a = native._automatic_retry_reason(datetime(2026, 12, 15, 7, 1, tzinfo=timezone.utc))
        b = native._automatic_retry_reason(datetime(2026, 12, 15, 7, 59, tzinfo=timezone.utc))
        c = native._automatic_retry_reason(datetime(2026, 12, 15, 8, 0, tzinfo=timezone.utc))
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertIn("2026-12-15T07Z", a)
        # The reason stays valid for the existing explicit-retry contract.
        self.assertEqual(a, native._app_retry_reason({"retry_reason": a}))

    def test_automatic_app_release_holds_and_rechecks_native_rollback(self):
        hold = {"selected": 2, "forward": [3], "inode": 1, "mtime_ns": 10}
        result, planner, task, _ = self.run_release(
            parameters={"automatic": "true"}, hold=hold)
        self.assertEqual("rollback_held", result["status"])
        self.assertFalse(result["effect_started"])
        planner.assert_not_called()
        task.assert_not_called()
        result, _, task, _ = self.run_release(
            package=self.package, parameters={"automatic": "true"}, hold_drift=True)
        self.assertEqual("release_target_changed", result["status"])
        task.assert_not_called()

    def test_rollback_hold_uses_actual_native_generation_link_identity(self):
        profile = Mock()
        profile.lstat.return_value = Mock(st_mode=0o120777, st_uid=0,
                                          st_ino=7, st_dev=9, st_mtime_ns=100)
        profile.parent.iterdir.return_value = [
            Path("grabowski-operator-2-link"), Path("grabowski-operator-3-link"),
            Path("system-100-link"),
        ]
        with patch.object(native, "_APP_PROFILE", profile), \
                patch.object(native.os, "readlink", return_value="grabowski-operator-2-link") as read:
            self.assertEqual({"selected": 2, "forward": [3], "inode": 7,
                              "device": 9, "mtime_ns": 100}, native._app_rollback_hold())
            read.return_value = "grabowski-operator-3-link"
            self.assertIsNone(native._app_rollback_hold())
            read.side_effect = ["grabowski-operator-2-link", "grabowski-operator-3-link"]
            with self.assertRaisesRegex(RuntimeError, "selection changed"):
                native._app_rollback_hold()
            read.side_effect = None
            read.return_value = "foreign-link"
            with self.assertRaisesRegex(RuntimeError, "selection invalid"):
                native._app_rollback_hold()

    def test_manual_resume_distinguishes_native_rollback_from_old_completed_attempt(self):
        _, _, original, _ = self.run_release(package=self.package)
        hold = {"selected": 2, "forward": [3], "inode": 1, "mtime_ns": 10}
        _, _, resumed, _ = self.run_release(package=self.package, hold=hold)
        self.assertEqual("grabowski-operator-release@update.service",
                         resumed.call_args.kwargs["argv"][-1])
        self.assertNotEqual(original.call_args.kwargs["fingerprint"],
                            resumed.call_args.kwargs["fingerprint"])
        _, _, repeated, _ = self.run_release(package=self.package, hold=hold)
        self.assertEqual(resumed.call_args.kwargs["fingerprint"],
                         repeated.call_args.kwargs["fingerprint"])
        _, _, later, _ = self.run_release(package=self.package,
                                         hold=dict(hold, mtime_ns=11))
        self.assertNotEqual(resumed.call_args.kwargs["fingerprint"],
                            later.call_args.kwargs["fingerprint"])

    def test_native_app_release_never_confuses_failed_or_completed_task_with_live_acceptance(self):
        for state, expected in (("completed", "release_observation_required"),
                                ("failed", "release_reconciliation_required"),
                                ("outcome_unknown", "release_reconciliation_required")):
            result, _, task, _ = self.run_release(package=self.package, task_state=state)
            self.assertEqual(expected, result["status"])
            self.assertFalse(result["success"])
            task.assert_called_once()
        result, _, task, _ = self.run_release(task_state="failed")
        self.assertEqual("build_reconciliation_required", result["status"])
        task.assert_called_once()

    def test_native_app_release_target_drift_and_checkout_conflict_prevent_dispatch(self):
        result, _, task, _ = self.run_release(package=self.package, drift=True)
        self.assertEqual("release_target_changed", result["status"])
        task.assert_not_called()
        result, planner, task, sync = self.run_release(checkout=False)
        self.assertEqual("checkout_sync_required", result["status"])
        sync.assert_called_once()
        planner.assert_not_called()
        task.assert_not_called()
        result, planner, task, sync = self.run_release(checkout=False, sync_conflict=True)
        self.assertEqual("resources_busy", result["status"])
        sync.assert_called_once()
        planner.assert_not_called()
        task.assert_not_called()

    def test_only_native_activation_supplies_private_target_marker(self):
        for purpose in ("native operator application release", "native operator build"):
            with patch.object(native.tasks, "_latest_task_for_operation_identity", return_value=None), \
                    patch.object(native.tasks, "grabowski_task_start", autospec=True,
                                 return_value={"task": {"state": "running"}}) as start:
                native._app_task(self.op, argv=["fixed"], cwd=self.home, keys=["host:heim-pc"],
                                 revision=OTHER, fingerprint=IDENTITY, purpose=purpose, runtime_seconds=600)
                self.assertIs(start.call_args.kwargs["_native_app_release"],
                              purpose == "native operator application release")

    def test_native_app_release_reuses_exact_task_without_second_start(self):
        with patch.object(native.tasks, "_latest_task_for_operation_identity",
                          return_value={"task_id": TASK_ID}), \
                patch.object(native.tasks, "grabowski_task_status", autospec=True,
                             return_value={"task_id": TASK_ID, "state": "completed"}) as status, \
                patch.object(native.tasks, "grabowski_task_start") as start:
            result = native._app_task(self.op, argv=["fixed"], cwd=self.home, keys=["host:heim-pc"],
                revision=OTHER, fingerprint=IDENTITY, purpose="native release", runtime_seconds=600)
            self.assertEqual("completed", result["state"])
            status.assert_called_once_with(TASK_ID)
            start.assert_not_called()

    def test_native_app_release_retry_uses_existing_predecessor_binding(self):
        prior = {"task_id": TASK_ID, "resume_policy": "manual", "launcher_json": "{}"}
        observed = {"task_id": TASK_ID, "state": "failed"}
        kwargs = dict(argv=["fixed"], cwd=self.home, keys=["host:heim-pc"],
                      revision=OTHER, fingerprint=IDENTITY, purpose="native release",
                      runtime_seconds=600)
        reason = "corrected native package realization"
        with patch.object(native.tasks, "_latest_task_for_operation_identity", return_value=prior), \
                patch.object(native.tasks, "grabowski_task_status", autospec=True, return_value=observed), \
                patch.object(native.tasks, "grabowski_task_start", autospec=True,
                             return_value={"task": {"state": "running", "task_id": "e"*24}}) as start:
            self.assertEqual(observed, native._app_task(self.op, **kwargs))
            self.assertEqual(observed, native._app_task(self.op, **kwargs,
                                                       retry_reason=reason, start_allowed=False))
            start.assert_not_called()
            self.assertEqual("running", native._app_task(self.op, **kwargs, retry_reason=reason)["state"])
            self.assertEqual(TASK_ID, start.call_args.kwargs["supersedes_task_id"])
            self.assertEqual(reason, start.call_args.kwargs["force_new_reason"])
            self.assertEqual("manual", start.call_args.kwargs["resume_policy"])
            self.assertNotIn("supersedes_receipt_sha256", start.call_args.kwargs)
            start.reset_mock()
            prior["launcher_json"] = json.dumps({"operation_retry_binding": {"force_new_reason": reason}})
            self.assertEqual(observed, native._app_task(self.op, **kwargs, retry_reason=reason))
            observed["state"] = "outcome_unknown"
            self.assertEqual(observed, native._app_task(self.op, **kwargs,
                                                       retry_reason="different conditions"))
            start.assert_not_called()

    def test_build_shutdown_requires_nested_manager_jobs_in_previous_boot(self):
        unit = f"grabowski-task-{TASK_ID}-a1.service"
        invocation = "e" * 32
        proof = dict(source="systemd-journal-terminal-v1", unit=unit, argv_sha256=IDENTITY,
                     invocation_id=invocation, service_result="success", exit_code="killed", exit_status="TERM")
        task = dict(task_id=TASK_ID, attempt=1, host="heim-pc", systemd_scope="user",
                    authoritative_unit=unit, argv_sha256=IDENTITY, last_observation={"exit_evidence": proof})
        manager = f"user@{native.os.getuid()}.service"
        rows = []
        for pid, name, job, kind, done in [
                ("1", manager, 1, "start", True),
                ("42", unit, 10, "start", False), ("42", unit, 10, "start", True),
                ("1", manager, 8, "stop", False), ("42", unit, 21, "stop", False),
                ("42", unit, 21, "stop", True), ("42", "shutdown.target", 20, "start", True),
                ("1", manager, 8, "stop", True), ("1", "reboot.target", 7, "start", True)]:
            row = {"_PID": pid, "_BOOT_ID": "f" * 32, "__MONOTONIC_TIMESTAMP": str(len(rows)),
                   "JOB_TYPE": kind, "JOB_ID": str(job), "UNIT" if pid == "1" else "USER_UNIT": name}
            if name == unit:
                row["USER_INVOCATION_ID"] = invocation
            if done:
                row["JOB_RESULT"] = "done"
            rows.append(row)

        def classify(records):
            data = b"\n".join(json.dumps(row).encode() for row in records)
            with patch.object(native.subprocess, "run", return_value=Mock(stdout=data)) as run:
                result = native._build_shutdown(task)
                self.assertIn("--boot=-1", run.call_args.args[0])
                return result

        self.assertEqual("f" * 32, classify(rows))
        for index in range(1, len(rows)):
            self.assertIsNone(classify(rows[:index] + rows[index+1:]))
        for index, field, value in [(4, "USER_INVOCATION_ID", "b"*32), (5, "JOB_ID", "22"),
                                    (6, "JOB_ID", "23"), (7, "JOB_RESULT", "failed"),
                                    (8, "_BOOT_ID", "a"*32), (8, "JOB_ID", "9")]:
            with patch.dict(rows[index], {field: value}):
                self.assertIsNone(classify(rows))
        with patch.object(native.subprocess, "run", side_effect=OSError):
            self.assertIsNone(native._build_shutdown(task))
        with patch.dict(proof, exit_status="KILL"):
            self.assertIsNone(native._build_shutdown(task))

    def test_only_one_bound_shutdown_rebuild_and_no_release_retry(self):
        _, _, automatic, _ = self.run_release(parameters={"automatic": "true"})
        kwargs = automatic.call_args.kwargs
        self.assertTrue(callable(kwargs["recovery_ready"]))
        _, _, manual, _ = self.run_release()
        self.assertIsNone(manual.call_args.kwargs["recovery_ready"])
        _, _, release, _ = self.run_release(package=self.package, parameters={"automatic": "true"})
        self.assertNotIn("recovery_ready", release.call_args.kwargs)
        ready = kwargs["recovery_ready"] = Mock(return_value=True)
        identity = {"purpose": kwargs["purpose"]}
        identity.update(repository_head=REV, source_fingerprint_sha256=IDENTITY,
                        scope_sha256=native._canonical_digest(kwargs["keys"]))
        launcher = {"operation_identity": native.tasks._normalize_task_operation_identity(
            identity, cwd=str(self.repo))}
        prior = dict(task_id=TASK_ID, resume_policy="manual", launcher_json=json.dumps(launcher))
        observed = dict(task_id=TASK_ID, state="signalled", argv=["build"], cwd=str(self.repo),
                        resource_keys=kwargs["keys"], runtime_seconds=5700)
        with ExitStack() as stack:
            stack.enter_context(patch.object(native.tasks, "_latest_task_for_operation_identity", return_value=prior))
            stack.enter_context(patch.object(native.tasks, "grabowski_task_status", return_value=observed))
            proof = stack.enter_context(patch.object(native, "_build_shutdown", return_value=None))
            start = stack.enter_context(patch.object(native.tasks, "grabowski_task_start",
                                                     return_value={"task": {"state": "running"}}))
            self.assertEqual(observed, native._app_task(self.op, **kwargs))
            proof.return_value = "f"*32
            ready.return_value = False
            self.assertEqual(observed, native._app_task(self.op, **kwargs))
            ready.return_value = True
            for change in ({"start_allowed": False}, {"recovery_ready": None},
                           {"purpose": "native operator application release"}, {"argv": ["other"]}):
                self.assertEqual(observed, native._app_task(self.op, **{**kwargs, **change}))
            start.assert_not_called()
            self.assertEqual("running", native._app_task(self.op, **kwargs)["state"])
            self.assertEqual(TASK_ID, start.call_args.kwargs["supersedes_task_id"])
            self.assertEqual(native._BOOT_RETRY, start.call_args.kwargs["force_new_reason"])
            self.assertNotIn("supersedes_receipt_sha256", start.call_args.kwargs)
            launcher["operation_retry_binding"] = {"force_new_reason": native._BOOT_RETRY}
            prior["launcher_json"] = json.dumps(launcher)
            for state in ("failed", "signalled", "running", "completed", "outcome_unknown"):
                observed["state"] = state
                self.assertEqual(observed, native._app_task(self.op, **kwargs))
            start.assert_called_once()

    def test_native_app_release_retry_intent_is_semantic_and_optional(self):
        self.assertEqual("", native._app_retry_reason({}))
        self.assertEqual("corrected package build", native._app_retry_reason(
            {"retry_reason": " corrected  package build "}))
        self.assertEqual("", native._app_retry_reason({"automatic": "true"}))
        for invalid in ({"retry_reason": ""}, {"retry_reason": 4}, {"revision": REV},
                        {"automatic": "false"}, {"automatic": "true", "retry_reason": "changed"}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                native.app_release_plan(invalid)

    def test_native_app_release_validates_exact_producer_receipt_and_gc_root(self):
        self.state.mkdir(parents=True)
        package = self.home / "realized-package"
        package.mkdir()
        root = self.state / "root"
        root.symlink_to(package)
        receipt_path = self.state / "receipt.json"
        plan = dict(self.plan, receipt=str(receipt_path), out_link=str(root),
                    source_revision=REV, source_ref="refs/heads/main", source_authority="observed-main",
                    lock_sha256="1"*64, nix_executable="/nix/store/nix", policy_sha256="2"*64,
                    target="grabowski-operator-pinned", operator_revision=OTHER,
                    operator_release_id="new", operator_lock_sha256="3"*64)
        release = {"source_revision": OTHER, "release_id": "new", "runtime_lock_sha256": "3"*64}
        bound = ("identity_sha256", "source_revision", "source_ref", "source_authority",
                 "lock_sha256", "nix_executable", "policy_sha256", "target",
                 "operator_revision", "operator_release_id", "operator_lock_sha256")
        receipt = dict({key: plan[key] for key in bound}, schema_version=2,
                       kind="heim_pc.native_nix_operator_build_receipt", status="success",
                       activation_authorized=False,
                       closure={"gc_root": str(root), "package_path": str(package), "release": release})
        self.assertIsNone(native._app_build_package(plan))
        receipt_path.write_bytes(raw(receipt))
        with patch.object(native, "_app_package_release", return_value=release):
            self.assertEqual(package, native._app_build_package(plan))
            self.assertEqual(package, native._app_build_package(dict(plan, expected_operator_package=str(package))))
            with self.assertRaisesRegex(RuntimeError, "package mismatch"):
                native._app_build_package(dict(plan, expected_operator_package="/nix/store/different"))
            for key, value in (("activation_authorized", True), ("operator_revision", REV),
                               ("identity_sha256", "0"*64)):
                receipt_path.write_bytes(raw(dict(receipt, **{key: value})))
                with self.subTest(key=key), self.assertRaises(RuntimeError):
                    native._app_build_package(plan)

    def test_native_app_release_routes_existing_typed_operation(self):
        self.assertIn(native.APP_RELEASE_OPERATION, operations.RESERVED_TYPED_OPERATIONS)
        with patch.object(native, "app_release", return_value={"status": "already_current"}) as run:
            self.assertEqual({"status": "already_current"},
                             operations.grabowski_operation_run(native.APP_RELEASE_OPERATION, {}))
            run.assert_called_once_with(operations.operator, {})
            run.reset_mock()
            operations.grabowski_operation_run(native.APP_RELEASE_OPERATION, {"automatic": "true"})
            run.assert_called_once_with(operations.operator, {"automatic": "true"},
                                        privileged=operations.privileged)



if __name__ == "__main__":
    unittest.main()
