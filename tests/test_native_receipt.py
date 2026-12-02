from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import grabowski_native_receipt as native
import grabowski_operations as operations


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
        self.operator.grabowski_git.side_effect = lambda repo, args: {
            "returncode": 0, "stdout": REV + "\n" if args[0] == "rev-parse"
            else "## main...origin/main\n",
        }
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
        self.operator.grabowski_git.side_effect = None
        self.operator.grabowski_git.return_value = {"returncode": 0, "stdout": OTHER + "\n"}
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
            with self.assertRaisesRegex(ValueError, "identity"):
                native.run(self.operator, None)
        start.assert_not_called()
        path.unlink()
        self.publish()
        self.link.unlink()
        with (
            patch.object(native, "_compiler", return_value=raw(self.receipt)),
            patch.object(native.tasks, "grabowski_task_start") as start,
        ):
            with self.assertRaisesRegex(RuntimeError, "GC root"):
                native.run(self.operator, None)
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
            patch.object(native, "_finalize", return_value=(path, self.receipt, "e" * 64)) as finish,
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
            path, checked, digest = native._finalize(
                self.operator, self.repo, self.receipts, REV, task)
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
                    native._finalize(self.operator, self.repo, self.receipts, REV, task)
                compiler.assert_not_called()
        self.assertEqual([], list(self.receipts.glob("day2-*.json")))

    def test_bound_lifecycle_selects_v2_not_legacy_primary(self):
        legacy = self.receipts / (TASK_ID + ".json")
        lifecycle_path = self.receipts / (TASK_ID + ".lifecycle.json")
        legacy.write_bytes(b"{}")
        lifecycle = {"kind": "grabowski_task_lifecycle_receipt", "task_id": TASK_ID, "attempt": 1}
        digest = native.tasks._sha256_json(lifecycle)
        lifecycle_path.write_bytes(raw({**lifecycle, "receipt_sha256": digest}))
        task = {"task_id": TASK_ID, "attempt": 1, "lifecycle_receipt_sha256": digest}
        with patch.object(native.tasks, "TASK_OUTCOMES_DIR", self.receipts):
            self.assertEqual(lifecycle_path.read_bytes(), native._lifecycle_bytes(task))
            lifecycle_path.write_bytes(raw({**lifecycle, "attempt": 2, "receipt_sha256": digest}))
            with self.assertRaisesRegex(ValueError, "identity"):
                native._lifecycle_bytes(task)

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


if __name__ == "__main__":
    unittest.main()
